// Package mockidp is a minimal but correct OIDC provider for self-contained
// runs and hermetic tests. It signs id_tokens with a per-process RS256 key and
// publishes a JWKS so a real verifier can validate them.
package mockidp

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/ryandiginomad/oidc-footguns/internal/pkce"
)

// IDP is an in-process mock OIDC provider.
type IDP struct {
	clientID     string
	clientSecret string // when non-empty, /token requires a matching client_secret
	key          *rsa.PrivateKey
	kid          string

	mu            sync.Mutex
	issuer        string
	codes         map[string]authReq // code -> request context (nonce, challenge)
	validRefresh  map[string]struct{} // currently-valid refresh tokens (rotation set)
	issuedRefresh []string            // every refresh token minted (test assertions)
}

type authReq struct {
	nonce         string
	codeChallenge string
}

// New creates an IDP that issues tokens for the given client ID.
func New(clientID string) *IDP {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	return &IDP{
		clientID:     clientID,
		key:          key,
		kid:          "mock-key-1",
		codes:        map[string]authReq{},
		validRefresh: map[string]struct{}{},
	}
}

// SetIssuer sets the issuer URL (must equal the server's base URL).
func (i *IDP) SetIssuer(iss string) {
	i.mu.Lock()
	i.issuer = iss
	i.mu.Unlock()
}

// SetClientSecret turns this IDP into a confidential client: /token then
// requires a matching client_secret on every grant.
func (i *IDP) SetClientSecret(secret string) {
	i.mu.Lock()
	i.clientSecret = secret
	i.mu.Unlock()
}

// IssuedRefreshTokens returns every refresh token minted this process, for
// rotation assertions in tests.
func (i *IDP) IssuedRefreshTokens() []string {
	i.mu.Lock()
	defer i.mu.Unlock()
	out := make([]string, len(i.issuedRefresh))
	copy(out, i.issuedRefresh)
	return out
}

// Handler returns the provider's HTTP handler.
func (i *IDP) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", i.discovery)
	mux.HandleFunc("/jwks", i.jwks)
	mux.HandleFunc("/authorize", i.authorize)
	mux.HandleFunc("/token", i.token)
	return mux
}

func (i *IDP) iss() string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.issuer
}

func (i *IDP) discovery(w http.ResponseWriter, _ *http.Request) {
	base := i.iss()
	writeJSON(w, map[string]string{
		"issuer":                 base,
		"authorization_endpoint": base + "/authorize",
		"token_endpoint":         base + "/token",
		"jwks_uri":               base + "/jwks",
	})
}

func (i *IDP) jwks(w http.ResponseWriter, _ *http.Request) {
	pub := i.key.Public().(*rsa.PublicKey)
	writeJSON(w, map[string]any{
		"keys": []map[string]any{{
			"kty": "RSA",
			"use": "sig",
			"alg": "RS256",
			"kid": i.kid,
			"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}},
	})
}

// authorize records the request and redirects back with a code.
func (i *IDP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	redirectURI := q.Get("redirect_uri")
	state := q.Get("state")
	code := "code-" + randHex()

	i.mu.Lock()
	i.codes[code] = authReq{nonce: q.Get("nonce"), codeChallenge: q.Get("code_challenge")}
	i.mu.Unlock()

	u, _ := url.Parse(redirectURI)
	rq := u.Query()
	rq.Set("code", code)
	rq.Set("state", state)
	rq.Set("iss", i.iss()) // RFC 9207
	u.RawQuery = rq.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// checkSecret reports whether the request carries the configured client_secret.
// If no secret is configured (public client) it always passes.
func (i *IDP) checkSecret(r *http.Request) bool {
	i.mu.Lock()
	want := i.clientSecret
	i.mu.Unlock()
	if want == "" {
		return true
	}
	got := r.Form.Get("client_secret")
	// Constant-time compare to avoid a timing oracle on the secret.
	// (subtle.ConstantTimeCompare is constant-time across equal-length inputs;
	// it still reveals length — acceptable for this test mock.)
	return subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}

// mintRefresh creates, records, and returns a fresh refresh token.
func (i *IDP) mintRefresh() string {
	rt := "refresh-" + randHex()
	i.mu.Lock()
	i.validRefresh[rt] = struct{}{}
	i.issuedRefresh = append(i.issuedRefresh, rt)
	i.mu.Unlock()
	return rt
}

// token dispatches on grant_type: authorization_code (existing), and the
// phase-2 grants client_credentials and refresh_token.
func (i *IDP) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()

	if !i.checkSecret(r) {
		http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
		return
	}

	switch r.Form.Get("grant_type") {
	case "client_credentials":
		i.tokenClientCredentials(w, r)
	case "refresh_token":
		i.tokenRefresh(w, r)
	default: // authorization_code (and legacy/no grant_type) keep prior behaviour
		i.tokenAuthCode(w, r)
	}
}

// tokenAuthCode is the phase-1 behaviour, unchanged except for the secret check
// already performed in token().
func (i *IDP) tokenAuthCode(w http.ResponseWriter, r *http.Request) {
	code := r.Form.Get("code")

	i.mu.Lock()
	req, ok := i.codes[code]
	delete(i.codes, code)
	i.mu.Unlock()
	if !ok {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}

	// Enforce PKCE: the presented code_verifier must hash (S256) to the
	// code_challenge captured at /authorize. A missing or mismatched verifier
	// is rejected — this is what makes PKCE a real defence, not decoration.
	if req.codeChallenge != "" {
		verifier := r.Form.Get("code_verifier")
		if verifier == "" || pkce.ChallengeFromVerifier(verifier) != req.codeChallenge {
			http.Error(w, `{"error":"invalid_grant","error_description":"PKCE verification failed"}`, http.StatusBadRequest)
			return
		}
	}

	idTok := i.signID(req.nonce, i.clientID, i.iss())
	writeJSON(w, map[string]any{
		"access_token":  "access-" + randHex(),
		"refresh_token": i.mintRefresh(),
		"id_token":      idTok,
		"token_type":    "Bearer",
		"expires_in":    3600,
	})
}

// tokenClientCredentials issues an access token for the machine client. There is
// NO user, so it returns NO id_token and NO nonce — emitting one would be wrong.
func (i *IDP) tokenClientCredentials(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]any{
		"access_token":  "access-" + randHex(),
		"refresh_token": i.mintRefresh(),
		"token_type":    "Bearer",
		"expires_in":    3600,
	})
}

// tokenRefresh rotates the refresh token: the presented token must be currently
// valid; on success it is invalidated and a new one is returned. Reuse of a
// rotated token is rejected (detects refresh-token replay / theft).
func (i *IDP) tokenRefresh(w http.ResponseWriter, r *http.Request) {
	rt := r.Form.Get("refresh_token")

	i.mu.Lock()
	_, ok := i.validRefresh[rt]
	if ok {
		delete(i.validRefresh, rt) // single-use: rotate
	}
	i.mu.Unlock()
	if !ok {
		http.Error(w, `{"error":"invalid_grant","error_description":"unknown or rotated refresh token"}`, http.StatusBadRequest)
		return
	}

	writeJSON(w, map[string]any{
		"access_token":  "access-" + randHex(),
		"refresh_token": i.mintRefresh(),
		"token_type":    "Bearer",
		"expires_in":    3600,
	})
}

// SignIDToken exposes id_token minting for tests (e.g. forging claims).
func (i *IDP) SignIDToken(nonce, aud, iss string) string { return i.signID(nonce, aud, iss) }

func (i *IDP) signID(nonce, aud, iss string) string {
	sig, _ := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: i.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", i.kid),
	)
	now := time.Now()
	cl := jwt.Claims{
		Issuer:   iss,
		Subject:  "user-123",
		Audience: jwt.Audience{aud},
		Expiry:   jwt.NewNumericDate(now.Add(time.Hour)),
		IssuedAt: jwt.NewNumericDate(now),
	}
	raw, _ := jwt.Signed(sig).Claims(cl).Claims(map[string]any{"nonce": nonce}).Serialize()
	return raw
}

// ChallengeFromVerifierForTest exposes the S256 challenge derivation for tests
// that need to drive /authorize directly. Test-support only.
func ChallengeFromVerifierForTest(verifier string) string {
	return pkce.ChallengeFromVerifier(verifier)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func randHex() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
