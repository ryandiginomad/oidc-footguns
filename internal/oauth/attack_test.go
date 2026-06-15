package oauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// attackSetup builds a started flow + verifier against a fresh mock IDP.
// startIDP/driveAuthorize are defined in e2e_test.go (same package).
func attackSetup(t *testing.T) (context.Context, *Flow, *Request, *oidc.IDTokenVerifier) {
	t.Helper()
	ctx := context.Background()
	clientID := "test-client"
	_, base := startIDP(t, clientID)
	provider, err := oidc.NewProvider(ctx, base)
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	verifier := provider.Verifier(&oidc.Config{ClientID: clientID})
	f := &Flow{
		ClientID: clientID, AuthURL: base + "/authorize", TokenURL: base + "/token",
		RedirectURI: "http://127.0.0.1:0/callback", Scopes: []string{"openid"}, Issuer: base,
	}
	req, err := f.Start()
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	return ctx, f, req, verifier
}

func TestAttack_stateMismatchRejected(t *testing.T) {
	ctx, f, req, verifier := attackSetup(t)
	cb := driveAuthorize(t, req.AuthCodeURL)
	cb.State = "tampered-state" // attacker forces a different state
	if _, err := f.Finish(ctx, req, cb, verifier); err == nil {
		t.Fatal("state mismatch must be rejected (CSRF)")
	}
}

func TestAttack_issMismatchRejected(t *testing.T) {
	ctx, f, req, verifier := attackSetup(t)
	cb := driveAuthorize(t, req.AuthCodeURL)
	cb.Iss = "https://evil.example" // mix-up: wrong issuer in callback
	if _, err := f.Finish(ctx, req, cb, verifier); err == nil {
		t.Fatal("iss mismatch must be rejected (mix-up)")
	}
}

func TestAttack_authorizationErrorRejected(t *testing.T) {
	ctx, f, req, verifier := attackSetup(t)
	cb := CallbackParams{Error: "access_denied", State: req.State, Iss: f.Issuer}
	if _, err := f.Finish(ctx, req, cb, verifier); err == nil {
		t.Fatal("authorization error response must be surfaced as failure")
	}
}

// TestAttack_forgedSignatureRejected forges an id_token signed by a DIFFERENT
// key (not in the provider's JWKS) and asserts go-oidc's signature verification
// rejects it. Asserted at the verifier layer.
func TestAttack_forgedSignatureRejected(t *testing.T) {
	ctx, f, req, verifier := attackSetup(t)

	evil, _ := rsa.GenerateKey(rand.Reader, 2048)
	sig, _ := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: evil},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "mock-key-1"),
	)
	cl := jwt.Claims{Issuer: f.Issuer, Subject: "attacker", Audience: jwt.Audience{f.ClientID}}
	forged, _ := jwt.Signed(sig).Claims(cl).Claims(map[string]any{"nonce": req.Nonce}).Serialize()

	if _, err := verifier.Verify(ctx, forged); err == nil {
		t.Fatal("forged-signature id_token must be rejected by JWKS verification")
	}
}

// TestAttack_replayedNonceRejected: simulate a token bound to a DIFFERENT
// request than the callback we received → caller-side nonce check must reject.
func TestAttack_replayedNonceRejected(t *testing.T) {
	ctx, f, req, verifier := attackSetup(t)
	cb := driveAuthorize(t, req.AuthCodeURL)
	req.Nonce = "a-different-nonce-than-the-token-carries"
	if _, err := f.Finish(ctx, req, cb, verifier); err == nil {
		t.Fatal("replayed/mismatched nonce must be rejected")
	}
}

// TestAttack_wrongAudienceRejected: a validly-signed id_token minted for a
// DIFFERENT audience must be rejected by go-oidc's audience check.
func TestAttack_wrongAudienceRejected(t *testing.T) {
	ctx := context.Background()
	clientID := "test-client"
	idp, base := startIDP(t, clientID)

	provider, err := oidc.NewProvider(ctx, base)
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	verifier := provider.Verifier(&oidc.Config{ClientID: clientID})

	// Mint a correctly-signed token, but for a different audience.
	token := idp.SignIDToken("some-nonce", "a-different-client", base)
	if _, err := verifier.Verify(ctx, token); err == nil {
		t.Fatal("id_token minted for a different audience must be rejected")
	}
}

// TestAttack_wrongPKCEVerifierRejected: the token endpoint must reject a code
// exchange whose PKCE code_verifier does not match the code_challenge sent at
// /authorize. We drive a real /authorize, then attempt the exchange with a
// flow whose remembered verifier has been swapped for a bogus one.
func TestAttack_wrongPKCEVerifierRejected(t *testing.T) {
	ctx, f, req, verifier := attackSetup(t)
	cb := driveAuthorize(t, req.AuthCodeURL)
	// Swap in a verifier that does NOT match the challenge already sent.
	req.Verifier = "bogus-verifier-that-does-not-match-the-sent-challenge-xxxxx"
	if _, err := f.Finish(ctx, req, cb, verifier); err == nil {
		t.Fatal("token exchange with a mismatched PKCE verifier must be rejected")
	}
}
