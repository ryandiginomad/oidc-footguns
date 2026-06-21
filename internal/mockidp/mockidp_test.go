package mockidp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// helper: POST form to the /token endpoint of a running mock IDP.
func postToken(t *testing.T, base string, form url.Values) (int, map[string]any) {
	t.Helper()
	resp, err := http.PostForm(base+"/token", form)
	if err != nil {
		t.Fatalf("token POST: %v", err)
	}
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body
}

func TestToken_clientSecretRequiredWhenSet(t *testing.T) {
	idp := New("test-client")
	srv := httptest.NewServer(idp.Handler())
	defer srv.Close()
	idp.SetIssuer(srv.URL)
	idp.SetClientSecret("s3cret")

	// client_credentials with the WRONG secret must be rejected.
	code, _ := postToken(t, srv.URL, url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"test-client"},
		"client_secret": {"wrong"},
	})
	if code == http.StatusOK {
		t.Fatal("wrong client_secret must be rejected")
	}

	// Correct secret must be accepted.
	code, body := postToken(t, srv.URL, url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"test-client"},
		"client_secret": {"s3cret"},
	})
	if code != http.StatusOK {
		t.Fatalf("correct client_secret must be accepted, got %d", code)
	}
	if body["access_token"] == nil {
		t.Fatal("client_credentials must return an access_token")
	}
	if body["id_token"] != nil {
		t.Fatal("client_credentials must NOT return an id_token (no user present)")
	}
}

func TestToken_refreshRotates(t *testing.T) {
	idp := New("test-client")
	srv := httptest.NewServer(idp.Handler())
	defer srv.Close()
	idp.SetIssuer(srv.URL)
	idp.SetClientSecret("s3cret")

	// Obtain an initial refresh token via client_credentials.
	_, first := postToken(t, srv.URL, url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"test-client"},
		"client_secret": {"s3cret"},
	})
	rt1, _ := first["refresh_token"].(string)
	if rt1 == "" {
		t.Fatal("expected an initial refresh_token")
	}

	// Use it: must succeed AND return a DIFFERENT refresh token (rotation).
	code, second := postToken(t, srv.URL, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {"test-client"},
		"client_secret": {"s3cret"},
		"refresh_token": {rt1},
	})
	if code != http.StatusOK {
		t.Fatalf("valid refresh must succeed, got %d", code)
	}
	rt2, _ := second["refresh_token"].(string)
	if rt2 == "" || rt2 == rt1 {
		t.Fatalf("refresh must rotate to a new token (rt1=%q rt2=%q)", rt1, rt2)
	}

	// Reusing the OLD (now-rotated) refresh token must be rejected.
	code, _ = postToken(t, srv.URL, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {"test-client"},
		"client_secret": {"s3cret"},
		"refresh_token": {rt1},
	})
	if code == http.StatusOK {
		t.Fatal("reusing a rotated refresh token must be rejected")
	}
}

func TestToken_authCodeStillWorks(t *testing.T) {
	// Regression: the existing auth-code path must be unaffected by the new branches.
	idp := New("test-client")
	srv := httptest.NewServer(idp.Handler())
	defer srv.Close()
	idp.SetIssuer(srv.URL)

	// drive /authorize to get a code (no secret set → public client).
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	v := "verifier-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
	au := srv.URL + "/authorize?response_type=code&state=st&nonce=no&redirect_uri=" +
		url.QueryEscape("http://127.0.0.1:0/callback") +
		"&code_challenge=" + ChallengeFromVerifierForTest(v) + "&code_challenge_method=S256"
	resp, err := client.Get(au)
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	u, _ := url.Parse(loc)
	code := u.Query().Get("code")
	if code == "" {
		t.Fatal("expected a code from /authorize")
	}
	st, body := postToken(t, srv.URL, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"code_verifier": {v},
		"redirect_uri":  {"http://127.0.0.1:0/callback"},
	})
	if st != http.StatusOK {
		t.Fatalf("auth-code exchange must still work, got %d", st)
	}
	if body["id_token"] == nil {
		t.Fatal("auth-code must still return an id_token")
	}
	_ = strings.TrimSpace // keep import if unused elsewhere
}

func TestDiscoveryAndJWKS(t *testing.T) {
	idp := New("test-client")
	srv := httptest.NewServer(idp.Handler())
	defer srv.Close()
	idp.SetIssuer(srv.URL) // issuer must match server base URL

	resp, err := http.Get(srv.URL + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("discovery status %d", resp.StatusCode)
	}
	var disc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&disc); err != nil {
		t.Fatalf("decode discovery: %v", err)
	}
	for _, k := range []string{"issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"} {
		if _, ok := disc[k]; !ok {
			t.Fatalf("discovery missing %q", k)
		}
	}

	jresp, err := http.Get(srv.URL + "/jwks")
	if err != nil {
		t.Fatalf("jwks: %v", err)
	}
	defer jresp.Body.Close()
	var jwks struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.NewDecoder(jresp.Body).Decode(&jwks); err != nil {
		t.Fatalf("decode jwks: %v", err)
	}
	if len(jwks.Keys) == 0 {
		t.Fatal("jwks must expose at least one key")
	}
}
