package oauth

import (
	"strings"
	"testing"
)

func TestBuildAuthURL_hasS256AndState(t *testing.T) {
	f := &Flow{
		ClientID:    "test-client",
		AuthURL:     "https://idp.example/authorize",
		TokenURL:    "https://idp.example/token",
		RedirectURI: "http://127.0.0.1:8080/callback",
		Scopes:      []string{"openid"},
	}
	req, err := f.Start()
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if req.State == "" || req.Nonce == "" || req.Verifier == "" {
		t.Fatal("Start must produce state, nonce, verifier")
	}
	u := req.AuthCodeURL
	for _, want := range []string{
		"code_challenge=",
		"code_challenge_method=S256",
		"state=" + req.State,
		"nonce=" + req.Nonce,
		"redirect_uri=",
	} {
		if !strings.Contains(u, want) {
			t.Fatalf("auth URL missing %q\nurl=%s", want, u)
		}
	}
}
