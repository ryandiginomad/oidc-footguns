package oauth

import (
	"context"
	"strings"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
)

func TestOAuthConfig_carriesClientSecret(t *testing.T) {
	f := &Flow{
		ClientID:     "test-client",
		ClientSecret: "s3cret",
		AuthURL:      "https://idp.example/authorize",
		TokenURL:     "https://idp.example/token",
		RedirectURI:  "http://127.0.0.1:8080/callback",
		Scopes:       []string{"openid"},
	}
	cfg := f.oauthConfig()
	if cfg.ClientSecret != "s3cret" {
		t.Fatalf("confidential client must carry its secret into oauth2.Config, got %q", cfg.ClientSecret)
	}
	// Public client (no secret) must remain secret-less.
	pub := &Flow{ClientID: "pub", AuthURL: "x", TokenURL: "y"}
	if pub.oauthConfig().ClientSecret != "" {
		t.Fatal("public client must not invent a secret")
	}
}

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

func TestEndToEnd_confidentialClient(t *testing.T) {
	ctx := context.Background()
	clientID := "test-client"
	idp, base := startIDP(t, clientID) // helper from e2e_test.go
	idp.SetClientSecret("s3cret")

	provider, err := oidc.NewProvider(ctx, base)
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	verifier := provider.Verifier(&oidc.Config{ClientID: clientID})

	f := &Flow{
		ClientID: clientID, ClientSecret: "s3cret",
		AuthURL: base + "/authorize", TokenURL: base + "/token",
		RedirectURI: "http://127.0.0.1:0/callback", Scopes: []string{"openid"}, Issuer: base,
	}
	req, err := f.Start()
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	cb := driveAuthorize(t, req.AuthCodeURL) // helper from e2e_test.go
	res, err := f.Finish(ctx, req, cb, verifier)
	if err != nil {
		t.Fatalf("confidential finish: %v", err)
	}
	if res.AccessToken == "" || res.RefreshToken == "" {
		t.Fatal("confidential flow must yield access + refresh tokens")
	}
}
