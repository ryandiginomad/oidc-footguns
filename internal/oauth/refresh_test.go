package oauth

import (
	"context"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
)

func TestRefresh_rotatesAndReturnsNewTokens(t *testing.T) {
	ctx := context.Background()
	clientID := "test-client"
	idp, base := startIDP(t, clientID) // e2e_test.go helper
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
	// Run the auth-code flow once to obtain the first refresh token.
	req, err := f.Start()
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	cb := driveAuthorize(t, req.AuthCodeURL)
	res, err := f.Finish(ctx, req, cb, verifier)
	if err != nil {
		t.Fatalf("finish: %v", err)
	}
	if res.RefreshToken == "" {
		t.Fatal("expected an initial refresh token")
	}

	// Refresh: must succeed and return a DIFFERENT refresh token.
	rr, err := f.Refresh(ctx, res.RefreshToken)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if rr.AccessToken == "" {
		t.Fatal("refresh must yield a new access token")
	}
	if rr.RefreshToken == "" || rr.RefreshToken == res.RefreshToken {
		t.Fatalf("refresh token must rotate (old=%q new=%q)", res.RefreshToken, rr.RefreshToken)
	}
}
