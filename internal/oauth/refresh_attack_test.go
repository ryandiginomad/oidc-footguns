package oauth

import (
	"context"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
)

// After a refresh rotates the token, reusing the OLD token must be rejected.
func TestAttack_staleRefreshRejected(t *testing.T) {
	ctx := context.Background()
	clientID := "test-client"
	idp, base := startIDP(t, clientID)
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
	req, _ := f.Start()
	cb := driveAuthorize(t, req.AuthCodeURL)
	res, err := f.Finish(ctx, req, cb, verifier)
	if err != nil {
		t.Fatalf("finish: %v", err)
	}

	// First refresh rotates res.RefreshToken away.
	if _, err := f.Refresh(ctx, res.RefreshToken); err != nil {
		t.Fatalf("first refresh: %v", err)
	}
	// Reusing the now-stale original must fail.
	if _, err := f.Refresh(ctx, res.RefreshToken); err == nil {
		t.Fatal("reusing a rotated refresh token must be rejected")
	}
}

// A garbage refresh token must be rejected outright.
func TestAttack_forgedRefreshRejected(t *testing.T) {
	ctx := context.Background()
	clientID := "test-client"
	idp, base := startIDP(t, clientID)
	idp.SetClientSecret("s3cret")
	f := &Flow{
		ClientID: clientID, ClientSecret: "s3cret",
		AuthURL: base + "/authorize", TokenURL: base + "/token",
		RedirectURI: "http://127.0.0.1:0/callback", Scopes: []string{"openid"}, Issuer: base,
	}
	if _, err := f.Refresh(ctx, "totally-made-up-refresh-token"); err == nil {
		t.Fatal("a forged refresh token must be rejected")
	}
}
