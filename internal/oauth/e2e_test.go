package oauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/ryandiginomad/oidc-footguns/internal/mockidp"
)

// startIDP spins up the mock provider and returns it + base URL.
func startIDP(t *testing.T, clientID string) (*mockidp.IDP, string) {
	t.Helper()
	idp := mockidp.New(clientID)
	srv := httptest.NewServer(idp.Handler())
	t.Cleanup(srv.Close)
	idp.SetIssuer(srv.URL)
	return idp, srv.URL
}

func TestEndToEnd_happyPath(t *testing.T) {
	ctx := context.Background()
	clientID := "test-client"
	_, base := startIDP(t, clientID)

	provider, err := oidc.NewProvider(ctx, base)
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	verifier := provider.Verifier(&oidc.Config{ClientID: clientID})

	f := &Flow{
		ClientID:    clientID,
		AuthURL:     base + "/authorize",
		TokenURL:    base + "/token",
		RedirectURI: "http://127.0.0.1:0/callback",
		Scopes:      []string{"openid"},
		Issuer:      base,
	}
	req, err := f.Start()
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	// Simulate the browser hitting /authorize and following the redirect.
	cb := driveAuthorize(t, req.AuthCodeURL)

	res, err := f.Finish(ctx, req, cb, verifier)
	if err != nil {
		t.Fatalf("finish: %v", err)
	}
	if res.AccessToken == "" || res.IDToken == "" {
		t.Fatal("expected tokens on happy path")
	}
	if res.Subject != "user-123" {
		t.Fatalf("unexpected subject %q", res.Subject)
	}
}

// driveAuthorize performs the /authorize GET WITHOUT following redirects and
// parses the Location header the provider returns.
func driveAuthorize(t *testing.T, authURL string) CallbackParams {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Get(authURL)
	if err != nil {
		t.Fatalf("authorize GET: %v", err)
	}
	defer resp.Body.Close()
	loc := resp.Header.Get("Location")
	if loc == "" {
		t.Fatalf("no redirect Location from /authorize (status %d)", resp.StatusCode)
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("parse location: %v", err)
	}
	q := u.Query()
	return CallbackParams{
		Code:  q.Get("code"),
		State: q.Get("state"),
		Iss:   q.Get("iss"),
		Error: q.Get("error"),
	}
}
