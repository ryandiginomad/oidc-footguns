package clientcreds

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/ryandiginomad/oidc-footguns/internal/mockidp"
)

func TestClientCredentials_happyPath(t *testing.T) {
	ctx := context.Background()
	clientID := "machine-client"
	idp := mockidp.New(clientID)
	srv := httptest.NewServer(idp.Handler())
	t.Cleanup(srv.Close)
	idp.SetIssuer(srv.URL)
	idp.SetClientSecret("m2m-secret")

	cfg := Config{
		ClientID:     clientID,
		ClientSecret: "m2m-secret",
		TokenURL:     srv.URL + "/token",
		Scopes:       []string{"api.read"},
	}
	res, err := cfg.Token(ctx)
	if err != nil {
		t.Fatalf("client_credentials token: %v", err)
	}
	if res.AccessToken == "" {
		t.Fatal("expected a machine access token")
	}
	if res.TokenType == "" {
		t.Fatal("expected a token type")
	}
}
