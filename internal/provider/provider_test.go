package provider

import (
	"testing"
)

func TestGoogle_missingEnvFailsClosed(t *testing.T) {
	t.Setenv("GOOGLE_OAUTH_CLIENT_ID", "")
	t.Setenv("GOOGLE_OAUTH_CLIENT_SECRET", "")
	if _, err := Google("http://127.0.0.1:8080/callback"); err == nil {
		t.Fatal("missing Google credentials must fail closed, not build a half-configured flow")
	}
}

func TestGoogle_buildsFlowFromEnv(t *testing.T) {
	t.Setenv("GOOGLE_OAUTH_CLIENT_ID", "id-from-env.apps.googleusercontent.com")
	t.Setenv("GOOGLE_OAUTH_CLIENT_SECRET", "secret-from-env")

	f, err := Google("http://127.0.0.1:8080/callback")
	if err != nil {
		t.Fatalf("Google: %v", err)
	}
	if f.ClientID != "id-from-env.apps.googleusercontent.com" {
		t.Fatalf("client id must come from env, got %q", f.ClientID)
	}
	if f.ClientSecret != "secret-from-env" {
		t.Fatal("client secret must come from env")
	}
	if f.Issuer != GoogleIssuer || f.AuthURL != GoogleAuthURL || f.TokenURL != GoogleTokenURL {
		t.Fatal("Google flow must use Google's well-known endpoints")
	}
	// Must request the OIDC base scope so an id_token comes back.
	hasOpenID := false
	for _, s := range f.Scopes {
		if s == "openid" {
			hasOpenID = true
		}
	}
	if !hasOpenID {
		t.Fatal("Google flow must request the openid scope")
	}
}
