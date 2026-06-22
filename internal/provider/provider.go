// Package provider builds *oauth.Flow values pre-configured for real OIDC
// providers. Credentials come ONLY from the environment — never hardcoded — and
// a missing credential fails closed rather than producing a half-configured
// flow. The test suite never contacts these providers; integration is a
// documented, user-run path (see README).
package provider

import (
	"errors"
	"os"

	"github.com/ryandiginomad/oidc-footguns/internal/oauth"
)

// Google's well-known OIDC endpoints (stable; mirrors its discovery document).
const (
	GoogleIssuer   = "https://accounts.google.com"
	GoogleAuthURL  = "https://accounts.google.com/o/oauth2/v2/auth"
	GoogleTokenURL = "https://oauth2.googleapis.com/token"
)

// Google builds an auth-code+PKCE flow for Google, reading the client id/secret
// from GOOGLE_OAUTH_CLIENT_ID / GOOGLE_OAUTH_CLIENT_SECRET. It errors if either
// is unset so a misconfigured deployment fails loudly instead of silently
// attempting an unauthenticated flow.
func Google(redirectURI string) (*oauth.Flow, error) {
	id := os.Getenv("GOOGLE_OAUTH_CLIENT_ID")
	secret := os.Getenv("GOOGLE_OAUTH_CLIENT_SECRET")
	if id == "" || secret == "" {
		return nil, errors.New("provider.Google: set GOOGLE_OAUTH_CLIENT_ID and GOOGLE_OAUTH_CLIENT_SECRET")
	}
	return &oauth.Flow{
		ClientID:     id,
		ClientSecret: secret,
		AuthURL:      GoogleAuthURL,
		TokenURL:     GoogleTokenURL,
		RedirectURI:  redirectURI,
		Scopes:       []string{"openid", "email", "profile"},
		Issuer:       GoogleIssuer,
	}, nil
}
