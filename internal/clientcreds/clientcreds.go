// Package clientcreds runs the OAuth 2.0 Client Credentials grant (RFC 6749 §4.4)
// for machine-to-machine auth. There is no user and no browser, so — unlike the
// authorization-code flow — there is NO id_token and NO user identity. Treating
// an M2M access token as a user login is a footgun; this package deliberately
// exposes no Subject/IDToken so callers cannot make that mistake.
package clientcreds

import (
	"context"
	"time"

	"golang.org/x/oauth2/clientcredentials"
)

// Config is a machine client's credentials and token endpoint.
type Config struct {
	ClientID     string
	ClientSecret string
	TokenURL     string
	Scopes       []string
}

// Result is a machine access token. No id_token / subject: the grant has no user.
type Result struct {
	AccessToken string
	TokenType   string
	Expiry      time.Time
}

// Token performs the client-credentials exchange using the official x/oauth2
// helper (which sends client_id/secret and grant_type=client_credentials).
func (c Config) Token(ctx context.Context) (*Result, error) {
	cc := &clientcredentials.Config{
		ClientID:     c.ClientID,
		ClientSecret: c.ClientSecret,
		TokenURL:     c.TokenURL,
		Scopes:       c.Scopes,
	}
	tok, err := cc.Token(ctx)
	if err != nil {
		return nil, err
	}
	return &Result{
		AccessToken: tok.AccessToken,
		TokenType:   tok.TokenType,
		Expiry:      tok.Expiry,
	}, nil
}
