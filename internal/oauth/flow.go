// Package oauth is the authorization-code + PKCE flow engine. It composes the
// hand-written footgun defences (state CSRF, nonce replay, RFC 9207 issuer
// mix-up) with x/oauth2 (exchange + S256 PKCE) and coreos/go-oidc (id_token
// signature/aud/iss/exp verification).
//
// Note: redirect_uri uses a fixed loopback address; the internal/redirect
// allowlist is intentionally NOT wired into this MVP flow engine (enforcement
// currently relies on the provider's registered-redirect_uri match). Wiring it
// in is tracked as a known limitation.
package oauth

import (
	"context"
	"errors"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/ryandiginomad/oidc-footguns/internal/oidcverify"
	"github.com/ryandiginomad/oidc-footguns/internal/pkce"
	"github.com/ryandiginomad/oidc-footguns/internal/state"
)

// Flow holds static config for one client.
type Flow struct {
	ClientID     string
	ClientSecret string // non-empty = confidential client (sent to token endpoint)
	AuthURL      string
	TokenURL     string
	RedirectURI  string
	Scopes       []string
	Issuer       string // expected issuer (for RFC 9207 callback iss check)
}

// Request is the per-flow state we must remember between Start and Finish.
type Request struct {
	State       string
	Nonce       string
	Verifier    string
	AuthCodeURL string
}

// Result is the outcome of a completed flow.
type Result struct {
	AccessToken  string
	RefreshToken string
	IDToken      string
	Subject      string
}

func (f *Flow) oauthConfig() *oauth2.Config {
	return &oauth2.Config{
		ClientID:     f.ClientID,
		ClientSecret: f.ClientSecret,
		RedirectURL:  f.RedirectURI,
		Scopes:       f.Scopes,
		Endpoint:     oauth2.Endpoint{AuthURL: f.AuthURL, TokenURL: f.TokenURL},
	}
}

// Start produces state, nonce, PKCE pair, and the authorization URL.
func (f *Flow) Start() (*Request, error) {
	st, err := state.NewRandomString()
	if err != nil {
		return nil, err
	}
	no, err := state.NewRandomString()
	if err != nil {
		return nil, err
	}
	p := pkce.New()
	u := f.oauthConfig().AuthCodeURL(
		st,
		oauth2.S256ChallengeOption(p.Verifier),
		oidc.Nonce(no),
	)
	return &Request{State: st, Nonce: no, Verifier: p.Verifier, AuthCodeURL: u}, nil
}

// CallbackParams is what the redirect handler extracts from the callback URL.
type CallbackParams struct {
	Code  string
	State string
	Iss   string
	Error string
}

// Finish validates the callback, exchanges the code, and verifies the id_token.
// verifier is built by the caller from the provider (so tests can inject the
// mock provider's verifier).
func (f *Flow) Finish(ctx context.Context, req *Request, cb CallbackParams, verifier *oidc.IDTokenVerifier) (*Result, error) {
	if cb.Error != "" {
		return nil, errors.New("authorization error: " + cb.Error)
	}
	if !state.ConstantTimeEqual(req.State, cb.State) {
		return nil, errors.New("state mismatch: possible CSRF")
	}
	if err := oidcverify.CheckIssuer(f.Issuer, cb.Iss); err != nil {
		return nil, err
	}
	tok, err := f.oauthConfig().Exchange(ctx, cb.Code, oauth2.VerifierOption(req.Verifier))
	if err != nil {
		return nil, err
	}
	rawID, ok := tok.Extra("id_token").(string)
	if !ok || rawID == "" {
		return nil, errors.New("no id_token in token response")
	}
	idt, err := verifier.Verify(ctx, rawID)
	if err != nil {
		return nil, err // signature/aud/iss/exp failures land here (fail-closed)
	}
	if err := oidcverify.CheckNonce(req.Nonce, idt.Nonce); err != nil {
		return nil, err
	}
	return &Result{
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		IDToken:      rawID,
		Subject:      idt.Subject,
	}, nil
}

// RefreshResult is the outcome of a refresh-token exchange. Callers MUST persist
// RefreshToken and discard the token they passed in: providers that rotate
// refresh tokens invalidate the old one, and reusing it signals theft.
type RefreshResult struct {
	AccessToken  string
	RefreshToken string
	Expiry       time.Time
}

// Refresh exchanges a refresh token for a new access token, adopting any rotated
// refresh token the provider returns. It uses x/oauth2's TokenSource, which
// sends grant_type=refresh_token with the client's credentials.
func (f *Flow) Refresh(ctx context.Context, refreshToken string) (*RefreshResult, error) {
	if refreshToken == "" {
		return nil, errors.New("refresh: empty refresh token")
	}
	src := f.oauthConfig().TokenSource(ctx, &oauth2.Token{RefreshToken: refreshToken})
	tok, err := src.Token()
	if err != nil {
		return nil, err // a rotated/stale token fails here (fail-closed)
	}
	return &RefreshResult{
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		Expiry:       tok.Expiry,
	}, nil
}
