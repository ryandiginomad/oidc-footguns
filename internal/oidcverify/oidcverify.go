// Package oidcverify centralises the verification steps coreos/go-oidc does NOT
// do for you: caller-side nonce validation and callback issuer (RFC 9207) check.
// Signature/aud/iss/exp of the id_token itself are delegated to go-oidc's
// Verifier (configured by the caller in the flow engine).
package oidcverify

import (
	"errors"

	"github.com/ryandiginomad/oidc-footguns/internal/state"
)

// CheckNonce verifies the nonce claim from a verified id_token matches the
// nonce we generated for this request. Empty values are rejected: a missing
// nonce means replay protection is absent.
func CheckNonce(want, gotFromToken string) error {
	if want == "" || gotFromToken == "" {
		return errors.New("nonce missing: cannot confirm replay protection")
	}
	if !state.ConstantTimeEqual(want, gotFromToken) {
		return errors.New("nonce mismatch: possible id_token replay")
	}
	return nil
}

// CheckIssuer verifies the `iss` query parameter returned to the redirect URI
// matches the issuer we initiated the flow with (RFC 9207 mix-up defence).
func CheckIssuer(want, gotFromCallback string) error {
	if want == "" {
		return errors.New("issuer not configured: cannot verify callback iss")
	}
	if gotFromCallback == "" {
		return errors.New("iss missing from callback: cannot defend against mix-up")
	}
	if !state.ConstantTimeEqual(want, gotFromCallback) {
		return errors.New("iss mismatch: possible mix-up attack")
	}
	return nil
}
