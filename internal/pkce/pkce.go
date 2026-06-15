// Package pkce produces S256-only PKCE parameters (RFC 7636). The package
// deliberately offers no 'plain' method: downgrade to plain defeats PKCE.
package pkce

import "golang.org/x/oauth2"

// Pair is a PKCE verifier/challenge pair. Method is always "S256".
type Pair struct {
	Verifier  string
	Challenge string
	Method    string
}

// New returns a fresh S256 PKCE pair using the official x/oauth2 helpers.
func New() (Pair, error) {
	v := oauth2.GenerateVerifier()
	return Pair{
		Verifier:  v,
		Challenge: oauth2.S256ChallengeFromVerifier(v),
		Method:    "S256",
	}, nil
}

// ChallengeFromVerifier derives the S256 challenge for a given verifier.
func ChallengeFromVerifier(verifier string) string {
	return oauth2.S256ChallengeFromVerifier(verifier)
}
