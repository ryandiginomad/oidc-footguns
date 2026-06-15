// Package state generates and compares unguessable values used for OAuth
// CSRF protection (state) and OIDC replay protection (nonce).
package state

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
)

// NewRandomString returns a 32-byte cryptographically-random value,
// base64url-encoded without padding. Suitable for both `state` and `nonce`.
func NewRandomString() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// ConstantTimeEqual reports whether a and b are equal, without leaking
// length-independent timing information about matching prefixes.
func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
