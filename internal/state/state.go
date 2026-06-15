// Package state generates and compares unguessable values used for OAuth
// CSRF protection (state) and OIDC replay protection (nonce).
package state

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
)

// NewRandomString returns a cryptographically-random string carrying 256 bits
// of entropy (32 random bytes, base64url-encoded without padding = 43 chars).
// Suitable for both `state` and `nonce`.
func NewRandomString() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// ConstantTimeEqual reports whether a and b are equal using a comparison
// whose timing does not depend on the contents of the strings, preventing
// timing side-channels from revealing how many leading bytes matched.
// Note: like crypto/subtle.ConstantTimeCompare, it returns false immediately
// when the lengths differ, so the length of a and b is not protected.
func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
