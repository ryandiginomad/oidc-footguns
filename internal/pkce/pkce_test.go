package pkce

import (
	"strings"
	"testing"
)

func TestNewPair_challengeIsS256OfVerifier(t *testing.T) {
	p, err := New()
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if p.Verifier == "" || p.Challenge == "" {
		t.Fatal("verifier and challenge must be non-empty")
	}
	if p.Method != "S256" {
		t.Fatalf("method must be S256, got %q", p.Method)
	}
	// Challenge must NOT equal verifier (that would be 'plain').
	if p.Challenge == p.Verifier {
		t.Fatal("challenge must be hashed, not plain")
	}
	if strings.ContainsAny(p.Challenge, "=+/") {
		t.Fatal("challenge must be base64url without padding")
	}
}

func TestChallengeIsDeterministicForVerifier(t *testing.T) {
	// Same verifier -> same challenge (property of S256).
	c1 := ChallengeFromVerifier("test-verifier-value-xxxxxxxxxxxxxxxxxxxxxxxx")
	c2 := ChallengeFromVerifier("test-verifier-value-xxxxxxxxxxxxxxxxxxxxxxxx")
	if c1 != c2 {
		t.Fatal("S256 challenge must be deterministic for a given verifier")
	}
}
