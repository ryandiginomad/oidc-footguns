package pkce

import (
	"strings"
	"testing"
)

func TestNewPair_challengeIsS256OfVerifier(t *testing.T) {
	p := New()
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
	// Cross-check: the pair's challenge must equal S256 of its own verifier.
	if p.Challenge != ChallengeFromVerifier(p.Verifier) {
		t.Fatal("challenge is not the S256 of the verifier")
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

func TestChallengeMatchesRFC7636Vector(t *testing.T) {
	// RFC 7636 Appendix B official test vector.
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	const wantChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if got := ChallengeFromVerifier(verifier); got != wantChallenge {
		t.Fatalf("RFC 7636 vector mismatch:\n got  %q\n want %q", got, wantChallenge)
	}
}
