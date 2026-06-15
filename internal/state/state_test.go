package state

import (
	"strings"
	"testing"
)

func TestNewRandomString_lengthAndUniqueness(t *testing.T) {
	a, err := NewRandomString()
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(a) != 43 { // 32 bytes base64url (no pad) = 43 chars
		t.Fatalf("token too short: %d", len(a))
	}
	if strings.ContainsAny(a, "+/=") {
		t.Fatalf("output must be URL-safe (no + / =): %q", a)
	}
	b, _ := NewRandomString()
	if a == b {
		t.Fatal("two generated values must differ")
	}
}

func TestConstantTimeEqual(t *testing.T) {
	if !ConstantTimeEqual("abc", "abc") {
		t.Fatal("equal strings must compare equal")
	}
	if ConstantTimeEqual("abc", "abd") {
		t.Fatal("different strings must not compare equal")
	}
	if ConstantTimeEqual("abc", "ab") {
		t.Fatal("different-length strings must not compare equal")
	}
}
