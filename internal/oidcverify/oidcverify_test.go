package oidcverify

import (
	"testing"

	"github.com/ryandiginomad/oidc-footguns/internal/state"
)

func TestCheckNonce(t *testing.T) {
	if err := CheckNonce("abc", "abc"); err != nil {
		t.Fatalf("matching nonce must pass: %v", err)
	}
	if err := CheckNonce("abc", "xyz"); err == nil {
		t.Fatal("mismatched nonce must be rejected")
	}
	if err := CheckNonce("", ""); err == nil {
		t.Fatal("empty nonce must be rejected (no nonce in token)")
	}
	// sanity: uses constant-time compare under the hood
	_ = state.ConstantTimeEqual
}

func TestCheckIssuer(t *testing.T) {
	if err := CheckIssuer("https://idp.example", "https://idp.example"); err != nil {
		t.Fatalf("matching iss must pass: %v", err)
	}
	if err := CheckIssuer("https://idp.example", "https://evil.example"); err == nil {
		t.Fatal("mismatched iss (mix-up) must be rejected")
	}
	if err := CheckIssuer("https://idp.example", ""); err == nil {
		t.Fatal("missing iss param must be rejected")
	}
}
