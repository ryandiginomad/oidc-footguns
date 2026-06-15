package oidcverify

import "testing"

func TestCheckNonce(t *testing.T) {
	if err := CheckNonce("abc", "abc"); err != nil {
		t.Fatalf("matching nonce must pass: %v", err)
	}
	if err := CheckNonce("abc", "xyz"); err == nil {
		t.Fatal("mismatched nonce must be rejected")
	}
	// Empty on either side must be rejected (pins the || logic against a && typo).
	if err := CheckNonce("", ""); err == nil {
		t.Fatal("empty/empty nonce must be rejected")
	}
	if err := CheckNonce("abc", ""); err == nil {
		t.Fatal("empty token-side nonce must be rejected")
	}
	if err := CheckNonce("", "abc"); err == nil {
		t.Fatal("empty want-side nonce must be rejected")
	}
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
	// Empty configured issuer must fail loudly (misconfigured client).
	if err := CheckIssuer("", "https://idp.example"); err == nil {
		t.Fatal("empty configured issuer must be rejected")
	}
}
