package redirect

import "testing"

func TestAllowlist_exactMatchOnly(t *testing.T) {
	al := NewAllowlist([]string{"http://127.0.0.1:8080/callback"})

	if !al.Allowed("http://127.0.0.1:8080/callback") {
		t.Fatal("exact match must be allowed")
	}
	// Prefix / suffix / substring attacks must all be rejected.
	for _, bad := range []string{
		"http://127.0.0.1:8080/callback/../evil",
		"http://127.0.0.1:8080/callback.evil.com",
		"http://evil.com/http://127.0.0.1:8080/callback",
		"http://127.0.0.1:8080/callback?next=evil",
		"https://127.0.0.1:8080/callback", // scheme differs
		"",
	} {
		if al.Allowed(bad) {
			t.Fatalf("must reject non-exact: %q", bad)
		}
	}
}
