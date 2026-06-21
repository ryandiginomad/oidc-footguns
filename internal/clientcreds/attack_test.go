package clientcreds

import (
	"context"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/ryandiginomad/oidc-footguns/internal/mockidp"
)

// Wrong client_secret must be rejected by the token endpoint (fail-closed).
func TestAttack_wrongSecretRejected(t *testing.T) {
	ctx := context.Background()
	clientID := "machine-client"
	idp := mockidp.New(clientID)
	srv := httptest.NewServer(idp.Handler())
	t.Cleanup(srv.Close)
	idp.SetIssuer(srv.URL)
	idp.SetClientSecret("m2m-secret")

	cfg := Config{
		ClientID:     clientID,
		ClientSecret: "WRONG",
		TokenURL:     srv.URL + "/token",
		Scopes:       []string{"api.read"},
	}
	if _, err := cfg.Token(ctx); err == nil {
		t.Fatal("client_credentials with a wrong secret must fail")
	}
}

// Result must not carry a user identity: the Client Credentials grant has no
// user, so an id_token/subject field would invite treating an M2M token as a
// login. This test fails if such a field is ever added.
func TestResult_hasNoUserIdentity(t *testing.T) {
	ty := reflect.TypeOf(Result{})
	for _, banned := range []string{"IDToken", "Subject", "IDTokenClaims", "User"} {
		if _, ok := ty.FieldByName(banned); ok {
			t.Fatalf("Result must not expose %q: M2M has no user identity", banned)
		}
	}
}
