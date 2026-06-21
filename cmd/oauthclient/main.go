// Command oauthclient runs an authorization-code + PKCE OIDC flow (default)
// or a Client Credentials machine-to-machine flow (-mode m2m) against the
// built-in mock provider, printing each step with secrets masked.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/ryandiginomad/oidc-footguns/internal/clientcreds"
	"github.com/ryandiginomad/oidc-footguns/internal/mockidp"
	"github.com/ryandiginomad/oidc-footguns/internal/oauth"
	"github.com/ryandiginomad/oidc-footguns/internal/tokenstore"
)

func mask(s string) string {
	if len(s) <= 8 {
		return "********"
	}
	return s[:4] + "…" + s[len(s)-4:]
}

func main() {
	mode := flag.String("mode", "authcode", "flow to demo: authcode | m2m")
	flag.Parse()

	var err error
	switch *mode {
	case "authcode":
		err = runAuthCode()
	case "m2m":
		err = runM2M()
	default:
		fmt.Fprintf(os.Stderr, "unknown -mode %q (want authcode | m2m)\n", *mode)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func runAuthCode() error {
	ctx := context.Background()
	clientID := "demo-client"

	// 1. Start the built-in mock provider.
	idp := mockidp.New(clientID)
	idpSrv := httptest.NewServer(idp.Handler())
	defer idpSrv.Close()
	idp.SetIssuer(idpSrv.URL)
	fmt.Println("→ mock OIDC provider at", idpSrv.URL)

	provider, err := oidc.NewProvider(ctx, idpSrv.URL)
	if err != nil {
		return err
	}
	verifier := provider.Verifier(&oidc.Config{ClientID: clientID})

	// 2. Start localhost callback server on a random port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	redirectURI := fmt.Sprintf("http://%s/callback", ln.Addr().String())

	f := &oauth.Flow{
		ClientID: clientID, AuthURL: idpSrv.URL + "/authorize", TokenURL: idpSrv.URL + "/token",
		RedirectURI: redirectURI, Scopes: []string{"openid"}, Issuer: idpSrv.URL,
	}
	req, err := f.Start()
	if err != nil {
		return err
	}
	fmt.Printf("→ generated state=%s nonce=%s pkce_verifier=%s (S256)\n",
		mask(req.State), mask(req.Nonce), mask(req.Verifier))

	cbCh := make(chan oauth.CallbackParams, 1)
	srv := &http.Server{Handler: callbackHandler(cbCh)}
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			fmt.Fprintln(os.Stderr, "callback server error:", err)
		}
	}()
	defer srv.Close()

	// 3. Open the browser to the auth URL.
	fmt.Println("→ opening browser to authorize…")
	if err := openBrowser(req.AuthCodeURL); err != nil {
		fmt.Println("  (couldn't open a browser automatically; open this URL manually:)")
		fmt.Println("  " + req.AuthCodeURL)
	}

	// 4. Wait for callback.
	var cb oauth.CallbackParams
	select {
	case cb = <-cbCh:
	case <-time.After(60 * time.Second):
		return fmt.Errorf("timed out waiting for callback")
	}
	fmt.Printf("→ callback received: code=%s state=%s iss=%s\n",
		mask(cb.Code), mask(cb.State), cb.Iss)

	// 5. Finish: validate + exchange + verify.
	res, err := f.Finish(ctx, req, cb, verifier)
	if err != nil {
		return err
	}
	fmt.Printf("→ flow OK. subject=%s access_token=%s\n", res.Subject, mask(res.AccessToken))

	// 6. Persist tokens 0600.
	path := "demo.tokens.json"
	if err := tokenstore.Save(path, tokenstore.Tokens{
		AccessToken: res.AccessToken, RefreshToken: res.RefreshToken, IDToken: res.IDToken,
	}); err != nil {
		return err
	}
	fmt.Println("→ tokens saved 0600 to", path)
	return nil
}

// runM2M demonstrates the Client Credentials grant against the built-in mock
// provider configured as a confidential client. No browser, no id_token.
func runM2M() error {
	ctx := context.Background()
	clientID := "demo-machine"
	secret := "demo-m2m-secret"

	idp := mockidp.New(clientID)
	idpSrv := httptest.NewServer(idp.Handler())
	defer idpSrv.Close()
	idp.SetIssuer(idpSrv.URL)
	idp.SetClientSecret(secret)
	fmt.Println("→ mock OIDC provider at", idpSrv.URL, "(confidential client)")

	cfg := clientcreds.Config{
		ClientID:     clientID,
		ClientSecret: secret,
		TokenURL:     idpSrv.URL + "/token",
		Scopes:       []string{"api.read"},
	}
	res, err := cfg.Token(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("→ M2M token OK. access_token=%s type=%s (no id_token: there is no user)\n",
		mask(res.AccessToken), res.TokenType)
	return nil
}

func callbackHandler(ch chan<- oauth.CallbackParams) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		// Non-blocking send: only the first callback is consumed; a stray
		// second callback must not block this handler goroutine forever.
		select {
		case ch <- oauth.CallbackParams{
			Code: q.Get("code"), State: q.Get("state"), Iss: q.Get("iss"), Error: q.Get("error"),
		}:
		default:
		}
		fmt.Fprintln(w, "You may close this tab and return to the terminal.")
	})
	return mux
}

func openBrowser(raw string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", raw).Start()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", raw).Start()
	default:
		return exec.Command("xdg-open", raw).Start()
	}
}
