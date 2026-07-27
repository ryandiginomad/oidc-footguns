# oidc-footguns

> 📚 Full guide (English · 繁體中文) → [docs/](docs/) — learn OAuth/OIDC from scratch and how each footgun is defended.

A correct-by-default OAuth 2.0 / OIDC **client** (relying party) in Go — built to make the common OAuth/OIDC footguns visible and defended. Authorization-code + PKCE against a self-contained mock provider; no external setup to run.

## Run

```bash
go run ./cmd/oauthclient
```

This starts an in-process mock OIDC provider, runs the full authorization-code + PKCE flow, and saves tokens to `demo.tokens.json` (0600). Each step is printed with secrets masked.

### Machine-to-machine (Client Credentials)

```bash
go run ./cmd/oauthclient -mode m2m
```

Runs the Client Credentials grant against the built-in mock provider configured
as a confidential client. There is no browser and no user — and therefore no
`id_token`. Code that expects a user identity from this grant is a footgun the
package structurally prevents (the result type has no subject/id_token field).

### Use a real provider (Google)

The client is plug-in-ready for a live provider. To run it against Google:

1. In the [Google Cloud Console](https://console.cloud.google.com/apis/credentials),
   create an **OAuth client ID** of type *Desktop app* (or *Web application*).
2. Add `http://127.0.0.1:8080/callback` as an authorized redirect URI.
3. Export the credentials (never commit them):

   ```bash
   export GOOGLE_OAUTH_CLIENT_ID="...apps.googleusercontent.com"
   export GOOGLE_OAUTH_CLIENT_SECRET="..."
   ```

4. Build the Google flow with `provider.Google("http://127.0.0.1:8080/callback")`
   and drive it exactly like the mock flow. Credentials are read only from the
   environment; a missing one fails closed.

> The automated test suite never contacts Google — provider integration is a
> documented, user-run path so the tests stay fully hermetic.

## The footguns, and how they're defended

| Footgun | Defence | Where |
|---|---|---|
| CSRF on callback | unguessable `state`, constant-time compare | `internal/state`, `internal/oauth` |
| id_token replay | `nonce` bound to request, caller-side check | `internal/oidcverify` |
| PKCE downgrade | S256 only; no `plain` offered | `internal/pkce` |
| Mix-up attack | callback `iss` checked (RFC 9207) | `internal/oidcverify` |
| id_token forgery | signature / `aud` / `iss` / `exp` via `coreos/go-oidc` JWKS | `internal/oauth → coreos/go-oidc` |
| Token at rest | atomic, fsynced 0600 write, refuses insecure perms | `internal/tokenstore` |
| Open redirect | exact-match `redirect_uri` allowlist (see limitations) | `internal/redirect` |
| M2M token mistaken for a user login | Client Credentials grant returns NO id_token by design | `internal/clientcreds` |
| Stale refresh token reuse | rotation: adopt the new refresh token, reject the old | `internal/oauth` (`Refresh`) + `internal/mockidp` |

Signature and standard-claim verification is delegated to the maintained `coreos/go-oidc` library — hand-rolling JWT crypto is itself a footgun. The hand-written defences are the request-binding checks the library leaves to the caller (`nonce`, callback `iss`), plus `state`, PKCE-S256, and token-at-rest handling.

## Tests

```bash
go test ./...
```

- **Unit tests** cover each hand-written defence (`state`, `pkce`, `redirect`, `oidcverify`) with both pass and reject paths (e.g. PKCE is pinned to the RFC 7636 test vector).
- **End-to-end test** runs the real flow against the in-process mock provider through the genuine `coreos/go-oidc` verifier.
- **Adversarial tests** (`internal/oauth/attack_test.go`) feed tampered state, mix-up issuer, forged signature, replayed nonce, and wrong audience — and assert every one is **rejected**.

## Known limitations / roadmap

- The `internal/redirect` exact-match allowlist is implemented and unit-tested but **not yet wired into the flow engine** — wiring it in is planned.
- Token-at-rest uses an atomic 0600 file, fsynced on both the file and its directory. Production should use an OS keychain — planned.
- A live Google integration is wired (`internal/provider`) and documented above, but is exercised manually; an opt-in integration test gated behind an env flag is a possible follow-up.

## Requirements

Go 1.25+ (required by `coreos/go-oidc/v3`).
