# oidc-footguns

A correct-by-default OAuth 2.0 / OIDC **client** (relying party) in Go — built to make the common OAuth/OIDC footguns visible and defended. Authorization-code + PKCE against a self-contained mock provider; no external setup to run.

## Run

```bash
go run ./cmd/oauthclient
```

This starts an in-process mock OIDC provider, runs the full authorization-code + PKCE flow, and saves tokens to `demo.tokens.json` (0600). Each step is printed with secrets masked.

## The footguns, and how they're defended

| Footgun | Defence | Where |
|---|---|---|
| CSRF on callback | unguessable `state`, constant-time compare | `internal/state`, `internal/oauth` |
| id_token replay | `nonce` bound to request, caller-side check | `internal/oidcverify` |
| PKCE downgrade | S256 only; no `plain` offered | `internal/pkce` |
| Mix-up attack | callback `iss` checked (RFC 9207) | `internal/oidcverify` |
| id_token forgery | signature / `aud` / `iss` / `exp` via `coreos/go-oidc` JWKS | `internal/oauth → coreos/go-oidc` |
| Token at rest | atomic 0600 write, refuses insecure perms | `internal/tokenstore` |
| Open redirect | exact-match `redirect_uri` allowlist (see limitations) | `internal/redirect` |

Signature and standard-claim verification is delegated to the maintained `coreos/go-oidc` library — hand-rolling JWT crypto is itself a footgun. The hand-written defences are the request-binding checks the library leaves to the caller (`nonce`, callback `iss`), plus `state`, PKCE-S256, and token-at-rest handling.

## Tests

```bash
go test ./...
```

- **Unit tests** cover each hand-written defence (`state`, `pkce`, `redirect`, `oidcverify`) with both pass and reject paths (e.g. PKCE is pinned to the RFC 7636 test vector).
- **End-to-end test** runs the real flow against the in-process mock provider through the genuine `coreos/go-oidc` verifier.
- **Adversarial tests** (`internal/oauth/attack_test.go`) feed tampered state, mix-up issuer, forged signature, replayed nonce, and wrong audience — and assert every one is **rejected**.

## Known limitations / roadmap

- The `internal/redirect` exact-match allowlist is implemented and unit-tested but **not yet wired into the flow engine** — the CLI uses a fixed loopback `redirect_uri`, and enforcement currently relies on the provider's registered-redirect match. Wiring the allowlist into the flow is planned.
- Token-at-rest uses an atomic 0600 file. Production should use an OS keychain (macOS Keychain / Windows Credential Manager / Linux Secret Service) — planned.
- Confidential-client profile, the Client Credentials grant (machine-to-machine), and a live Google provider integration are planned (phase 2).

## Requirements

Go 1.25+ (required by `coreos/go-oidc/v3`).
