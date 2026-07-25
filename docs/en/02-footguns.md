<!-- nav -->
prev: [« 01-concepts](./01-concepts.md) · [index](../README.md) · [next: 03-architecture »](./03-architecture.md)
**English** · [繁體中文](../zh-Hant/02-footguns.md) · [简体中文](../zh-Hans/02-footguns.md)

# Chapter 2 — The footguns, and how they're defended

Chapter 1 built the mental model: OAuth grants *access*, OIDC proves *identity*,
and the Authorization Code + PKCE flow is how a Client obtains tokens safely. This
chapter is the payoff. It takes each specific way a naive OAuth/OIDC client gets
compromised — the *footguns* — and shows the mistake, the attack it enables, the
defence this repo ships, and the test that proves the defence actually works.

Every subsection below follows the **same four-beat format**, so you can read them
in any order:

1. **What the footgun is** — the mistake, stated plainly.
2. **Why the naive version breaks** — a concrete attack scenario, not hand-waving.
3. **How the correct version defends** — what this repo does instead, with the
   real code path.
4. **How a test proves it** — the adversarial or unit test that would fail if the
   defence regressed, with a link to the file and function.

A note on honesty before we start. This project draws a hard line between "the
library does it" and "we do it by hand." Signature and standard-claim checks are
delegated to the maintained `coreos/go-oidc` library — hand-rolling JWT crypto is
*itself* a footgun (footgun 5). The hand-written defences are the request-binding
checks the library leaves to the caller. And where a defence is built but **not yet
wired into the live flow**, this chapter says so out loud (footgun 7). Roadmap is
never presented as done.

The adversarial tests referenced throughout live in
`internal/oauth/attack_test.go` and `internal/oauth/refresh_attack_test.go`; the
per-defence unit tests live next to each package.

---

## Footgun 1 — CSRF on the callback

**What the footgun is.** Your Client's callback URL (`/callback`) accepts any
authorization code that arrives, with no way to tell whether *this browser* is the
one that actually started the flow. The callback is a plain GET request; anyone can
craft a link to it.

**Why the naive version breaks.** This is *login CSRF* (also called account
fixation). The attacker starts a real OAuth flow using **their own** account, gets
as far as receiving a valid authorization code, but does not redeem it. Instead
they trick your already-logged-in browser into visiting your Client's callback URL
carrying the *attacker's* code (an image tag, a link, a redirect). Your Client sees
a well-formed callback, exchanges the code, and silently binds *your* session to
the *attacker's* account. From then on, everything you save — payment methods,
uploaded files, notes — flows into an account the attacker controls and can log
into later. You never notice: the login "worked."

**How the correct version defends.** Before the redirect, the Client generates an
unguessable `state` value and remembers it. The Authorization Server echoes `state`
back on the callback. The Client accepts the callback only if the returned `state`
matches what it stored — and it compares in *constant time* so the comparison can't
be probed with timing. Because the attacker cannot guess the `state` tied to your
browser's flow, their forged callback carries the wrong `state` and is rejected.

- Generation: `internal/state` → `NewRandomString()` produces 256 bits of entropy
  (32 random bytes from `crypto/rand`, base64url-encoded to 43 chars).
- Comparison: `internal/state` → `ConstantTimeEqual()` wraps
  `crypto/subtle.ConstantTimeCompare`.
- Enforcement: `internal/oauth` → `Flow.Finish()` rejects with
  `state mismatch: possible CSRF` before doing anything else with the code
  (`flow.go`, the `ConstantTimeEqual(req.State, cb.State)` guard).

**How a test proves it.** `TestAttack_stateMismatchRejected`
(`internal/oauth/attack_test.go`) drives a genuine authorization request, then
overwrites the returned `state` with `"tampered-state"` — exactly what a forged
callback looks like — and asserts `Finish` returns an error. At the unit level,
`TestConstantTimeEqual` (`internal/state/state_test.go`) pins the comparator's
behaviour, including that different-length inputs are unequal.

---

## Footgun 2 — id_token replay

**What the footgun is.** You verify that an `id_token` is genuinely signed by the
Authorization Server and then treat it as a fresh login. But a signature only
proves the token *was issued by the AS at some point* — not that it belongs to *the
login attempt happening right now*.

**Why the naive version breaks.** A signed `id_token` is a self-contained,
portable proof of identity. If an attacker captures a valid one — from a server
log, a shared device, a leaked back-up, a compromised proxy — they can present that
same correctly-signed token to your Client in a *brand-new* login attempt. Every
signature check passes, because the token really is genuine; it is simply being
*re-played*. Without a per-request binding, your Client cannot distinguish "the
user just authenticated" from "someone re-submitted last week's token."

**How the correct version defends.** The Client generates a fresh, unguessable
`nonce` per request and sends it at `/authorize`. The AS embeds it as a claim
inside the `id_token`. **After** the library has verified the token is genuine, the
Client checks that the `nonce` claim equals the value it generated for *this* flow.
A replayed token carries an old `nonce` that won't match, so it is rejected. The
check is deliberately caller-side: the JWT library confirms the token is authentic,
but binding it to *your* request is left to you — precisely the gap this project
exists to close. Empty nonces are treated as a failure, not a pass, so replay
protection can't be silently skipped.

- Check: `internal/oidcverify` → `CheckNonce(want, gotFromToken)` — rejects on
  empty *or* mismatched values, using the constant-time comparator.
- Ordering: `internal/oauth` → `Flow.Finish()` calls `verifier.Verify(...)`
  first, *then* `CheckNonce(req.Nonce, idt.Nonce)` — nonce is checked only on an
  already-verified token.

**How a test proves it.** `TestAttack_replayedNonceRejected`
(`internal/oauth/attack_test.go`) completes a real authorization step, then swaps
the flow's remembered nonce for `"a-different-nonce-than-the-token-carries"` —
simulating an `id_token` bound to a *different* request than the callback received
— and asserts `Finish` rejects it.

---

## Footgun 3 — PKCE downgrade

**What the footgun is.** PKCE (Proof Key for Code Exchange) ties the code exchange
to a secret only the original Client knows. RFC 7636 defines *two* methods: `S256`,
where the Client sends `BASE64URL(SHA256(verifier))`, and `plain`, where the
challenge simply *equals* the verifier with no hashing. A client that offers or
accepts `plain` — even as a "fallback" — has a downgrade footgun.

**Why the naive version breaks.** The whole point of PKCE is that an attacker who
intercepts the front-channel `code_challenge` still can't complete the exchange,
because they'd need the un-hashed `code_verifier`, which never travels the front
channel. With `plain`, the challenge *is* the verifier — so an attacker who
intercepts the challenge learns the verifier directly and can redeem a stolen
authorization code themselves. Offering `plain` alongside `S256` is enough to be
dangerous: a man-in-the-middle can strip the request down to `plain` and defeat the
protection.

**How the correct version defends.** The `internal/pkce` package produces
**S256-only** pairs and exposes *no `plain` option at all* — the downgrade isn't a
setting that's turned off, it's simply not reachable in the API. The package
delegates the hashing to the official `golang.org/x/oauth2` helpers
(`GenerateVerifier`, `S256ChallengeFromVerifier`), and `Pair.Method` is always the
string `"S256"`. The flow engine wires this in via `oauth2.S256ChallengeOption`
at `/authorize` and `oauth2.VerifierOption` at the token exchange
(`internal/oauth`, `Flow.Start` / `Flow.Finish`).

**How a test proves it.** Three tests in `internal/pkce/pkce_test.go` lock this
down: `TestNewPair_challengeIsS256OfVerifier` asserts the method is `"S256"` and —
critically — that the challenge is **not equal** to the verifier (which is exactly
what `plain` would produce); `TestChallengeMatchesRFC7636Vector` pins the output to
the official RFC 7636 Appendix B test vector, so any accidental change to the
hashing is caught; and at the flow level,
`TestAttack_wrongPKCEVerifierRejected` (`internal/oauth/attack_test.go`) confirms
the token endpoint rejects an exchange whose verifier doesn't match the challenge
sent earlier.

---

## Footgun 4 — Mix-up attack

**What the footgun is.** When a Client talks to **more than one** Authorization
Server (say, "Sign in with Google" *and* "Sign in with an enterprise IdP"), it must
know *which* AS a given callback came from. If it just assumes, an attacker who
controls or influences one AS can cross the wires between them.

**Why the naive version breaks.** This is the classic *mix-up attack*, and it
needs a diagram. The victim intends to log in via the honest AS (**AS-A**), but the
attacker operates a second server (**AS-Evil**) the Client also trusts. The
attacker maneuvers the victim so the authorization *request* goes to AS-A while the
Client is tricked into thinking the response came from AS-Evil — so it sends the
code (or the credentials for the exchange) to the *wrong* token endpoint. If the
Client redeems an AS-A code at AS-Evil's endpoint, the attacker harvests it; if it
redeems an attacker-supplied code at AS-A believing it's AS-Evil, the wires are
crossed the other way. Either way, the confusion about "which AS am I even talking
to?" is the vulnerability.

```mermaid
sequenceDiagram
  autonumber
  participant U as User (browser)
  participant C as Client (multi-AS)
  participant A as AS-A (honest)
  participant E as AS-Evil (attacker)

  Note over C: Client trusts BOTH AS-A and AS-Evil
  U->>C: Start login (attacker steers toward AS-Evil)
  C->>U: Redirect to AS-A /authorize
  U->>A: Authenticate at AS-A
  A->>U: Redirect back with a valid AS-A code
  U->>C: Callback — but WHICH AS issued this?
  Note over C: Naive client assumes AS-Evil →<br/>sends the AS-A code to AS-Evil's token endpoint
  C->>E: POST /token (AS-A's code)
  E-->>C: Attacker now holds a valid AS-A code
  Note over C: RFC 9207 fix: AS-A stamps iss=AS-A on the callback;<br/>Client rejects because iss != the AS it expected
```

**How the correct version defends.** RFC 9207 adds an `iss` (issuer) parameter to
the authorization *response* (the callback). The Client records which issuer it
initiated the flow with, and on the callback confirms the returned `iss` matches
that expected issuer *before* touching the code. A crossed-wire response carries the
wrong `iss` and is rejected.

- Check: `internal/oidcverify` → `CheckIssuer(want, gotFromCallback)` — rejects if
  the expected issuer is unset, if the callback omits `iss`, or if they don't match
  (constant-time), with `iss mismatch: possible mix-up attack`.
- Enforcement: `internal/oauth` → `Flow.Finish()` calls `CheckIssuer(f.Issuer,
  cb.Iss)` right after the `state` check and before the code exchange.

**How a test proves it.** `TestAttack_issMismatchRejected`
(`internal/oauth/attack_test.go`) drives a real authorization step, overwrites the
callback's `iss` with `"https://evil.example"`, and asserts `Finish` rejects it.

---

## Footgun 5 — id_token forgery

**What the footgun is.** An `id_token` is only proof of identity if you *verify*
it — its signature (proving the AS issued it and it wasn't altered), its `aud`
(proving it was minted for *your* `client_id`), its `iss` (the trusted issuer), and
its `exp` (not expired). Skipping any of these — or, worse, decoding the JWT and
trusting the claims without checking the signature — turns the `id_token` into an
attacker-editable text file.

**Why the naive version breaks.** JWTs are just base64url JSON with a signature
appended. If you read `sub` without verifying the signature, an attacker changes
`sub` to any user and logs in as them. If you verify the signature but skip `aud`,
an attacker replays an `id_token` minted for a *different* application against
yours. If you skip `exp`, stale identity claims are honoured forever.

**How the correct version defends — and why it's delegated.** This is the one
footgun the repo deliberately does **not** hand-roll, because **hand-rolling JWT
crypto is itself a footgun**: JWKS key rotation, algorithm confusion (`alg: none`,
RS256-vs-HS256), and constant-time signature checks are exactly where custom code
introduces new vulnerabilities. So signature, `aud`, `iss`, and `exp` verification
are delegated to the maintained `coreos/go-oidc` library. The **caller** builds a
`*oidc.IDTokenVerifier` from the provider (configured with the expected `client_id`
as audience) and passes it into `Flow.Finish`, which calls `verifier.Verify(ctx, rawID)`
in `internal/oauth`; any signature/aud/iss/exp failure returns an error and the flow
fails closed. Building the verifier caller-side (in `cmd/oauthclient` for the real
flow, and in each test's setup for the adversarial tests) is deliberate — it is what
lets the tests inject the mock provider's verifier. The
package doc for `internal/oidcverify` states this split explicitly: the library
owns the token's own validity, the caller owns request-binding (nonce, callback
iss).

**How a test proves it.** Two adversarial tests in
`internal/oauth/attack_test.go` exercise the delegated verifier directly:
`TestAttack_forgedSignatureRejected` mints an `id_token` signed with a *different*
RSA key that isn't in the provider's JWKS (even reusing the real `kid` header) and
asserts `verifier.Verify` rejects it; `TestAttack_wrongAudienceRejected` mints a
*correctly*-signed token for `"a-different-client"` and asserts the audience check
rejects it. Both are verified against the genuine `coreos/go-oidc` verifier, not a
stub.

---

## Footgun 6 — Token at rest

**What the footgun is.** Tokens have to be persisted somewhere between runs (an
access token, a refresh token, an `id_token`). If they land in a file that other
users on the machine can read, the tokens are compromised even though every
*protocol* step was correct.

**Why the naive version breaks.** A refresh token is a long-lived bearer
credential — whoever holds it can mint fresh access tokens. Writing tokens to a
world- or group-readable file (`0644`) means any other local user, any backup job,
any log-shipping agent can lift them. A subtler variant: writing the file
*non-atomically* can leave a partially-written or briefly world-readable file
during the write window, or leave a truncated file after a crash.

**How the correct version defends.** `internal/tokenstore` does three things:
(1) `Save` writes to a temp file created `0600` in the *same directory*, explicitly
`Chmod`s it `0600` (guarding against umask quirks), then `os.Rename`s it into
place — so the write is **atomic** and the result is always `0600` even if the
target already existed with looser permissions; (2) `Load` **refuses** to read a
file whose permissions are looser than `0600` (`perm&0o077 != 0`), failing closed
with an actionable error rather than silently trusting an exposed file. The package
doc is candid that an OS keychain is the stronger production choice — the `0600`
file is a deliberate, documented trade-off for a self-contained cross-platform demo
(this matches the README's roadmap).

**How a test proves it.** In `internal/tokenstore/tokenstore_test.go`:
`TestSave_writes0600` asserts a freshly-saved file is exactly `0600`;
`TestLoad_refusesInsecurePerms` chmods a file to `0644` and asserts `Load` errors;
and `TestSave_overwritesPreexistingLoosePermsTo0600` pre-creates a `0644` file and
asserts `Save` forces it back to `0600` — proving the atomic-rename path fixes an
already-exposed file rather than inheriting its perms.

---

## Footgun 7 — Open redirect

**What the footgun is.** The `redirect_uri` is where the authorization code is
delivered. If the Client (or AS) accepts redirect targets by *prefix*, *substring*,
or any fuzzy match, an attacker can craft a URL that passes the check but points
somewhere they control — and the code lands in the attacker's hands.

**Why the naive version breaks.** Fuzzy matching is endlessly bypassable.
`startswith("https://app.example/callback")` is beaten by
`https://app.example/callback.evil.com` or `https://app.example/callback/../evil`;
substring matching is beaten by `https://evil.com/https://app.example/callback`; a
query-string tack-on like `...?next=evil` slips past naive comparisons. Any of
these that the check accepts becomes an open redirect that leaks the code.

**How the correct version defends.** `internal/redirect` implements an
**exact-match allowlist**: a set membership test, nothing more. `Allowed(uri)`
returns true only if `uri` is byte-for-byte a member of the registered set (and the
empty string is always rejected). No prefix logic, no normalization, no substring —
the package doc states outright that prefix/substring matching is "bypassable and
forbidden."

> ⚠️ **Honest limitation.** The allowlist is implemented and unit-tested, but it is
> **not yet wired into the flow engine.** `internal/oauth` currently uses a fixed
> loopback `redirect_uri` and relies on the provider's own registered-redirect
> match; the package doc in `flow.go` says so directly, and the README lists wiring
> the allowlist into the flow as a known limitation / roadmap item. So this defence
> exists and is proven *in isolation* — it is not yet enforced end-to-end. Treat it
> as a ready-to-adopt component, not an active flow guard.

**How a test proves it.** `TestAllowlist_exactMatchOnly`
(`internal/redirect/redirect_test.go`) registers one exact URI, asserts it is
allowed, then feeds a battery of near-misses — `.../callback/../evil`,
`callback.evil.com`, the substring-embed attack, a `?next=evil` tack-on, a
scheme swap (`https` vs `http`), and the empty string — and asserts **every one**
is rejected.

---

## Footgun 8 — M2M token mistaken for a user login

**What the footgun is.** The Client Credentials grant is for
machine-to-machine auth: a service authenticating *as itself*, with no human and no
browser involved. It therefore issues **no `id_token`** and carries **no user
identity**. The footgun is treating the access token it returns as if a user had
logged in.

**Why the naive version breaks.** If your login code path accepts "I got an access
token" as "a user authenticated," an M2M token — which represents a *machine*, not a
person — can be fed into it. There is no `sub` to identify a user, so at best you
log in a phantom; at worst, if you fabricate an identity from machine-scoped
claims, you conflate a service account with a human session. This is the
"authorization vs. authentication" confusion from Chapter 1 in its most concrete
form.

**How the correct version defends.** `internal/clientcreds` makes the mistake
*structurally impossible* rather than merely discouraged. Its `Result` type has
only `AccessToken`, `TokenType`, and `Expiry` — there is **no `Subject`, no
`IDToken`, no claims field**. There is literally nothing in the return value to
mistake for a user identity. The grant runs via the official
`golang.org/x/oauth2/clientcredentials` helper. As Chapter 1 put it: if there was
no authentication, the code hands you nothing that looks like an identity.

**How a test proves it.** `TestResult_hasNoUserIdentity`
(`internal/clientcreds/attack_test.go`) uses reflection to assert the `Result`
struct exposes none of `IDToken`, `Subject`, `IDTokenClaims`, or `User` — so the
test *fails* the moment anyone adds such a field, locking the guarantee into the
type. Separately, `TestAttack_wrongSecretRejected` confirms the grant fails closed
when the client secret is wrong.

---

## Footgun 9 — Stale refresh token reuse

**What the footgun is.** Providers that practice *refresh token rotation* hand back
a **new** refresh token every time you refresh, and invalidate the old one. If your
Client keeps using the original refresh token after a rotation, it will fail — and,
importantly, replaying an already-rotated refresh token is a recognized signal of
token theft (a stolen token being used in parallel with the legitimate one).

**Why the naive version breaks.** Suppose your Client refreshes but ignores the new
refresh token in the response and keeps the one it started with. On the next
refresh, that token is stale — the provider rejects it, and your session breaks. The
deeper reason rotation exists: if an attacker steals a refresh token and uses it,
the rotation means either the attacker or the legitimate client will next present a
now-invalidated token, letting the provider *detect* the theft. A client that
clings to the old token both breaks itself and undermines that detection.

**How the correct version defends.** `internal/oauth` → `Flow.Refresh()` uses
`x/oauth2`'s `TokenSource`, which sends `grant_type=refresh_token`, and returns a
`RefreshResult` whose `RefreshToken` field carries **whatever the provider returned
— the rotated one**. The doc comment is explicit that callers MUST persist the
returned `RefreshToken` and discard the one they passed in. A rotated or otherwise
invalid token fails at `src.Token()` and the method fails closed.

**How a test proves it.** In `internal/oauth/refresh_attack_test.go`:
`TestAttack_staleRefreshRejected` runs a full flow, does a first refresh (which
rotates the token away), then attempts a *second* refresh with the now-stale
original token and asserts it is rejected — proving both that rotation happens and
that the old token is dead. `TestAttack_forgedRefreshRejected` asserts a
made-up refresh token is rejected outright.

---

## Recap

| # | Footgun | Defence | Proven by |
|---|---|---|---|
| 1 | CSRF on callback | unguessable `state` + constant-time compare | `TestAttack_stateMismatchRejected`, `TestConstantTimeEqual` |
| 2 | id_token replay | per-request `nonce`, caller-side check after verify | `TestAttack_replayedNonceRejected` |
| 3 | PKCE downgrade | S256-only; no `plain` in the API | `TestChallengeMatchesRFC7636Vector`, `TestNewPair_challengeIsS256OfVerifier` |
| 4 | Mix-up attack | callback `iss` check (RFC 9207) | `TestAttack_issMismatchRejected` |
| 5 | id_token forgery | signature/aud/iss/exp via `coreos/go-oidc` JWKS (delegated) | `TestAttack_forgedSignatureRejected`, `TestAttack_wrongAudienceRejected` |
| 6 | Token at rest | atomic `0600` write, refuses insecure perms | `TestSave_writes0600`, `TestLoad_refusesInsecurePerms` |
| 7 | Open redirect | exact-match allowlist — ⚠️ **built + tested, not yet wired into the flow** | `TestAllowlist_exactMatchOnly` |
| 8 | M2M token as user login | Client Credentials `Result` has no identity field | `TestResult_hasNoUserIdentity` |
| 9 | Stale refresh reuse | rotation: adopt new token, reject old | `TestAttack_staleRefreshRejected`, `TestAttack_forgedRefreshRejected` |

Run them all with `go test ./...`. Chapter 3 zooms out to the *architecture* — how
these packages compose, where the flow engine sits, and why the code is split the
way it is.

**→ [Chapter 3 — Architecture](./03-architecture.md)**

---

<!-- nav -->
prev: [« 01-concepts](./01-concepts.md) · [index](../README.md) · [next: 03-architecture »](./03-architecture.md)
**English** · [繁體中文](../zh-Hant/02-footguns.md) · [简体中文](../zh-Hans/02-footguns.md)
