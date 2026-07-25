<!-- nav -->
prev: [« 02-footguns](./02-footguns.md) · [index](../README.md) · [next: glossary »](./glossary.md)
**English** · [繁體中文](../zh-Hant/03-architecture.md) · [简体中文](../zh-Hans/03-architecture.md)

# Chapter 3 — Architecture: how the code is put together

Chapters 1 and 2 answered *what* OAuth/OIDC are and *why* each defence exists. This
chapter answers a different question: **if you opened this repo cold, how would you
find your way around, and why is the code carved up the way it is?**

The short version: the project is a single OAuth/OIDC **Client** (relying party),
and every security-relevant decision has been given its own small package so that
the decision is easy to *find*, easy to *test in isolation*, and hard to get
*accidentally* wrong. A footgun you can only see by reading three files scattered
across a 500-line function is a footgun waiting to happen; a footgun that lives in
`internal/pkce` with its own test file is one you can reason about.

If you remember one sentence from this chapter: **the flow engine
(`internal/oauth`) is the conductor; every other `internal/*` package is one
instrument it plays, and the genuinely dangerous cryptography is handed off to a
maintained library on purpose.**

---

## 1. The client (relying party) structure

Everything here is a *client*. There is no product server, no user database, no
web framework — just the code that correctly drives an authorization-code + PKCE
flow (and a machine-to-machine flow) and safely handles what comes back. That
narrow focus is why the layout is small enough to hold in your head.

Here is the whole tree, with the one-line job of each piece:

```
cmd/oauthclient/         entry point — wires everything together, runs the demo
internal/
  oauth/                 the flow engine (Start / Finish / Refresh) — the conductor
  state/                 unguessable random values + constant-time compare
  pkce/                  S256-only PKCE pairs (no 'plain' — the downgrade isn't reachable)
  oidcverify/            the caller-side checks go-oidc does NOT do (nonce, callback iss)
  tokenstore/            token-at-rest: atomic 0600 file, refuses insecure perms
  clientcreds/           machine-to-machine grant — deliberately returns NO id_token
  provider/              pre-built Flow config for real providers (e.g. Google), env creds
  redirect/              exact-match redirect_uri allowlist (see §4 — not yet wired in)
  mockidp/               a real, signing OIDC provider used only for demo + hermetic tests
```

### `cmd/oauthclient` — the entry point and wiring

`main.go` is the only place where all the parts are assembled, and reading it is
the fastest way to understand the runtime shape. It has two modes, selected by a
flag:

- `-mode authcode` (default) runs the full browser flow: it starts the in-process
  mock provider, builds a `coreos/go-oidc` verifier against it, opens a localhost
  callback server on a **random** port (`127.0.0.1:0`), opens the browser to the
  authorization URL, waits for the redirect, then calls the flow engine and saves
  the tokens.
- `-mode m2m` runs the Client Credentials grant against the same mock provider
  configured as a confidential client — no browser, no user, no `id_token`.

Two details in `main.go` are worth noticing because they reflect the project's
values rather than being incidental:

1. **Secrets are masked when printed.** A tiny `mask()` helper turns
   `access-abc…xyz` into `abc…xyz` so the demo can narrate every step without a
   real token ever landing intact in your terminal scrollback or a screen
   recording.
2. **The callback handler is non-blocking.** A stray second callback (a refresh,
   a double-click) must never wedge the handler goroutine, so it does a
   `select { case ch <- …: default: }` send and moves on.

Everything security-critical, though, lives *below* `main.go` in `internal/`. The
entry point only wires; it does not itself decide anything about security.

### `internal/oauth` — the flow engine (the conductor)

This is the heart of the project. `flow.go` defines three types that model the
lifecycle of one flow:

- **`Flow`** — the *static* configuration for one client: `ClientID`,
  `ClientSecret`, `AuthURL`, `TokenURL`, `RedirectURI`, `Scopes`, and the expected
  `Issuer`. Build it once, reuse it.
- **`Request`** — the *per-flow* state that must survive between the redirect out
  and the redirect back: the `State`, `Nonce`, and PKCE `Verifier` generated for
  *this* login attempt, plus the `AuthCodeURL` to send the user to. This is
  precisely the "remember what I sent so I can check what comes back" state that
  the `state` and `nonce` defences depend on.
- **`Result`** — the outcome of a completed flow: the tokens plus the verified
  `Subject`.

The engine exposes three methods, and reading them in order *is* reading the flow
from Chapter 1:

- **`Start()`** asks `internal/state` for a fresh `state` and `nonce`, asks
  `internal/pkce` for an S256 pair, and uses `x/oauth2` to assemble the
  authorization URL with all three baked in.
- **`Finish()`** runs the checks in a deliberate order — reject on an
  authorization error, compare `state` (constant-time), check the callback `iss`,
  *then* exchange the code (sending the PKCE verifier), *then* verify the
  `id_token` signature via go-oidc, and *finally* check the `nonce`. The ordering
  is not cosmetic: cheap request-binding checks that need no network run before the
  token exchange, and the nonce check runs only *after* the signature is proven
  genuine (checking a claim on an unverified token would be meaningless).
- **`Refresh()`** exchanges a refresh token for a new access token and **adopts any
  rotated refresh token** the provider returns — the caller is told, in the type's
  doc comment, to persist the new one and discard the old, because reusing a
  rotated token is exactly the signal a provider uses to detect theft.

The flow engine does not *implement* the individual defences; it *orchestrates*
them. Each check it calls is one line delegating to a focused package below.

### The single-responsibility defence packages

Each of these is small on purpose. Small enough that its whole surface fits in one
screen, and its test file can exhaustively cover the pass path *and* every reject
path.

- **`internal/state`** — generates cryptographically random strings carrying 256
  bits of entropy (32 bytes, base64url) for both `state` and `nonce`, and provides
  `ConstantTimeEqual`, a timing-safe comparison built on `crypto/subtle`. Both the
  `state` check in the flow engine and the `nonce`/`iss` checks in `oidcverify`
  route through this one comparison so the timing-safety property is guaranteed in
  a single place rather than re-implemented (and mis-implemented) per call site.
- **`internal/pkce`** — produces **S256-only** verifier/challenge pairs using the
  official `x/oauth2` helpers. There is deliberately *no* `plain` option in the API
  at all; the downgrade footgun from Chapter 2 isn't defended against so much as
  made **structurally unreachable** — you cannot ask this package for the insecure
  variant because it doesn't exist.
- **`internal/oidcverify`** — the two checks the JWT library leaves to *you*:
  `CheckNonce` (does the `nonce` claim in the verified `id_token` match the one I
  generated for this request?) and `CheckIssuer` (does the callback's `iss`
  parameter match the issuer I started with — RFC 9207 mix-up defence?). Both
  **reject empty values**: a missing nonce or missing `iss` means the protection is
  *absent*, which is treated as a failure, not a pass.
- **`internal/tokenstore`** — token-at-rest handling. `Save` writes to a temp file
  in the same directory (created `0600`), `chmod`s it explicitly to dodge umask
  quirks, and `rename`s it into place — so the result is **atomically** `0600` even
  if a looser file existed before, and a crash never leaves a half-written token
  file. `Load` refuses outright to read a token file whose permissions are looser
  than `0600` (fail-closed — see §3).
- **`internal/clientcreds`** — the machine-to-machine Client Credentials grant. The
  design *is* the lesson: its `Result` type has **no `Subject` and no `IDToken`
  field**. Because there is no user in this grant, there is nothing that could be
  mistaken for a login. The "authorization vs. authentication" distinction from
  Chapter 1 is enforced here by the *type signature*, not by a comment asking you
  to be careful.
- **`internal/provider`** — builds a ready-to-use `oauth.Flow` for a real provider
  (Google's stable endpoints are hardcoded). Credentials are read **only from the
  environment**, and a missing one returns an error instead of a half-configured
  flow (fail-closed — see §3).
- **`internal/redirect`** — an **exact-match** `redirect_uri` allowlist (prefix and
  substring matching are bypassable and deliberately not offered). It is fully
  implemented and unit-tested, but is honestly **not yet wired into the flow
  engine** — see §4.

### `internal/mockidp` — the provider that makes it all self-contained

`mockidp` is not part of the client; it plays the **Authorization Server** so the
whole thing runs and tests with zero external setup. It is a genuinely correct
minimal provider: it generates a per-process RS256 key, signs real `id_token` JWTs,
and publishes a discovery document *and* a JWKS endpoint so that the *real*
`coreos/go-oidc` verifier can fetch its public key and validate tokens exactly as
it would against Google. It also enforces PKCE on the token endpoint and rotates
refresh tokens, so the adversarial tests have a real counterpart to push against.
Its role in the architecture is covered in §3.

---

## 2. What's hand-written vs. what's delegated

The most important architectural decision in the whole project is **what *not* to
write.** A security client is full of code you should never author yourself, and
full of code that only *you* can author because it depends on your application's
context. Drawing that line correctly is the difference between a safe client and a
subtly broken one.

The rule this project follows:

> Delegate the cryptography and the standardised, context-free verification to a
> maintained library. Hand-write only the request-binding checks that the library
> *cannot* do for you because they depend on state only your client holds.

### Delegated to `coreos/go-oidc` (and `x/oauth2`)

- **`id_token` signature verification** — fetching the provider's JWKS, matching
  the key ID, and checking the RSA/EC signature. This is where hand-rolled crypto
  goes to die: subtle mistakes (accepting `alg: none`, confusing signing and
  verification keys, mishandling key rotation) are silent and catastrophic.
- **Standard claim verification** — `aud`, `iss`, and `exp` on the `id_token`
  itself. In the flow engine this is a single `verifier.Verify(ctx, rawID)` call;
  a failure of any kind returns an error and the flow stops.
- **The code exchange, PKCE encoding, and refresh mechanics** — `golang.org/x/oauth2`
  builds the authorization URL, performs the `/token` exchange, encodes the S256
  PKCE parameters, and drives the refresh-token `TokenSource`. `clientcreds`
  likewise uses the library's `clientcredentials` helper for the M2M grant.

Delegating these is not laziness — it is the *safer* choice. A maintained library
gets security fixes; your fork of its crypto does not.

### Hand-written in this repo

These are the checks a library *cannot* do for you, because they compare what came
back against state that only your client generated for this specific login:

- **`nonce` binding** (`oidcverify.CheckNonce`) — go-oidc will confirm the token is
  genuine and unexpired, but only *you* know which nonce you put in *this* request.
  Binding the verified token to your request is the caller's job.
- **Callback `iss` check** (`oidcverify.CheckIssuer`, RFC 9207) — a mix-up defence
  that compares the issuer in the redirect against the one you started with. Again,
  only your client knows which AS it intended to talk to.
- **`state` / CSRF** (`state` + the compare in the flow engine) — generated before
  the redirect, checked on the callback. Pure client-side state.
- **PKCE as S256-only** (`pkce`) — the library *can* encode `plain`; the safety
  decision to *never* offer it is the hand-written part.
- **Token-at-rest** (`tokenstore`) — how and where tokens are persisted is entirely
  the client's responsibility; no OAuth library does this for you.

```mermaid
flowchart TD
  cmd["cmd/oauthclient<br/>entry point · wiring · demo"]

  subgraph engine["internal/oauth — flow engine (conductor)"]
    oauth["Start / Finish / Refresh"]
  end

  subgraph handwritten["hand-written defences"]
    state["internal/state<br/>random + constant-time compare"]
    pkce["internal/pkce<br/>S256-only pair"]
    oidcverify["internal/oidcverify<br/>nonce + callback iss"]
    tokenstore["internal/tokenstore<br/>0600 atomic file"]
    redirect["internal/redirect<br/>exact-match allowlist"]
  end

  subgraph delegated["delegated to maintained libraries"]
    gooidc["coreos/go-oidc<br/>JWT sig · aud · iss · exp · JWKS"]
    xoauth["golang.org/x/oauth2<br/>code exchange · PKCE encode · refresh"]
  end

  clientcreds["internal/clientcreds<br/>M2M grant — NO id_token"]
  provider["internal/provider<br/>real-provider config · env creds"]
  mockidp["internal/mockidp<br/>demo + hermetic-test provider"]

  cmd --> oauth
  cmd --> clientcreds
  cmd --> tokenstore
  cmd -->|builds verifier| gooidc
  cmd -. demo / test only .-> mockidp
  provider -->|builds Flow| oauth

  oauth --> state
  oauth --> pkce
  oauth --> oidcverify
  oauth --> xoauth
  oauth -->|verify id_token| gooidc
  oidcverify --> state
  clientcreds --> xoauth

  redirect -. not yet wired in §4 .-> oauth
```

The dashed line from `redirect` to the engine is drawn honestly: the allowlist
exists and is tested, but the engine does not yet call it (§4).

---

## 3. Design decisions

Two decisions shape how the whole thing behaves, and both are worth stating
plainly because they are easy to get wrong in a real codebase.

### The mock provider keeps the tests hermetic

`internal/mockidp` exists so that **the automated test suite never touches the
network.** A test that depends on `accounts.google.com` is slow, flaky, needs
secrets in CI, and breaks when someone else's service has a bad day — and worse, a
green run tells you as much about Google's uptime as about your own code.

The clever part is that the mock is not a stub returning canned strings. It is a
*real* signing provider: it mints an RSA key, signs genuine JWTs, and serves a JWKS
endpoint. That means the end-to-end test drives the **real** `coreos/go-oidc`
verifier — the exact code that runs against Google — through the exact same
signature-and-claims path. The adversarial tests can then use the mock's exposed
`SignIDToken` to *forge* tokens (wrong audience, replayed nonce, bad issuer) and
assert the client rejects every one. You get the fidelity of testing against a live
provider with none of the fragility. The one thing that *isn't* auto-tested is the
real Google endpoint itself — which is deliberate, and covered honestly in §4.

### Fail-closed everywhere

When something required is missing or looks wrong, the code **fails loudly rather
than limping along in a degraded, insecure state.** A few concrete instances:

- **Missing credentials.** `provider.Google` returns an error if
  `GOOGLE_OAUTH_CLIENT_ID` or `GOOGLE_OAUTH_CLIENT_SECRET` is unset, instead of
  building a half-configured flow that would attempt an unauthenticated request.
- **Missing request-binding values.** `oidcverify.CheckNonce` and `CheckIssuer`
  reject *empty* values outright: an absent `nonce` or `iss` means the protection
  is simply not there, which is a failure, not a pass.
- **Insecure token file.** `tokenstore.Load` refuses to read a token file whose
  permissions are looser than `0600`, rather than reading a world-readable secret
  and hoping for the best.
- **Any verification failure stops the flow.** A bad signature, wrong audience,
  expired token, mismatched state, or stale refresh token each returns an error out
  of the flow engine — there is no "continue anyway" path.

Fail-closed is the correct default for security code: the failure mode of "the user
sees an error and retries" is vastly preferable to "the user is silently logged in
as the wrong person."

---

## 4. Roadmap and honest limitations

This section is deliberately blunt. The project's whole premise is making footguns
*visible*, so pretending a partial defence is complete would defeat the point.
Three things are **not** what a first glance might assume:

- **The redirect allowlist is not wired into the flow engine yet.**
  `internal/redirect` implements an exact-match allowlist and it is unit-tested,
  but `internal/oauth` does **not** call it. Today the demo uses a fixed loopback
  redirect and enforcement relies on the *provider's* registered-redirect_uri
  match. Wiring the allowlist into the engine is a known, tracked limitation — the
  code comment in `flow.go` says so explicitly, and the dashed line in the §2
  diagram reflects it. Treat the "open redirect" row in the README's defence table
  with this caveat in mind.

- **Token-at-rest is a `0600` file, not an OS keychain.** `internal/tokenstore`
  does the file-based part carefully — atomic write, explicit `0600`, refusal to
  read looser perms — but a `0600` file is still a plaintext secret on disk.
  Production code should use the OS keychain (macOS Keychain, Windows Credential
  Manager, Linux Secret Service). The keychain backend is **planned**; the current
  store is a deliberate, documented trade-off for a self-contained, cross-platform
  demo, and the package's own doc comment says exactly that.

- **The live Google integration is a documented manual path, not an automated
  test.** `internal/provider` genuinely wires up Google, and the README walks you
  through running against it, but the automated suite **never contacts Google** —
  that is what keeps the tests hermetic (§3). The real-provider path is exercised by
  hand. An opt-in integration test gated behind an environment flag is a possible
  follow-up, not something that runs in CI today.

None of these undermine what the project *does* demonstrate; they are the honest
edges of an MVP whose priority was making the core request-binding and verification
footguns concrete and testable. Knowing exactly where the finished work stops is
itself part of reading security code well.

---

## Where you've landed

You now have the full map: `cmd/oauthclient` wires the parts; `internal/oauth`
conducts the flow; each `internal/*` package owns exactly one decision so it can be
found and tested in isolation; the dangerous cryptography is delegated to
`coreos/go-oidc` and `x/oauth2` on purpose; the request-binding checks that only a
client can make are hand-written; the mock provider keeps every test hermetic; the
whole thing fails closed; and three limitations are labelled honestly rather than
papered over.

From here, the [glossary](./glossary.md) is a quick lookup for any term, and
Chapters [1](./01-concepts.md) and [2](./02-footguns.md) are worth re-reading now
that you can see where each idea lives in the code.

---

<!-- nav -->
prev: [« 02-footguns](./02-footguns.md) · [index](../README.md) · [next: glossary »](./glossary.md)
**English** · [繁體中文](../zh-Hant/03-architecture.md) · [简体中文](../zh-Hans/03-architecture.md)
