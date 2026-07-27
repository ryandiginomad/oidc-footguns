<!-- nav -->
**English** · [繁體中文](../zh-Hant/03-architecture.md)
prev: [« 02-footguns](./02-footguns.md) · [index](../README.md) · [next: glossary »](./glossary.md)

# Chapter 3: How the code is laid out

Every check in chapter 2 could have gone into one function. Generate the values, build the URL, catch the callback, compare, exchange, verify, save the tokens. Three hundred lines in a single file, and every test in the suite would still pass.

Come back to that file in six months with one question: is the nonce still being compared? Nothing smaller than the whole function answers it. The comparison you are hunting sits as one `if` in the middle of exchange plumbing, and if a refactor dropped it last March, the screen looks exactly as it did before. All nine holes in chapter 2 share that property. Each is invisible at the precise spot where it is missing, and the test that would have caught the deletion is the one nobody thought to write.

So the code is cut the other way. One decision per package, a test file beside each, and a single engine that calls them in a fixed order. `internal/pkce` runs to twenty-seven lines including its imports and doc comments. It is a package anyway, because a defence with an address is a defence somebody can go and check on.

```
cmd/oauthclient/   entry point: wires the parts together, runs the demo
internal/
  oauth/           the flow engine: Start / Finish / Refresh
  state/           256-bit random values, constant-time comparison
  pkce/            S256-only verifier/challenge pairs
  oidcverify/      the two checks go-oidc leaves to its caller
  tokenstore/      atomic 0600 token file, refuses loose permissions
  clientcreds/     machine-to-machine grant, carries no id_token
  provider/        Google's endpoints, credentials from the environment
  redirect/        exact-match redirect_uri allowlist (not wired in, see §4)
  mockidp/         a signing OIDC provider for the demo and the tests
```

No product server in that list. No user database, no session layer, no web framework. What is here is a client in OAuth's sense: the app that drives the flow and handles what comes back.

---

## 1. The parts, one at a time

### `cmd/oauthclient`, where the wiring lives

Its package comment gives you the runtime shape in a sentence: it "runs an authorization-code + PKCE OIDC flow (default) or a Client Credentials machine-to-machine flow (`-mode m2m`) against the built-in mock provider, printing each step with secrets masked."

The default mode starts that provider, builds a `coreos/go-oidc` verifier against it, opens a callback listener on `127.0.0.1:0` so the operating system picks a free port, sends the browser to the authorization URL, and hands whatever comes back to the flow engine. `-mode m2m` skips nearly all of it. No listener, no browser, no user, and no `id_token` at the end of it.

Two habits in `main.go` generalise past this demo.

Secrets are masked on the way to the terminal. `mask()` keeps the first four characters and the last four, and anything eight characters or shorter comes back as `********` rather than as a hint. That lets the demo narrate every step of a real flow without leaving a usable token in your scrollback or in a screen recording.

The callback handler never blocks. It sends into a buffered channel of size one inside a `select` with a `default` branch, so a stray second callback (a refresh, or a link preview bot fetching the URL) gets dropped instead of parking a goroutine for the life of the process.

One expectation about entry points breaks here, and saying so is cheaper than writing around it. `main.go` does make a security decision: `provider.Verifier(&oidc.Config{ClientID: clientID})` fixes the audience this client will accept, and it sits in the wiring layer rather than in the engine so that tests can inject a verifier of their own. Chapter 2 took that trade apart from the defence side. The same layer carries no test file at all; `go test ./...` prints `no test files` for `cmd/oauthclient`, and everything the suite exercises lives under `internal/`.

### `internal/oauth`, the engine

151 lines and five types, three of which carry the state of one login. The split between those three is most of the design.

`Flow` holds what stays still: client id, optional secret, the two endpoint URLs, the redirect URI, the scopes, and the issuer you expect. Build it once and reuse it for every login.

Then the part that cannot stay still:

```go
// Request is the per-flow state we must remember between Start and Finish.
type Request struct {
	State       string
	Nonce       string
	Verifier    string
	AuthCodeURL string
}
```

Four fields, and three of them are secrets generated for one login attempt. This struct is the answer to a question every real client has to face at the redirect: what do I have to store, and where, so that I still have it when the browser comes back? Lose `State` and there is nothing to compare a callback against. Lose `Verifier` and the exchange cannot complete. A signed temporary cookie works, and so does a short-lived server-side record. The engine takes no view on which, and by naming the four values it makes the storage question impossible to skip by accident.

`Result` closes the loop with the tokens plus `Subject`, and that subject is read out of the verified `id_token` rather than out of anything the callback carried.

Its three exported methods read as the flow from chapter 1. `Start` asks `internal/state` for a fresh `state` and `nonce`, asks `internal/pkce` for an S256 pair, and lets `x/oauth2` assemble the authorization URL around them. `Finish` performs seven steps whose order was chosen twice over: the local checks that cost nothing run before the network round trip, so a forged callback dies holding an unspent code, and the nonce comparison runs after signature verification, because until then the claim is a string an attacker supplied. `Refresh` adopts whatever refresh token the provider sends back, and the doc comment on `RefreshResult` puts the obligation in capitals, telling callers they MUST persist the new token and discard the one they handed in.

Each of those seven steps is a line handing the work somewhere else, which is why the body of `Finish` reads like a checklist rather than like an algorithm.

### The defence packages

The remaining seven packages are each small enough to hold in view at once, and each is imported by as few things as possible. `internal/oauth` is the only package that pulls in three of them. Below it the graph goes nearly flat: `oidcverify` imports `state`, and no other defence package imports another. That flatness is the point of the carving. A package that knows about one decision cannot quietly change a second one.

Randomness and comparison both live in `internal/state`, all 29 lines of it. `NewRandomString` draws 32 bytes from `crypto/rand` and base64url-encodes them, giving 256 bits of entropy in a 43-character string, and the same function serves `state` and `nonce` because the requirement is identical. `ConstantTimeEqual` wraps `crypto/subtle`. Its doc comment declines to oversell the result, recording that a length mismatch short-circuits, so the length of the compared values is not protected.

PKCE gets a package for a reason unrelated to its size. `New()` returns a `Pair` whose `Method` is the literal `"S256"`, and the package doc names `plain` only to say the package deliberately offers no such method. Nothing in the exported surface contradicts it: no argument, no option, and no second constructor produces the weak variant, so the downgrade in chapter 2's footgun 3 has nothing to reach for in here.

The two checks `coreos/go-oidc` will not perform are the whole of `internal/oidcverify`, 39 lines for two functions. Between them they return five error strings, and the strings are the specification: `nonce missing: cannot confirm replay protection`, `nonce mismatch: possible id_token replay`, `issuer not configured: cannot verify callback iss`, `iss missing from callback: cannot defend against mix-up`, and `iss mismatch: possible mix-up attack`. Both functions route their comparison through `state.ConstantTimeEqual`, so the timing-safe property is guaranteed in one place rather than reimplemented per call site.

Filesystem work is quarantined in `internal/tokenstore`. `Save` writes a temp file in the target directory, chmods it to `0600` explicitly in case a umask had opinions, and renames it into place, which leaves the result at `0600` even when a looser file was already sitting there and never leaves a half-written token file behind when the process dies. `Sync` is called twice, on the temp file and on its directory after the rename, so the write survives a power cut, with the directory flush best-effort on Windows. The refusal on the way back in is one line of mode arithmetic, `if perm := fi.Mode().Perm(); perm&0o077 != 0`, and the error it returns names the mode it found.

One package defends with a field that does not exist. `clientcreds.Result` carries `AccessToken`, `TokenType`, and `Expiry`, and chapter 2 walked the incident that absence prevents. Structurally the interesting part is that the guarantee costs no runtime: nothing executes, nothing can be misconfigured, and the only way to lose it is for somebody to add the field. Which is why a test walks the struct by reflection and fails if one appears.

Real-world configuration is `internal/provider`'s single job. Three constants pin Google's issuer, authorization endpoint, and token endpoint; the client id and secret are read from `GOOGLE_OAUTH_CLIENT_ID` and `GOOGLE_OAUTH_CLIENT_SECRET` and from nowhere else; and if either is unset the function hands back an error rather than a half-configured `Flow` that would go on to attempt an unauthenticated request.

Last comes `internal/redirect`, 26 lines implementing an exact-match allowlist, tested against six near misses, and imported by no non-test file in the repository. Section 4 says what that means.

### `internal/mockidp`, the other side of the wire

It plays the Authorization Server, and it exists so that `go run ./cmd/oauthclient` and `go test ./...` both work on a machine with no accounts, no credentials, and no network.

`Handler()` registers four routes: `/.well-known/openid-configuration`, `/jwks`, `/authorize`, and `/token`. Behind them sits a 2048-bit RSA key minted per process, real JWTs signed with `go-jose`, PKCE enforced at the token endpoint against the challenge captured at `/authorize`, and refresh-token rotation on every use. Publishing a JWKS is what makes the rest honest. The verifier running against this provider is the same `coreos/go-oidc` code that would run against Google, fetching a key over HTTP and checking a signature it has never seen before.

Here is the whole graph, dependencies drawn as they appear in the imports:

```mermaid
flowchart TD
  cmd["cmd/oauthclient<br/>entry point · wiring · demo"]

  subgraph engine["internal/oauth: the flow engine"]
    oauth["Start / Finish / Refresh"]
  end

  subgraph handwritten["written in this repo"]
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

  clientcreds["internal/clientcreds<br/>M2M grant, no id_token"]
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

  redirect -. not wired in, see §4 .-> oauth
```

The dashed arrow at the bottom is drawn dashed on purpose. Every other edge in that picture is an import statement you can grep for.

---

## 2. What is written here, and what is borrowed

The `id_token` signature check is one library call. The two comparisons standing next to it are 39 hand-written lines in a package of their own. The rule that draws the line is short enough to memorise:

> Delegate the cryptography and the standard, context-free claim checks. Write by hand only the comparisons that need a value your own client generated and nobody else has.

### Why the signature check is not written here

Verifying a signature sounds like one job. Chapter 2 counted five separate ways to introduce a vulnerability inside it: JWKS caching, key rotation, algorithm allowlisting, `kid` selection, and constant-time comparison. Get the algorithm handling wrong and the failure announces itself as a successful login, which is the worst error report a security check can produce.

So `Flow.Finish` calls `verifier.Verify(ctx, rawID)` and returns whatever error comes out, unchanged. Signature, `aud`, `iss`, and `exp` all land in that one branch.

Borrowing has a price, and three parts of it are visible in this repo. The dependency sets a floor on your toolchain: `coreos/go-oidc/v3` is why `go.mod` says `go 1.25.0`, and why the README lists Go 1.25+ under requirements. Startup costs a network round trip before any user shows up, since `oidc.NewProvider(ctx, base)` fetches the discovery document. Third, you inherit whatever the library decides not to do, which is how the checks in the next section came to exist in the first place.

### Why the `nonce` check is written here

The library has everything it needs to tell you the token is genuine. What it cannot have is the one value that makes the token yours: the `nonce` your client generated, for this login, before the browser left. That value never leaves your process, so no library can compare against it, and `oidc.IDToken` hands you the claim as a field for you to check yourself.

Same shape, three more times. The callback `iss` comparison needs to know which Authorization Server you meant to talk to, a fact about your configuration and nobody else's. `state` needs a value you generated before the redirect and stored. And where tokens get written on disk is a question no OAuth library has any business answering.

PKCE splits differently, and the split is the clearest illustration of the boundary. `x/oauth2` does the encoding, including the S256 hashing, and it will encode `plain` just as happily. Refusing to offer `plain` is the hand-written part. It amounts to a package that exports exactly one constructor, and it is the whole of what a client can do about a downgrade only the Authorization Server can finally stop. The library provides the mechanism; you own which of its settings your client can be talked into.

### What the split costs

Hand-written checks are deletable and silent, which is the property that made them footguns in the first place. Remove `oidcverify.CheckNonce` from `Finish` and the demo still runs, the tests that matter go red only because somebody wrote them for exactly that purpose, and no compiler complains. That is the bill for owning a check, and the adversarial tests in chapter 2 are how it gets paid.

The split also scatters the answer to "why did this login fail?" across two codebases. A rejection can come from a line in `internal/oidcverify` you can read in ten seconds, or from inside a JWKS cache in a dependency, and the error text is your only clue as to which. Upgrading that dependency can change behaviour nobody in this repo wrote. Set against a hand-rolled JWT verifier that nobody has looked at since it was written, it remains the better trade, and it is still a trade.

Laid out in the order `Finish` actually runs, the boundary looks like this:

```mermaid
flowchart TB
  subgraph here["performed by this repo"]
    direction TB
    h1["Start: state.NewRandomString ×2<br/>state and nonce, 32 bytes each"]
    h2["Start: pkce.New<br/>S256 pair, no plain available"]
    h3["Finish step 1: callback carries an error?"]
    h4["Finish step 2: state.ConstantTimeEqual"]
    h5["Finish step 3: oidcverify.CheckIssuer<br/>callback iss, RFC 9207"]
    h6["Finish step 5: is an id_token present?"]
    h7["Finish step 7: oidcverify.CheckNonce"]
  end

  subgraph lib["delegated to a library"]
    direction TB
    l1["x/oauth2 AuthCodeURL<br/>with go-oidc's oidc.Nonce option"]
    l2["Finish step 4: x/oauth2 Exchange<br/>code + PKCE verifier"]
    l3["Finish step 6: go-oidc verifier.Verify<br/>JWKS · signature · aud · iss · exp"]
  end

  h1 --> h2 --> l1
  l1 --> h3 --> h4 --> h5 --> l2
  l2 --> h6 --> l3 --> h7
  h7 --> done["Result.Subject = idt.Subject"]
```

Six crossings of that boundary in a single login, and the client owns the order they happen in.

---

## 3. Design decisions, and what they cost

### The mock provider keeps every test off the network

`internal/mockidp` exists so the suite never touches a service somebody else operates. Point the tests at `accounts.google.com` instead and you buy four problems: runs that take seconds instead of milliseconds, secrets that have to live in CI, failures on days when a provider you do not control is having a bad one, and a green run that reports Google's uptime alongside your own correctness with no way to tell the two apart.

A stub returning canned strings would have solved none of that convincingly, since the code under test would then be the stub's opinion of `coreos/go-oidc` rather than the library itself. Signing for real is what buys the fidelity. `TestEndToEnd_happyPath` drives a real authorization request and a real code exchange, and the check at the end pulls a key over HTTP from the mock's JWKS. Then `TestAttack_wrongAudienceRejected` uses the provider's exported `SignIDToken` to mint a correctly signed token addressed to `"a-different-client"` and watches the verifier throw it out.

Three limits on that fidelity are worth knowing before you trust a green run here.

The mock checks PKCE by calling `pkce.ChallengeFromVerifier`; the client attaches its challenge through `oauth2.S256ChallengeOption`. Two different call sites bottoming out in the same `x/oauth2` derivation, so the two sides cannot disagree about it. What anchors it to what a real provider would compute is `TestChallengeMatchesRFC7636Vector`, which pins the function to the official vector in Appendix B of RFC 7636 rather than to the client's own behaviour.

Its `/authorize` accepts whatever `redirect_uri` the request carries and redirects there without comparing it against anything. Google rejects a `redirect_uri` that was never registered in its console, and the mock performs no such comparison, which matters for how you read section 4's first item.

And there is no login page anywhere in it. The mock redirects straight back with a code, so the user-facing half of the flow, consent included, is exercised by nobody.

### Fail-closed, in every direction

When something required is missing or looks wrong, the code stops. `provider.Google` errors on an unset environment variable rather than building a flow that would make an unauthenticated request. `oidcverify` treats an absent `nonce` or an absent `iss` as a failure, on the grounds that a protection which did not run is not a protection that passed. `tokenstore.Load` refuses a world-readable token file instead of reading it and hoping. Any verification failure inside `Finish` returns an error, and no branch anywhere continues past one.

The alternative is the behaviour those four lines rule out: a client that logs somebody in while a check it was supposed to run silently did not. Chapter 2 spends its whole length on that one outcome.

Failing closed sends the bill to integration day. A provider that has not implemented RFC 9207 sends no `iss` on the callback, and this client stops dead in front of an engineer who then has to find out why. The trade is a loud failure in a staging environment against a quiet hole in production that nobody meets until somebody attacks it.

---

## 4. Where the finished work stops

Chapter 0 promised that a defence built but not yet wired into the live flow would be named rather than counted. Three things in this repository read stronger at a glance than they are:

| Reads like | Actually |
|---|---|
| the client enforces a `redirect_uri` allowlist | `internal/redirect` is built and unit-tested; no non-test file imports it |
| tokens are stored safely | one plaintext `0600` file on disk; an OS keychain is planned |
| the Google integration is covered by tests | the suite never contacts Google; that path is run by hand |

**The redirect allowlist is not connected to anything.** `internal/oauth` does not call it, the package doc at the top of `flow.go` states as much, and the dashed edge in the section 1 diagram is drawn dashed for this reason. The demo uses a fixed loopback `redirect_uri`, and enforcement is left to the Authorization Server's own registered-URI match. Against Google that match is real. Against the bundled mock provider there is nothing to lean on, since `mockidp` redirects to whatever `redirect_uri` arrives, so nothing in a demo run enforces the redirect target at all. Read the "open redirect" row of the README's defence table as a component ready to adopt rather than as a guard currently standing.

**Token-at-rest is a file, and a file is a plaintext secret.** `internal/tokenstore` handles the file-based part carefully, and careful file handling has a ceiling that no amount of care raises. Anything running as your user can read a `0600` file. A backup agent and a crash reporter that attaches the working directory both reach it without needing a privilege escalation.

Production belongs in an OS keychain, macOS Keychain or Windows Credential Manager or Linux Secret Service, and the package's own doc comment names that as the stronger answer. The keychain backend is planned. What ships today is a documented trade for a demo that must run identically on three operating systems with nothing installed.

**Nothing automated has ever talked to Google.** `internal/provider` genuinely wires up the endpoints and the README walks you through running against them, and the suite that goes green on every commit contacts no external provider, the same property section 3 spent a page defending. The real-provider path is exercised by hand or not at all. An opt-in integration test behind an environment flag would close the gap; nobody has written one, and treating a hermetic suite as evidence about a live provider would be a mistake in either direction.

All three are edges of an MVP that spent its effort on making the request-binding and verification footguns concrete and testable. Knowing where a security codebase stops is part of reading one.

Any term in these chapters that went past too quickly has a one-line entry in the glossary, together with the attack it exists to stop.

**→ [Glossary](./glossary.md)**

---

<!-- nav -->
**English** · [繁體中文](../zh-Hant/03-architecture.md)
prev: [« 02-footguns](./02-footguns.md) · [index](../README.md) · [next: glossary »](./glossary.md)
