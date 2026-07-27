<!-- nav -->
**English** · [繁體中文](../zh-Hant/02-footguns.md)
prev: [« 01-concepts](./01-concepts.md) · [index](../README.md) · [next: 03-architecture »](./03-architecture.md)

# Chapter 2: The footguns, and how they are defended

Nine of them follow. Each is a place where code that compiles, runs, and survives review is already broken.

Every one is answered here by a test that fires the attack at the shipped code and demands a refusal. The adversarial tests live in three files. `internal/oauth/attack_test.go` holds seven, all aimed at the flow engine; `internal/oauth/refresh_attack_test.go` and `internal/clientcreds/attack_test.go` hold the rest. Unit tests sit beside the package they cover, and `go test ./...` runs everything against the mock provider in `internal/mockidp`, which signs its tokens with a real RSA key. When a test below says a forgery was rejected, a live signature check over a live JWKS did the rejecting.

| Footgun | Proven by |
|---|---|
| [1. CSRF on the callback](#footgun-1-csrf-on-the-callback) | `TestAttack_stateMismatchRejected` |
| [2. id_token replay](#footgun-2-id_token-replay) | `TestAttack_replayedNonceRejected` |
| [3. PKCE downgrade](#footgun-3-pkce-downgrade) | `TestAttack_wrongPKCEVerifierRejected` |
| [4. Mix-up attack](#footgun-4-the-mix-up-attack) | `TestAttack_issMismatchRejected` |
| [5. id_token forgery](#footgun-5-id_token-forgery) | `TestAttack_forgedSignatureRejected` |
| [6. Tokens at rest](#footgun-6-tokens-at-rest) | `TestSave_overwritesPreexistingLoosePermsTo0600` |
| [7. Open redirect](#footgun-7-open-redirect) | `TestAllowlist_exactMatchOnly` |
| [8. M2M token as a user login](#footgun-8-an-m2m-token-mistaken-for-a-user-login) | `TestResult_hasNoUserIdentity` |
| [9. Stale refresh reuse](#footgun-9-stale-refresh-token-reuse) | `TestAttack_staleRefreshRejected` |

---

## Footgun 1: CSRF on the callback

Open the callback handler you would write on the first try.

```go
func callback(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	tok, err := conf.Exchange(r.Context(), code)
	if err != nil {
		http.Error(w, "exchange failed", http.StatusBadRequest)
		return
	}
	startSession(w, tok)
}
```

Chapter 0 walked an attacker through that handler with a code from his own account, so pick it up one step later. You are logged into his account now, which is the detail that makes this one hard to hold in your head. Nothing was taken from you. Everything you produce from this moment forward is being filed into a place he can sign into whenever he likes, and the login that got you there worked perfectly.

Look at what the handler is missing and where the missing thing was supposed to come from. `conf.AuthCodeURL(state)` in `golang.org/x/oauth2` takes a `state` argument, so plenty of clients do generate one and do send it. The library attaches it to the redirect and then forgets it exists. `Exchange` has no `state` parameter, no variant that takes one, and no way to know a callback ever happened. Whatever you generated, comparing it is a line you write yourself or a line that is simply absent.

Chapter 1 already took `internal/state` apart, generation and constant-time comparison and the length caveat in its doc comment, so none of that needs repeating. What it did not say is where the comparison sits. `Flow.Finish` runs it second, after surfacing an authorization error and before `CheckIssuer`, before `Exchange`, before the code is touched at all. A forged callback dies holding an unspent code.

Drive a real `/authorize`, take the callback that comes back, overwrite `cb.State` with `"tampered-state"`, and demand an error out of `Finish`: that is `TestAttack_stateMismatchRejected`, at `internal/oauth/attack_test.go:37`. Underneath it sits `TestConstantTimeEqual` (`internal/state/state_test.go:25`), which pins the comparator down to the case where one input is a prefix of the other.

---

## Footgun 2: id_token replay

A signature is a claim about the past. It says the Authorization Server minted this payload and that nobody has edited a byte since, and it will keep saying that, truthfully, for as long as the token has left to live.

Here is the code that treats it as a claim about the present:

```go
idt, err := verifier.Verify(ctx, rawIDToken)
if err != nil {
	return err
}
return startSession(idt.Subject) // verified, therefore logged in
```

Two lines of verification and a session. That shape runs through the OIDC examples you will find online, and one line is missing from it.

Give an attacker a copy of a valid `id_token`. Access logs that recorded a request body, a `.har` file a support engineer attached to a ticket, a crash dump, a browser extension with more reach than anyone audited. He submits it to your client as a fresh login. The signature verifies, because the server really did sign it. `iss` matches the issuer you trust. `aud` names your `client_id`, because the token was minted for you in the first place. If he moves inside the hour, `exp` is still open. Every check you perform returns success and the token is a replay.

Where can he submit it? Any surface that accepts an `id_token` your own back channel did not fetch. A mobile client posting one to your backend to open a session, a hybrid flow returning `id_token` through the browser, an SSO bridge taking tokens from a partner. Authorization code on its own narrows the exposure, since the token arrives over a channel the attacker cannot write to, and it does not remove the obligation: send a `nonce` and you must check it.

`Flow.Start` generates that nonce from the same 256-bit source as `state` and threads it through `oidc.Nonce`. `Flow.Finish` calls `oidcverify.CheckNonce(req.Nonce, idt.Nonce)` after `verifier.Verify` has returned and never before, because until the signature is confirmed the claim is a string an attacker chose. `CheckNonce` refuses an empty value on either side with `nonce missing: cannot confirm replay protection`. Absence is a failure, not an agreement.

A token that is genuine, freshly minted, correctly signed, and correctly addressed to you still gets refused the moment its nonce belongs to some other request (`TestAttack_replayedNonceRejected`, `internal/oauth/attack_test.go:84`, which runs the flow to the callback and then swaps `req.Nonce` for `"a-different-nonce-than-the-token-carries"`). Wrong binding alone stops the flow. `TestCheckNonce` in `internal/oidcverify/oidcverify_test.go:5` covers the empty-value half.

---

## Footgun 3: PKCE downgrade

RFC 7636 specifies two ways to compute the PKCE challenge, and one of them is not a challenge at all. `S256` sends `BASE64URL(SHA256(verifier))`. `plain` sends the verifier, unhashed, under a different field name. It was written in for devices that could not compute SHA-256 in 2015.

The code that reintroduces it is rarely reckless. It is usually a compatibility shim:

```go
// keep the 2019 mobile builds working
method := "S256"
if !clientSupportsS256(userAgent) {
	method = "plain"
}
u := authURL(clientID, redirectURI, challengeFor(verifier, method), method)
```

An attacker does not have to wait for that branch to fire. He picks the method himself, provided he can rewrite the authorization request on its way out, and the front channel offers several places to stand: an app on the device that registered your custom URL scheme, an in-app browser somebody else compiled, a proxy the user was told to install by their IT department.

So he rewrites two fields. `code_challenge_method` becomes `plain`, and `code_challenge` becomes a value he picked, call it `X`. The user then logs in for real, at the real provider, and approves. The server stores `X` against the code it is about to issue, because the challenge that arrived is the one it keeps. The code comes back through the same channel he is already reading, so he takes it.

Now he posts the code, your public `client_id`, and `code_verifier=X` to the token endpoint. Under `plain` the server compares the verifier it received against the challenge it stored, finds `X` equal to `X`, and hands over the tokens. Your app redeems the same code a moment later and is told it is spent. To the user that reads as a login that failed for no reason at all.

```mermaid
sequenceDiagram
  autonumber
  participant Y as Your app
  participant M as Attacker<br/>(on the front channel)
  participant AS as Authorization Server

  Y->>M: /authorize (method=S256,<br/>code_challenge=S256(v))
  Note over M: rewrites both fields:<br/>method=plain, code_challenge=X
  M->>AS: /authorize (method=plain, code_challenge=X)
  AS-->>M: redirect back with code
  Note over M: keeps the code.<br/>He chose X, so he has the verifier.
  M->>AS: POST /token (code, client_id,<br/>code_verifier=X)
  Note over AS: plain: verifier == stored challenge?<br/>X == X. Yes.
  AS-->>M: access_token + id_token
  Y->>AS: POST /token (code, code_verifier=v)
  AS-->>Y: rejected: that code is spent
```

`internal/pkce` answers the parts of that it can reach. `New()` returns a `Pair` whose `Method` is the literal `"S256"`, and no argument, option, or second constructor anywhere in the package produces anything else. The hashing goes to `oauth2.GenerateVerifier` and `oauth2.S256ChallengeFromVerifier`. `Flow.Start` attaches the challenge with `oauth2.S256ChallengeOption(p.Verifier)` and `Flow.Finish` returns the raw verifier with `oauth2.VerifierOption(req.Verifier)`.

Be clear about what that buys, because the diagram above still works against an S256-only client. Enforcement lives at the Authorization Server, and there are two ways to reach a downgrade. The spec closes one of them for you.

RFC 9700, the OAuth 2.0 security best-current-practice, keeps the two obligations apart. Clients SHOULD use S256, described there as the only method that avoids exposing the verifier. Servers MUST support PKCE, and MUST check the presented verifier against the challenge and method they recorded when they issued the code. That second requirement kills the cheaper attack, in which someone holding your code and your S256 challenge sends that challenge back as the `code_verifier`, hoping the server compares the two literally instead of hashing. It does nothing about the diagram above, where the recorded method really is `plain` because the request was rewritten before it ever arrived.

Neither RFC 9700 nor the OAuth 2.1 drafts forbid `plain` outright; the drafts still allow it for clients that cannot compute SHA-256, with the server opting in. So deleting it from your side removes the two things you do control: the branch that hands an attacker the downgrade without him lifting a finger, and the configuration flag somebody flips at three in the morning to make a broken client work again.

`TestNewPair_challengeIsS256OfVerifier` (`internal/pkce/pkce_test.go:8`) checks the method string and then checks the thing that actually distinguishes the two methods, asserting the challenge is not equal to the verifier. `TestChallengeMatchesRFC7636Vector` (`internal/pkce/pkce_test.go:38`) pins the derivation to the official vector in Appendix B, so a hash that is present but quietly wrong gets caught too. At the flow level, `TestAttack_wrongPKCEVerifierRejected` (`internal/oauth/attack_test.go:117`) lets the flow reach a legitimate callback, swaps `req.Verifier` for a string that does not match the challenge already sent, and asserts the exchange fails.

---

## Footgun 4: the mix-up attack

Every footgun so far lands on a client that talks to a single Authorization Server. This one needs two, and the second is easier to obtain than it sounds.

Your login page offers "Sign in with Google" and "Sign in with your company IdP", where the second option is self-service: enterprise customers register their own issuer, their own endpoints, their own metadata URL. An attacker signs up as a customer. He is now one of the issuers your client trusts, without compromising anything, and that is the entire prerequisite.

Watch the wires cross.

He gets a victim to start a login against his tenant, which takes a link. Your client does everything right. It generates `state`, a `nonce`, and a PKCE pair, records that this flow belongs to his issuer, and redirects the browser to his `/authorize`. He controls that endpoint, so instead of showing a login page he answers with a redirect of his own, on to Google's real `/authorize`, carrying your Google `client_id` and your registered `redirect_uri`. The victim has a live Google session and granted consent to your app months ago, so nothing appears on screen. Google issues a code for the victim and sends the browser to your callback.

Your callback now holds a code from Google and has no way to know it. The parameters are `code` and `state`, and `state` matches, as it should, because this is the flow your app started in this browser. Every defence from the first three sections is intact and none of them is about this question. So your client consults the only record it has, which says the flow belongs to his issuer, and POSTs Google's code to his token endpoint.

He redeems it at Google himself and holds the victim's tokens. The client credentials your app sent along with the code are the ones registered with him, so they cost you nothing, unless your client reuses one secret across providers, and that is a shortcut to go and check for while you are in there.

```mermaid
sequenceDiagram
  autonumber
  participant U as User (browser)
  participant C as Your client<br/>(Google + tenant IdPs)
  participant E as Evil-IdP<br/>(an attacker's tenant)
  participant G as Google

  U->>C: "Sign in with Evil-IdP"
  Note over C: records: this flow = Evil-IdP.<br/>state, nonce, PKCE all generated.
  C->>E: redirect to Evil-IdP /authorize
  E-->>U: redirect on to Google /authorize<br/>(your client_id, your redirect_uri)
  U->>G: already signed in, already consented
  G-->>C: callback: code + state<br/>(state matches. It is the same flow.)
  Note over C: Whose code is this?<br/>The callback does not say.<br/>The record says Evil-IdP.
  C->>E: POST /token (Google's code)
  Note over E: redeems it at Google,<br/>takes the victim's tokens
  Note over C: RFC 9207: Google stamps iss on the callback.<br/>CheckIssuer compares it to Evil-IdP and stops here.
```

RFC 9207 fills in the blank by having the Authorization Server put `iss` on the authorization response. `oidcverify.CheckIssuer(want, gotFromCallback)` compares it against the issuer the flow began with, in constant time, and refuses in three directions: an expected issuer that was never configured, a callback with no `iss` at all, and a mismatch, which reports `iss mismatch: possible mix-up attack`. `Flow.Finish` calls it immediately after the `state` comparison, so a crossed code never reaches `Exchange`.

The middle refusal is the interesting one and it has a bill attached. A provider that has not implemented RFC 9207 sends no `iss`, and this client stops dead, so adding one fails loudly during integration. The alternative is a quiet hole in production that nobody meets until somebody attacks it. Treating a missing security parameter as a reason to halt is the habit to copy out of this file.

The condition a mix-up produces, a callback whose `state` still matches while its `iss` reads `https://evil.example`, is what `TestAttack_issMismatchRejected` builds at `internal/oauth/attack_test.go:46`, and `Finish` refuses it. The other two refusals, an unconfigured issuer and an absent `iss`, are covered by `TestCheckIssuer` over in `internal/oidcverify/oidcverify_test.go:24`.

---

## Footgun 5: id_token forgery

He needs a text editor and a base64 encoder. A JWT is three base64url segments joined by dots, the middle one is JSON, and reading it takes no key at all.

```go
parts := strings.Split(rawIDToken, ".")
payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
var claims struct{ Sub, Email string }
json.Unmarshal(payload, &claims)
return startSession(claims.Sub)
```

Nobody sits down to write that. It arrives by accident: somebody needs the user's email for a log line, reaches for a decode helper because fetching the userinfo endpoint felt heavy, and six weeks later the session is built from the same helper because the claims were already sitting right there. The word `Verify` never appears anywhere in it, so a reviewer has no missing call to spot.

Three failure modes hide under this heading, and each is harder to catch than the last.

Skip the signature entirely and there is barely an attack to narrate. He changes `sub` to your admin's user ID, re-encodes the segment, and is your admin. No key, no timing, no crypto.

Check the signature but take the algorithm from the header, and you have handed him the choice of how you verify. `alg: none` was an accepted value in shipped libraries: header says none, signature segment is empty, verification returns success. The other version costs him one line. You hold the provider's RSA public key, which is published in the JWKS and therefore not a secret; he sets `alg: HS256` and uses that same public key as the HMAC key. A library that dispatches on the header computes the HMAC with the key you supplied, gets a match, and tells you the token is valid.

Check the signature properly and skip `aud`, and you are back at chapter 1's attacker: a token honestly signed by the issuer you trust, minted for his own app, forwarded to yours. That one survives correct cryptography, so no amount of care in your signature handling will touch it. It needs a field of its own.

```mermaid
sequenceDiagram
  autonumber
  participant M as Attacker
  participant Y as Your client
  participant J as Issuer JWKS

  Note over M: decodes the payload, sets<br/>sub to the admin, re-encodes
  M->>Y: alg=none, signature segment empty
  Note over Y: naive: the header says none,<br/>so there is nothing to check
  Y-->>M: session as the admin
  M->>Y: alg=HS256, HMAC keyed with the<br/>issuer's published RSA public key
  Note over Y: naive: the header says HS256,<br/>so verify with the key we hold
  Y-->>M: session as the admin
  Note over Y: this repo: verifier built from<br/>oidc.Config{ClientID}. The algorithm<br/>comes from the key, not the header.
  Y->>J: fetch the key for this kid
  J-->>Y: RS256 public key
  Y-->>M: rejected
```

Here the repo's defence is a decision not to write the code at all. JWKS caching, key rotation, algorithm allowlisting, `kid` selection and constant-time signature comparison are five places to introduce a new vulnerability while fixing an old one. `cmd/oauthclient/main.go` builds `provider.Verifier(&oidc.Config{ClientID: clientID})` from `coreos/go-oidc` and hands it to `Flow.Finish`, which calls `verifier.Verify(ctx, rawID)` and returns any error unchanged. Signature, `iss`, `aud`, and `exp` all fail into that one branch, and nothing downstream runs.

Building the verifier in the caller rather than inside the flow engine is a deliberate trade, stated in the doc comment on `Finish`: it gives up a little encapsulation and buys the ability to inject a verifier, without which the two tests below could not exist. The package doc on `internal/oidcverify` draws the matching line. The library owns whether the token is valid; the caller owns whether it belongs to this request. That division is why `oidcverify` contains exactly two functions.

`TestAttack_forgedSignatureRejected` (`internal/oauth/attack_test.go:66`) generates a fresh RSA key and signs an `id_token` carrying the correct issuer, the correct audience, and the live request's real `nonce`, then stamps the provider's genuine `kid` of `mock-key-1` into the header so the verifier looks up a key that exists. Everything about that token is right except the one thing he cannot obtain, and `verifier.Verify` refuses it. `TestAttack_wrongAudienceRejected` (`internal/oauth/attack_test.go:95`) goes the other way: the mock provider signs a perfectly valid token with its own key, addressed to `"a-different-client"`, and the audience check throws it out. Both assertions run against the real `coreos/go-oidc` verifier, with no stub anywhere in the setup.

---

## Footgun 6: tokens at rest

Suppose every check so far passes. The flow is clean, the `id_token` verified, and you hold a refresh token that mints access tokens on demand, which you write out with `os.WriteFile(path, b, 0644)` so the next run can pick it up.

Every other account on the machine can read that file. So can the backup agent, the log shipper, and the crash reporter that helpfully attaches the working directory.

Saving through `internal/tokenstore` goes the long way round: a temp file in the same directory, an explicit `Chmod(0o600)` in case a umask had opinions, then a rename into place. The result is `0600` even when the target already existed with looser permissions, and a process that dies mid-save leaves you the old file or the new one, with no half-written state in between. `Load` runs the check in the other direction and refuses to read anything where `perm&0o077 != 0`, reporting the mode it found.

The rename buys atomicity, and atomicity is not durability. A rename can reach the disk while the bytes it points at are still sitting in the page cache, so a power cut leaves you a directory entry for a file whose contents never landed. What you get back is not a half-written token file but an empty one, which the permission check will happily read.

Closing that gap takes two flushes rather than one. `Save` calls `Sync` on the temp file before the rename, which makes the bytes durable, then opens the containing directory and calls `Sync` there as well, which makes the rename that published them durable. The second flush is the one that gets left out, because nothing about writing a file suggests you also have to flush the folder you put it in. Windows cannot flush a directory handle at all, so that call is best-effort by construction, and `TestSave_succeedsWhenDirectorySyncIsImpossible` pins it: a directory the process cannot even open must not fail the save.

Its own doc comment names the ceiling on all of this: an OS keychain is the stronger production answer, and a `0600` file is a documented trade for a demo that has to run identically on three operating systems with nothing installed.

A file that already existed at `0644` comes back out of `Save` at `0600`, which is how you know the rename path repairs an exposed file and does not inherit its mode (`TestSave_overwritesPreexistingLoosePermsTo0600`, `internal/tokenstore/tokenstore_test.go:53`). A good file chmodded to `0644` makes `Load` error instead of reading it (`TestLoad_refusesInsecurePerms`, same file, line 38).

---

## Footgun 7: open redirect

`strings.HasPrefix` is where this one usually starts.

```go
if !strings.HasPrefix(uri, "https://app.example/callback") {
	return errBadRedirect
}
```

`https://app.example/callback.evil.com` satisfies that. So does `https://app.example/callback/../evil`. Switch to substring matching and `https://evil.com/?u=https://app.example/callback` walks through instead. Every fuzzy rule has a URL that answers it and lands somewhere else, and the reward for finding one is an authorization code delivered to the attacker.

`internal/redirect` does set membership and stops. `Allowed(uri)` returns true only for a byte-for-byte member of the registered set, the empty string is always false, and there is no prefix logic, no normalisation, and no parsing to disagree about. Its doc comment calls prefix and substring matching "bypassable and forbidden."

> ⚠️ **Honest limitation.** The allowlist is built and unit-tested. It is not wired into the flow engine. `internal/oauth` uses a fixed loopback `redirect_uri` and leans on the provider's own registered-redirect match, the package doc at the top of `flow.go` says so in as many words, and the README carries it as a known limitation. Read it as a component ready to adopt, not as a guard currently standing.

Register one URI, confirm it is allowed, then push six near misses at it: the `../evil` traversal, the `callback.evil.com` suffix, the substring embed, a `?next=evil` tack-on, an `https` swapped in for `http`, and the empty string. Every one is refused. That whole battery is `TestAllowlist_exactMatchOnly`, at `internal/redirect/redirect_test.go:5`.

---

## Footgun 8: an M2M token mistaken for a user login

Tests green, six months in production, no incident reported. The interactive login path is the correct one from chapter 1, complete with `state`, `nonce`, PKCE, and a verified `id_token`, and it has been correct since launch. The problem is a second path, added later, by someone who was not building a login.

Trace how it gets there.

Your API supports service accounts, so a partner's backend holds a `client_id` and `client_secret` and runs the Client Credentials grant against the same Authorization Server your users sign in through. Nothing there is a mistake. Why that exchange yields no `id_token` was chapter 1's closing point; what matters here is that it still yields an access token, and access tokens from one issuer all look alike.

Then the mobile team needs a session endpoint. They post an access token to `/session`, the backend introspects it, and the answer contains a `sub`, so the handler builds a session from that `sub`. It works on the first try with real users, and it ships.

The partner's service token is a valid access token from the same issuer. Post it to `/session`. Plenty of providers put the client identifier in `sub` for client-credentials tokens, so introspection answers with something like `svc-partner-batch`, your handler creates a session for it, and every permission your session layer grants now belongs to a principal that was provisioned to read every tenant's data on a nightly batch schedule. Whoever holds that client secret, a CI runner, a config repo, an environment variable baked into an image, can mint that token whenever they want. No user ever consented, and nothing in the session layer can tell.

`internal/clientcreds` cannot fix that `/session` handler, which lives in another service and was written by people who have not read this package. All it can do is refuse to be the place the identity came from. The shape of its `Result` was on display back in chapter 1; the argument for building a type that way is that it leaves no raw material behind. A warning in a doc comment is the thing that gets skipped by whoever is wiring up an endpoint at speed.

The cost lands on the legitimate case, and you should see it before copying the type. A caller with a good reason to know which machine is calling gets nothing from `Result` either, and has to go to introspection or the token's own claims. Making the useful case slightly inconvenient is what buys making the dangerous one unreachable.

What defends that path is a field that does not exist. No code runs, nothing can be misconfigured, and the guarantee survives right up until someone adds a convenience field in a hurry. So a test stands over the absence.

Reflection is how you assert the absence of a field, and `TestResult_hasNoUserIdentity` at `internal/clientcreds/attack_test.go:36` walks the struct and fails if `IDToken`, `Subject`, `IDTokenClaims`, or `User` ever shows up on it. A test about a type's shape fires on the pull request that adds the field, months ahead of the incident it would have caused. Earlier in the same file, at line 13, `TestAttack_wrongSecretRejected` covers the other half of the grant: a wrong `client_secret` fails closed.

---

## Footgun 9: stale refresh token reuse

The bug report says users get logged out after about an hour. Refresh works once, then never again, and nobody can reproduce it locally because the local provider does not rotate.

```go
res, err := flow.Refresh(ctx, saved.RefreshToken)
if err != nil {
	return err
}
saved.AccessToken = res.AccessToken // and nothing else is saved
```

Read it charitably and it is right. You wanted a new access token, you asked for one, you got one, you stored it. The response also carried a new refresh token, which you dropped, and the provider rotates: every refresh mints a replacement and invalidates the token that was presented. Your second refresh presents a corpse.

That is the visible half, and it is the harmless half. Rotation exists so the provider can detect theft. If a stolen refresh token is used alongside the legitimate one, whichever party goes second presents a token that has already been rotated away, the provider sees a replay it did not expect, and the usual response is to revoke the entire token family for that user. A client that clings to its original token produces that exact signal on every single refresh, for every user, forever.

Follow where that leads. Either the provider's alert is drowned in your traffic and gets tuned out, in which case a real theft goes unnoticed, or the alert works as designed and your users are logged out by a defence that is functioning correctly. A logout bug on the surface, a broken detector underneath.

`Flow.Refresh` builds an `oauth2.TokenSource` from the token you pass in, calls `src.Token()`, and returns a `RefreshResult` carrying whatever `RefreshToken` came back. The doc comment on that type states the obligation in the imperative: callers MUST persist the returned token and discard the one they handed over. A stale or invented token fails at `src.Token()` and the error is returned as-is, with no fallback to the previous value.

Adopting rotation properly has a bill of its own, and it arrives the day you run two replicas. Both read the same stored refresh token, both refresh, and the second one presents a token the first already rotated away, which is indistinguishable from theft at the provider's end. Decide up front which process owns the refresh; a lock bolted on after the first revocation storm is a worse place to start.

`TestAttack_staleRefreshRejected` (`internal/oauth/refresh_attack_test.go:11`) runs a full flow, refreshes once so the mock provider rotates the original away, then refreshes again with that same original and asserts the refusal. One pair of assertions proves both that rotation happened and that the old token is dead. `TestAttack_forgedRefreshRejected` (`internal/oauth/refresh_attack_test.go:44`) sends `"totally-made-up-refresh-token"` and asserts it is turned down, and `TestRefresh_rotatesAndReturnsNewTokens` (`internal/oauth/refresh_test.go:10`) holds the happy path from the other side.

---

Nine holes, and every defence above lives in a small package with one job; chapter 3 lays those packages out side by side and explains why the flow engine is the only one allowed to know about more than one of them at a time.

**→ [Chapter 3: Architecture](./03-architecture.md)**

---

<!-- nav -->
**English** · [繁體中文](../zh-Hant/02-footguns.md)
prev: [« 01-concepts](./01-concepts.md) · [index](../README.md) · [next: 03-architecture »](./03-architecture.md)
