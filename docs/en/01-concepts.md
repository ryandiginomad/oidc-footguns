<!-- nav -->
**English** · [繁體中文](../zh-Hant/01-concepts.md) · [简体中文](../zh-Hans/01-concepts.md)
prev: [« 00-overview](./00-overview.md) · [index](../README.md) · [next: 02-footguns »](./02-footguns.md)

# Chapter 1: OAuth 2.0 and OIDC, built up from the problem

This chapter assumes you can write code and have never implemented OAuth or OIDC. Every idea starts from the trouble it was invented to fix, so that by the end you can read the rest of this project's source and know why each line is there. Terms get explained the first time they show up.

---

## 1. You have a token. Are you logged in?

Last week you wired up "Sign in with Google". The button sends the user out to Google, they pick an account and approve, the browser comes back to your `/callback`, and your handler ends up holding a string called an access token. Everything about that feels like a successful login. The user proved who they were, Google said yes, and you got something back.

So you do the obvious thing with it. A token arrived, so somebody is logged in. You call Google with it, read whose account it belongs to, and start a session for that person.

Let's watch what that gets you.

Suppose an attacker runs an app of his own. Nothing about it is counterfeit. It is registered with Google, it has its own `client_id`, and it asks for the same permission yours asks for. A user named Alice signs in there. She meant to: she clicked through Google's own consent screen herself. His server now holds a completely genuine access token for Alice's account.

He takes that token and sends it to your app.

Maybe your mobile client posts a token to your backend to start a session, which is a common design. Maybe you accept one in a callback URL. The delivery route matters less than the fact that a valid token has reached your code.

Your code does what it always does. It calls Google, Google answers "this token belongs to Alice", and you hand back a session cookie. The attacker is now Alice. He never learned her password. He never broke a signature. He took a ticket that was honestly issued to him and posted it through a slot that never checks who a ticket was addressed to.

Nothing in that token gave your code a way to notice. An access token is a **bearer** credential. Whoever holds it, uses it. The token is addressed to the API that will accept it, not to you, and it is often opaque anyway, a random-looking string your app cannot read at all. Even when you can read one, what is inside is the resource server's business. No field in there says "issued to *this* app, for *this* login attempt."

Laid out end to end, every step in that path is legitimate:

```mermaid
sequenceDiagram
  autonumber
  participant A as Alice
  participant E as Attacker's app<br/>(really is registered<br/>with Google)
  participant G as Google
  participant Y as Your app

  A->>E: signs in (Google's own consent screen)
  E->>G: exchanges the code for a token
  G->>E: issues an access token for Alice
  Note over E: The token is genuine.<br/>It was just issued to him.
  E->>Y: posts that token to your app
  Y->>G: whose token is this?
  G->>Y: "Alice's"
  Note over Y: Right question, right answer.<br/>Nobody asked the one<br/>that mattered: who was<br/>this token issued to?
  Y-->>E: hands back Alice's session
```

Two different questions got tangled together above, and that token only answers one of them.

**Authentication** answers *"Who are you?"* It establishes an identity. Showing your passport at a border is authentication.

**Authorization** answers *"What are you allowed to do?"* It grants a permission, and it does not have to care who you are. A movie ticket is authorization. It lets *the bearer* into screen 3 at 7pm, the usher never checks your name, and whoever holds the ticket walks in.

The access token is the movie ticket. OAuth 2.0, on its own, is an authorization protocol: it hands out tickets to resources, and it was never designed to tell you who is holding one. Treat the ticket as a passport, and you have built an authentication system on top of a protocol that makes no identity guarantees. That is the door the attacker walked through, and it is one of the oldest and most damaging mistakes in OAuth.

What you wanted was the passport. A document that names the person, states which app it was issued to, and can be checked by you rather than taken on faith.

Supplying that document is what **OIDC (OpenID Connect)** adds. It is a thin identity layer on top of OAuth 2.0, built to answer "Who are you?" in a verifiable way, and it delivers a second, separate item alongside the access ticket: the `id_token`. Receiving one proves nothing by itself. It counts as identity only once you have verified it, and section 6 takes it apart claim by claim, including the one field that would have stopped Alice's session from being handed to a stranger.

Three names, fixed before we go on. OAuth 2.0 is an open standard, RFC 6749 and the specs that followed it, for **delegated authorization**: letting an app act on your behalf without ever holding your password. OIDC is a standard layered on OAuth 2.0 that adds **authentication**, meaning verifiable identity. A token is a string, sometimes opaque and sometimes structured, issued by a party you trust, standing either for a permission that was granted or for a claim about who someone is. Ticket or ID card, depending which one you are holding.

Which leaves one question hanging. If OAuth 2.0 will not tell you who anybody is, what was it built for?

---

## 2. What problem does OAuth 2.0 actually solve?

Picture the web before it existed. A photo printing site wants to print the pictures sitting in your Google account. The only mechanism anyone has is this: type your Google username and password into the printing site, and let it log in as you.

That one step sets off four separate disasters, and each is worth stating precisely.

1. **Everything opens at once.** With your password the printing site can read your mail, delete your files, and change the recovery settings you would need to take the account back. You wanted it to see photos.
2. **No expiry, and no way to revoke just this one.** The only off switch is changing your password, which breaks every other app you handed it to.
3. **Your secret now sits on someone else's server.** Every app you ever trusted becomes one more place your password can leak from.
4. **Nobody can tell who did what.** The printing site's traffic is indistinguishable from yours. There is no way to separate "you" from "an app acting as you".

OAuth 2.0 exists to fix exactly that: **let a third-party app get limited, revocable access to your resources without ever seeing your password.**

The mechanism is delegated access through tokens. Your password never goes to the printing site. You authenticate directly with the party that already holds it, Google, and Google hands the printing site a **token**: a narrow, time-limited, revocable ticket that says the bearer may read photos, nothing else, until Tuesday. The site never learns your password. You can revoke that ticket and nothing else you own changes. What it reaches is what you agreed to and no more.

The word carrying the weight there is *delegate*. You hand over one specific, limited permission, instead of lending the app your identity by sharing credentials.

Count the parties that story needed: you, the printing site, the front desk at Google that checked your password and cut the ticket, and the photo API that accepts it. Four. Every message in OAuth is one of those four talking to another, which is why the next section stops to name them.

---

## 3. The four roles

Try collapsing any two of them and the story stops working. Watch the printing site attempt it.

It needs to know whose photos to fetch, so suppose it establishes that itself. Now it needs your Google password, and section 2's four disasters are back in full. Whichever party verifies a human has to be the one already holding that human's secret, and for a Google account there is exactly one such party.

Fine. It stays out of the identity business and lets Google do the checking. Now suppose the photo API decides to double up and confirm identity too, on the theory that a door which recognises faces beats one that reads cards. It has nothing to recognise. What arrives at that API is an HTTPS request carrying a ticket, sent by the printing site's batch job at three in the morning, long after you closed the tab. The human is not there to be checked.

Four separate jobs, then, and OAuth gives each one a name. The hotel version of the same four is easier to hold onto:

| Role | What it is | Hotel |
|---|---|---|
| **Resource Owner** | The human who owns the data and can grant access. Usually you. | The **guest**. You own your stay and decide who gets into your room. |
| **Client** | The third-party app that wants access on the owner's behalf. | The **room-service app** you are letting act for you. |
| **Authorization Server** (AS) | The trusted party that authenticates the owner and issues tokens. | The **front desk**. It checks who you are, then programs a keycard. |
| **Resource Server** (RS) | The server holding the protected data. It takes tokens and serves the resource. | The **door lock**. It has never met you. It reads the card. |

Two lines in that table carry most of the protocol's weight.

The Client is never trusted with your password. It talks to the front desk, the front desk runs the identity check, and what comes back to the Client is a keycard.

The Resource Server does not re-check who you are. The lock opens for any valid keycard, whoever happens to be holding it. That is why a stolen access token is worth stealing, and why an access token cannot double as proof of identity. Section 6 finishes that thought.

In this project's terms, the code you are reading **is the Client**, the relying party that has to drive the flow correctly. `internal/mockidp` plays the Authorization Server and issues the tokens. Point the same Client at a live provider and `internal/provider` supplies Google's endpoints instead, reading credentials from the environment and refusing to start half-configured.

```mermaid
flowchart LR
  RO["Resource Owner<br/>(you, the human)"]
  C["Client<br/>(this app / relying party)"]
  AS["Authorization Server<br/>(front desk: checks who you are,<br/>issues tokens)"]
  RS["Resource Server<br/>(door lock: reads the token,<br/>serves the data)"]

  RO -->|"1 - grants consent"| AS
  C -->|"2 - asks AS for a token<br/>(never sees password)"| AS
  AS -->|"3 - issues token to Client"| C
  C -->|"4 - calls with token"| RS
  RS -->|"5 - returns protected data"| C
```

---

## 4. The Authorization Code flow, one step at a time

OAuth defines several flows, also called grant types, which are recipes for obtaining a token. The one this project implements, and the one to reach for whenever an app acts on behalf of a logged-in human, is the **Authorization Code flow**. It runs in five steps. Every one of them looks like it could be shorter, so take them in order and ask each time what the shortcut would cost.

**1. The Client redirects the browser to the AS.** No password prompt appears on your site. Your code sends the user's browser to the AS's `/authorize` endpoint carrying its `client_id`, the `redirect_uri` it wants the answer delivered to, and the `scope` it is requesting, say `openid email`. Why send the user away at all, when a form on your own page would be two fewer round trips? Because the page that collects a Google password has to be served by Google. Anything else is section 2 again, dressed as a login form.

**2. The user logs in and consents, on the AS's own page.** This is where the real authentication happens, and your Client sees none of it. The obvious saving here is an iframe: keep Google's login inside your own layout so the user never appears to leave. Do that and you have hidden the address bar, which happens to be the one part of a browser window an attacker cannot draw. You have also taught your users that typing a Google password into an unidentifiable frame is normal.

**3. The AS redirects back with an authorization code.** The browser lands on your `redirect_uri` carrying a one-time, short-lived value: a claim ticket you redeem for a token, rather than the token itself.

Step 3 is where the shortcut is most tempting. The AS has already authenticated the user and knows what they approved, and it is already sending the browser to your URL. Why not attach the access token to that URL and finish?

Because a URL is the leakiest surface in a web stack. It goes into browser history, where it outlives the tab and is readable by anything that can reach the profile directory. It goes into the access log of every server and proxy that handled the request, in plaintext, kept for as long as that team keeps logs. And when the page it loaded fetches an image or a script from somewhere else, the browser can attach the whole thing in a `Referer` header, handing your token to a party that was never in this flow.

OAuth used to have a grant type that did this, the implicit flow. It tried to dodge part of the problem by returning the token after a `#`, in the fragment, which browsers do not transmit to servers. History still captured it and every script on the page could still read it. Current guidance retires the flow instead of patching it further.

What travels through the browser now is a code that is close to worthless on its own: single-use, alive for a minute or two, and unredeemable by whoever fishes it out of a log.

**4. The Client exchanges the code for tokens over the back channel.** Your server calls the AS's `/token` endpoint directly, sends the code, and gets back an access token and, with OIDC, an `id_token`. Letting the browser make that call instead would save a hop, at the price of the only channel an attacker cannot read. Extensions see what the browser sends. So does devtools, so does any script that made it onto the page.

**5. The Client calls the Resource Server with the access token** and finally gets the data the user agreed to share.

Six words from those steps, pinned down. An **endpoint** is a URL on a server that does one job, like `/authorize` or `/token`. The **`redirect_uri`** is the Client URL the AS sends the user back to, which is where the code lands, so a Client that accepts any value there is handing codes to whoever asks for them. **`scope`** is the set of permissions being requested.

The other three cover how a message travels and how long it lasts. The **front channel** is the browser: visible, tamperable, made of redirects. The **back channel** is a direct server-to-server call the browser never sees. Sensitive steps belong on the back channel, which is the whole argument for splitting step 3 from step 4. A **refresh token**, which arrives alongside the others, is a longer-lived token for getting a fresh access token without dragging the user through login again. This project rotates them: `Refresh` in `internal/oauth` returns whatever refresh token the provider sends back, and its doc comment requires callers to store that one and throw away the token they passed in.

One caveat while `redirect_uri` is in view. This repo ships an exact-match allowlist for it in `internal/redirect`, and the package doc at the top of `internal/oauth/flow.go` states plainly that the allowlist is not wired into the flow engine yet. Chapter 2 covers what that leaves open.

So the code by itself is nearly useless to a thief. *Nearly* is doing real work in that sentence, and the next section is where it gets earned.

---

## 5. Three defences, and a fourth

The skeleton in section 4 is complete OAuth and completely exploitable. It has three holes. Each has a parameter that plugs exactly one of them, and there is a fourth defence for a situation the original spec did not anticipate. Each one below starts from what breaks.

### `state`

Chapter 0 spent its whole example on this one, so start from where that left off. An attacker obtains a genuine authorization code for his own account, gets your browser to deliver it to your callback, and your session comes back attached to his account.

What `state` supplies is a fact only your app is in a position to know: which browser started which flow. The Authorization Server never inspects the value. It receives an opaque string in step 1, carries it, and hands the same string back in step 3. The comparison at the other end is yours alone to run or to skip, and skipping it produces no error, no warning, and no failing test.

Two details of that comparison are worth copying. `internal/state` draws 32 random bytes, so a forger has 256 bits to guess. And `ConstantTimeEqual` wraps `crypto/subtle` so a wrong value fails in the same time regardless of how many leading bytes matched, which denies an attacker the chance to find it one byte at a time. The doc comment on that function is honest about the limit: differing lengths short-circuit, so the length is not hidden. `Flow.Finish` runs the check before it touches the code at all, returning `state mismatch: possible CSRF`.

### PKCE

Move the same flow onto a phone.

A mobile app cannot keep a client secret. Whatever you compile into the binary, anyone who downloads it can extract, which makes it a **public client**: one that authenticates its token request with nothing but a `client_id` that was never private in the first place. The callback comes back through a custom URL scheme, `yourapp://callback`, and on older mobile platforms nothing stopped a second app from registering the same scheme.

Now a malicious app on the same device is holding your authorization code. That is all it needs. It calls `/token` with the code and your public `client_id`, both of which it already has, and the AS hands it a full set of tokens for the user's account. The user watches a login fail and tries again. Nothing on their screen says why.

The same shape shows up away from phones. A code sitting in a query string leaks through a `Referer` header, a shared proxy, or a log-scraping pipeline nobody thought of as an attack surface. Wherever it leaks from, the code alone is enough, because the token endpoint has no way to tell the app that started the flow from the app that stole its answer.

**PKCE (Proof Key for Code Exchange, RFC 7636, pronounced "pixy")** gives it a way. Before redirecting, the Client generates a random secret called the **code_verifier** and keeps it in memory, never letting it anywhere near the browser. What travels in step 1 is only `BASE64URL(SHA256(code_verifier))`, the **code_challenge**, tagged with the method name **S256**. Then, redeeming the code in step 4, it sends the raw verifier. The AS hashes what arrives and compares it against the challenge it stored earlier.

The thief has the code, and he has the challenge too, since that also travelled through the browser. SHA-256 does not run backwards, so he cannot produce the verifier, and the exchange fails.

That leaves one way to lose. RFC 7636 also defines a `plain` method, where the challenge simply equals the verifier with no hashing, added for devices that could not compute SHA-256. Accept `plain` anywhere and whoever saw the challenge has the verifier, which is the entire secret. An attacker positioned to rewrite the authorization request can force it: change `code_challenge_method` to `plain`, set the challenge to a value he chose, and the defence evaporates while the flow still succeeds. Offer S256 only.

`internal/pkce` makes that structural. `New()` returns a `Pair` whose `Method` is the literal `"S256"`, and there is no argument, option, or constructor anywhere in the package that produces a `plain` pair. The downgrade is unreachable rather than merely discouraged. `TestChallengeMatchesRFC7636Vector` checks the derivation against the official test vector from Appendix B of the RFC, so the hashing is confirmed correct and not just present. In the flow engine, `Flow.Start` attaches the challenge with `oauth2.S256ChallengeOption` and `Flow.Finish` sends the verifier back with `oauth2.VerifierOption`.

```mermaid
sequenceDiagram
  autonumber
  participant Y as Your app
  participant AS as Authorization Server
  participant M as Thief<br/>(holds the stolen code)

  Note over Y: Start(): generate code_verifier,<br/>keep it in memory
  Y->>AS: /authorize (client_id,<br/>code_challenge = S256(verifier))
  Note over AS: stores the challenge<br/>with the code it will issue
  AS-->>Y: redirect back with code
  Note over M: intercepts the code here
  M->>AS: POST /token (code, client_id)
  AS-->>M: rejected: no verifier,<br/>and SHA-256 does not run backwards
  Y->>AS: POST /token (code, code_verifier)
  Note over AS: SHA256(verifier) == stored challenge?
  AS->>Y: access_token + id_token
```

### `nonce`

What stops a genuine `id_token` from being used twice?

Nothing in the token itself. It is self-contained by design: signed by the AS, checkable by anyone holding the matching public key, and it stays checkable right up until it expires. No part of verifying a signature asks whether this is the first time anyone presented it.

So picture an attacker who captured one. From a log that recorded a request body, from a shared machine, from a browser extension with too much reach. He submits it to your Client in a brand new login attempt. The signature verifies, because the AS really did sign it. The issuer matches, because the AS really is the one you trust. The audience matches, because the token was minted for your app in the first place. It has not expired. Every check you perform passes, and the token is being reused.

The `nonce` closes the gap by binding each token to one login attempt. Your Client generates an unguessable value per request and sends it in step 1, the AS copies it into the `id_token` as a claim, and after verifying the token you compare that claim against the value you generated for *this* attempt. A replayed token carries a nonce from an older one and fails.

Order matters here. Check the nonce *after* signature verification, because until the signature is confirmed the claim is attacker-supplied text. `Flow.Start` generates it with the same `state.NewRandomString` used for `state` and threads it through with `oidc.Nonce`. `Flow.Finish` calls `oidcverify.CheckNonce` only after `verifier.Verify` has returned, and `CheckNonce` rejects an empty value on either side rather than treating absence as agreement. A missing nonce means replay protection was never applied, which is not the same as passing.

This one is worth dwelling on for a structural reason. The JWT library confirms the token is genuine; binding it to *your* request is left entirely to the caller. That gap is the kind this repo exists to close.

### The callback `iss` check

If your app only ever talks to one Authorization Server, nothing in this subsection can happen to you. Add a second and it can.

Say your Client supports two providers. An attacker who controls or has compromised one of them starts a flow there, and the response comes back to the same callback URL your other provider uses. If your Client has lost track of which AS this particular flow began with, it sends the code to the wrong token endpoint, along with the client credentials it holds for that endpoint. The attacker's server now has your credentials for the honest provider.

Run it the other way and a code obtained from the honest provider goes to the attacker's token endpoint instead. Either direction is a **mix-up attack**, and the root cause is identical: the classic callback carries `code` and `state` and no indication whatsoever of who sent it.

RFC 9207 adds that indication. The AS includes an `iss` parameter in the callback, and the Client compares it against the issuer it started with before doing anything else with the code.

`oidcverify.CheckIssuer` does the comparison, in constant time, and fails closed in both directions worth failing closed in. No configured issuer is an error rather than a silently skipped check, and an `iss` missing from the callback stops the flow instead of being shrugged off. `Flow.Finish` calls it immediately after the `state` comparison, so a mixed-up code never reaches an exchange. Treating a missing security parameter as a reason to stop, rather than a reason to proceed unprotected, is the part to steal.

With all four in place, here is the flow this project actually runs, matching `internal/oauth/flow.go` line for line:

```mermaid
sequenceDiagram
  autonumber
  participant U as User (browser)
  participant C as Client (this app)
  participant AS as Authorization Server

  Note over C: Start(): generate state, nonce,<br/>and a PKCE verifier/challenge (S256)
  C->>U: Redirect to /authorize<br/>(client_id, redirect_uri, scope,<br/>state, nonce, code_challenge)
  U->>AS: Follow redirect
  AS->>U: Login + consent page
  U->>AS: Authenticate & approve
  AS->>U: Redirect to redirect_uri<br/>(code, state, iss)
  U->>C: Deliver callback params
  Note over C: Finish(): reject if state mismatches (CSRF)<br/>reject if iss mismatches (mix-up, RFC 9207)
  C->>AS: POST /token (code + PKCE code_verifier)
  AS->>C: access_token + id_token (+ refresh_token)
  Note over C: Verify id_token signature/aud/iss/exp (go-oidc)<br/>then check nonce matches (replay)
  C->>C: Store tokens (0600 file); Subject = id_token.sub
```

---

## 6. What OIDC adds: the `id_token`

Every defence in section 5 guarantees one thing. The flow that finishes in your callback is the flow your app started. Not one of them says a word about who the user is, and section 1 shows why that is not enough.

Go back and look at what the attacker there actually did. He never touched your flow. He ran his own, honestly, start to finish, and then delivered the result to your app through a side door. There was no callback for `state` to protect, no exchange for PKCE to bind, no `iss` parameter to compare. Your app was handed a finished ticket and asked to draw a conclusion from it.

Drawing that conclusion needs a document you can read and check yourself.

The `id_token` is that document. It is a **JWT (JSON Web Token)**: a JSON payload signed with the AS's private key, so anyone holding the matching public key can confirm both that the AS issued it and that no byte has changed since. The AS publishes those keys as a JWKS at a well-known URL. Unlike an access token, this one is meant for the Client to read, and it exists to say who just authenticated.

Five checks stand between receiving one and treating it as identity, and skipping any of them opens a real attack:

| Check | What it establishes | What you allow by skipping it |
|---|---|---|
| **signature** | The AS minted this token, and nothing in it was edited afterwards. | Anyone can write JSON that claims to be Alice and hand it to you. |
| **`iss`** | It came from the issuer you trust. | A token from a provider you never meant to accept passes as one you did. |
| **`aud`** | It was issued *to you*, naming your `client_id`. | A token minted for a different app gets honoured as if it were yours. |
| **`exp`** | It is still inside its validity window. | A captured token keeps working forever, long after the account changed hands. |
| **`nonce`** | It belongs to *this* login attempt. | The replay from section 5. |

The third row is what closes section 1.

That attacker's `id_token`, if he forwards it, names his own `client_id` in `aud`, because his app is the one the AS issued it to. Your check reads that field and rejects the token on it alone. He cannot edit the field, since the signature covers the whole payload. He cannot talk the AS into minting one addressed to you either, because that would mean completing a flow he never started with your `client_id`. The question your code failed to ask in section 1, who was this issued to, turns out to have a name and a value and a line of code.

Hand-rolling signature verification is where crypto goes to die, so this project does not. `cmd/oauthclient/main.go` builds a verifier with `provider.Verifier(&oidc.Config{ClientID: clientID})`, and `coreos/go-oidc` fetches the JWKS and handles the signature, `iss`, `aud`, and `exp`. What the library leaves to the caller is the binding work, which is why `internal/oidcverify` exists and holds exactly two functions, `CheckNonce` and `CheckIssuer`. Only once all of it passes does `Flow.Finish` read `idt.Subject` into `Result.Subject`. That value, the `sub` claim, is your stable answer to "who are you?", and it comes from the `id_token` rather than from anything inside the access token.

There is one more place this repo turns the lesson into a type signature. `go run ./cmd/oauthclient -mode m2m` runs the Client Credentials grant: an app authenticating as itself, no human anywhere in the exchange. No browser opens, and no `id_token` comes back, because there is nobody for one to describe. `internal/clientcreds` makes the absence permanent. Its `Result` carries `AccessToken`, `TokenType`, and `Expiry`, with no `Subject` and no `IDToken` field for anyone to misread as a login, and `TestResult_hasNoUserIdentity` asserts it stays that way. Where no authentication happened, the code offers you nothing shaped like an identity.

That is the whole model, every piece of it built up from the trouble it was invented to fix. Chapter 2 takes the same pieces apart.

Nine footguns, one at a time. Each opens with the version you would plausibly have written, walks the attack that lands on it, then sets the fix beside a test in this repo that fires the same attack at the shipped code and demands a refusal. Several are checks that a well-known library will let you skip in silence, and the first one is the `id_token` verification you have just finished reading about.

**→ [Chapter 2: the footguns, and how they are defended](./02-footguns.md)**

---

<!-- nav -->
**English** · [繁體中文](../zh-Hant/01-concepts.md) · [简体中文](../zh-Hans/01-concepts.md)
prev: [« 00-overview](./00-overview.md) · [index](../README.md) · [next: 02-footguns »](./02-footguns.md)
