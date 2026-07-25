<!-- nav -->
prev: — · [index](../README.md) · [next: 02-footguns »](./02-footguns.md)
**English** · [繁體中文](../zh-Hant/01-concepts.md) · [简体中文](../zh-Hans/01-concepts.md)

# Chapter 1 — Core concepts: OAuth 2.0 and OIDC from first principles

This chapter assumes you can write code but have never implemented OAuth or OIDC.
It builds every idea from the problem it solves — not from an API list — so that by
the end you can read the rest of this project's source and know *why* each line is
there. Every term is explained the first time it appears.

If you only remember one sentence: **OAuth 2.0 is about granting access; OIDC is
about proving identity, and they are not the same thing.** The next section unpacks
exactly why that distinction is the root of most real-world mistakes.

---

## 1. Authorization vs. authentication — the confusion behind most bugs

These two words look alike and get used interchangeably in conversation, but they
answer completely different questions:

- **Authentication** answers *"Who are you?"* — it establishes an identity.
  Showing your passport at a border is authentication.
- **Authorization** answers *"What are you allowed to do?"* — it grants a
  permission, without necessarily caring who you are.
  A movie ticket is authorization: it lets *the bearer* into screen 3 at 7pm. The
  usher never checks your name. Whoever holds the ticket gets in.

Here is the trap. **OAuth 2.0, on its own, is an authorization protocol.** It hands
out something like a movie ticket — a token that grants access to a resource. It was
never designed to tell you *who* the holder is. If you treat that ticket as if it
were a passport ("this token came back, therefore user Alice is logged in"), you
have built an authentication system on top of a protocol that makes no identity
guarantees. That is one of the oldest and most damaging OAuth mistakes.

**OIDC (OpenID Connect)** is the thin identity layer added on top of OAuth 2.0
specifically to answer the "Who are you?" question in a verifiable way. It
introduces a dedicated identity document — the `id_token` — separate from the
access ticket. We come back to this in section 6, and it is the single most
important idea in this whole document.

> **Term check.**
> - *OAuth 2.0* — an open standard (RFC 6749 and successors) for **delegated
>   authorization**: letting an app act on your behalf without your password.
> - *OIDC (OpenID Connect)* — a standard layered on OAuth 2.0 that adds
>   **authentication** (verifiable identity).
> - *token* — an opaque or structured string that represents a granted permission
>   or a claim of identity. Think "ticket" or "ID card", issued by a trusted party.

---

## 2. What problem does OAuth 2.0 actually solve?

Picture the world before OAuth. A photo-printing website wants to import the photos
in your Google account. The only tool available is: *give the printing site your
Google username and password so it can log in as you.*

That is catastrophic, and it is worth being precise about *why*:

1. **Total access, not scoped access.** With your password the printing site can
   read your email, delete your files, change your recovery settings — everything.
   You wanted it to see *photos*.
2. **No expiry, no revocation.** The only way to cut off access is to change your
   password, which breaks every other app you gave it to.
3. **Your secret is now on someone else's server.** Every app you trusted becomes a
   place your password can leak from.
4. **No accountability.** The printing site's traffic is indistinguishable from
   you. Nobody can tell "you" apart from "an app acting as you".

OAuth 2.0 exists to solve exactly this: **let a third-party app get limited,
revocable access to your resources without ever seeing your password.**

The mechanism is *delegated access via tokens*. Instead of handing over your
password, you authenticate directly with the party that already holds it (Google),
and Google issues the app a **token** — a narrow, time-limited, revocable ticket
that says "the bearer may read photos, nothing else, until Tuesday." The app never
learns your password; you can revoke the token without changing anything else; and
the token's scope is limited to what you agreed to.

> **Term check — delegated access:** you *delegate* a specific, limited permission
> to an app, rather than impersonating yourself to it by sharing credentials.

---

## 3. The four roles

OAuth defines four roles. Naming them precisely removes most of the confusion,
because every message in the protocol is "role X talking to role Y." Here they are
with an everyday analogy — think of checking into a hotel:

| Role | What it is | Hotel analogy |
|---|---|---|
| **Resource Owner** | The human who owns the data and can grant access. Usually "you". | The **guest** — you own your stay and decide who gets in your room. |
| **Client** | The third-party app that wants access on the owner's behalf. | The **valet / room-service app** you're allowing to act for you. |
| **Authorization Server** (AS) | The trusted party that authenticates the owner and issues tokens. | The **front desk** — it verifies who you are and programs a keycard. |
| **Resource Server** (RS) | The server holding the protected data; it accepts tokens and serves the resource. | The **room door lock** — it doesn't know you, it just checks the keycard. |

Two things about this table matter enormously:

- **The Client is never trusted with your password.** It talks to the front desk
  (Authorization Server), which does the actual identity check. The Client only ever
  receives a keycard (token).
- **The Resource Server doesn't re-check who you are.** The door lock accepts any
  valid keycard. This is exactly why a stolen access token is dangerous, and exactly
  why *an access token is not proof of identity* (section 6).

In this project's terms: the code you are studying **is the Client** — a "relying
party" that drives the flow correctly. The `internal/mockidp` package plays the
**Authorization Server** (and issues tokens); a real deployment would point the same
Client at Google or another provider (`internal/provider`).

```mermaid
flowchart LR
  RO["Resource Owner<br/>(you, the human)"]
  C["Client<br/>(this app / relying party)"]
  AS["Authorization Server<br/>(front desk: authenticates you,<br/>issues tokens)"]
  RS["Resource Server<br/>(door lock: checks the token,<br/>serves the data)"]

  RO -->|"1 - grants consent"| AS
  C -->|"2 - asks AS for a token<br/>(never sees password)"| AS
  AS -->|"3 - issues token to Client"| C
  C -->|"4 - calls with token"| RS
  RS -->|"5 - returns protected data"| C
```

---

## 4. The Authorization Code flow, step by step

There are several OAuth "flows" (also called *grant types* — recipes for obtaining a
token). The one this project implements, and the one you should use for apps that
act on behalf of a logged-in user, is the **Authorization Code flow**. Modern
guidance (OAuth 2.1) makes it the default and *requires* pairing it with PKCE, which
we explain in section 5. First, the shape of the flow without the defences, so you
see the skeleton:

1. **Redirect to the Authorization Server.** The Client doesn't ask the user for a
   password. It redirects the user's browser to the AS's `/authorize` endpoint,
   passing its `client_id`, the `redirect_uri` it wants the answer sent back to, and
   the `scope` (the specific permissions it's requesting, e.g. `openid email`).
2. **User authenticates and consents.** On the AS's own page — not the Client's —
   the user logs in (this is where the real authentication happens) and approves the
   requested scopes. The Client never sees any of this.
3. **AS redirects back with a short-lived code.** The AS sends the browser back to
   the Client's `redirect_uri` with an **authorization code** in the URL — a
   one-time, short-lived value. Crucially, this code is *not* the token; it is a
   claim ticket you redeem for one.
4. **Client exchanges the code for tokens (back channel).** The Client makes a
   direct, server-to-server call to the AS's `/token` endpoint, sending the code.
   The AS validates it and returns the **access token** (and, with OIDC, an
   `id_token`). This step happens over a direct HTTPS connection the browser can't
   see or tamper with.
5. **Client uses the access token** to call the Resource Server for the actual data.

Why the two-step "code, then exchange" dance instead of just handing back a token in
the URL? Because a URL is *leaky*: it lands in browser history, server logs, and
`Referer` headers. The authorization code is deliberately short-lived and
single-use, and the valuable token only travels over the invisible back channel. The
code by itself is nearly useless to a thief — *provided* the exchange step is
protected, which is what PKCE (next section) guarantees.

Here is the full flow **as this project actually implements it**, including the three
defences introduced in section 5 (`state`, PKCE, `nonce`) and the callback `iss`
check. This is a faithful picture of `internal/oauth/flow.go`:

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

> **Term check.**
> - *endpoint* — a specific URL on a server that does one job (`/authorize`,
>   `/token`).
> - *redirect_uri* — the Client URL the AS sends the user back to. It is
>   security-critical: it's where the code lands. (See "open redirect" in
>   Chapter 2 — this project ships an exact-match allowlist for it, though note the
>   README's honest caveat that the allowlist is unit-tested but *not yet wired into*
>   the flow engine.)
> - *scope* — the set of permissions being requested.
> - *back channel / front channel* — the *front channel* is the browser (visible,
>   tamperable, via redirects); the *back channel* is a direct server-to-server
>   call (invisible to the browser). Sensitive steps belong on the back channel.
> - *refresh token* — a longer-lived token used to get a fresh access token without
>   sending the user through login again. This project rotates it: on refresh it
>   adopts the new one and discards the old (`internal/oauth`, `Refresh`).

---

## 5. Why PKCE, `state`, and `nonce` exist

The bare flow in section 4 has three specific holes. Each of these parameters plugs
exactly one of them. The best way to understand a defence is to picture the attack it
stops, so for each we describe "what happens without it."

### `state` — stops CSRF on the callback

**The parameter:** an unguessable random value the Client generates *before* the
redirect, sends in step 1, and expects to receive back unchanged in step 3. On the
callback, the Client compares what came back against what it stored; if they don't
match, it aborts.

> **Term check — CSRF (Cross-Site Request Forgery):** an attack where a victim's
> browser is tricked into making a request the attacker crafted, riding on the
> victim's session.

**Without it:** an attacker starts an OAuth flow with *their own* account, captures
the resulting authorization code, and then tricks your logged-in browser into
hitting your Client's callback URL with the attacker's code. Your Client, seeing a
valid-looking callback, completes the exchange — and now *your* session is silently
linked to the *attacker's* account (a "login CSRF" / account-fixation attack). You
think you're using your account; you're actually feeding your data into theirs.
Because `state` is unguessable and tied to *your* browser's flow, the forged
callback carries the wrong `state` and is rejected.

In this project: generated in `internal/state` (256 bits of entropy) and compared in
constant time in `internal/oauth` (`flow.go`: `state mismatch: possible CSRF`).

### PKCE — stops an intercepted or downgraded authorization code

> **Term check — PKCE (Proof Key for Code Exchange, RFC 7636, pronounced
> "pixy"):** a mechanism that ties the code exchange to a secret only the original
> Client knows. It works like this:
> - Before redirecting, the Client generates a random secret, the **code_verifier**.
> - It sends only a hash of it — the **code_challenge**, computed as
>   `BASE64URL(SHA256(code_verifier))`, called the **S256** method — in step 1.
> - When exchanging the code in step 4, it sends the original `code_verifier`.
> - The AS re-hashes the verifier and checks it matches the challenge it saw
>   earlier. Only the Client that started the flow can produce the matching verifier.

**Without it:** on platforms where the authorization code can be intercepted — a
malicious app registered for the same custom URL scheme on mobile, a leaked
`Referer`, a proxy — a thief who grabs the code can simply redeem it for tokens. The
code alone is enough. With PKCE, the stolen code is useless: the thief doesn't have
the `code_verifier`, so the exchange fails.

**The "downgrade" footgun specifically:** RFC 7636 also defines a `plain` method
where the challenge *equals* the verifier (no hashing). If a Client or AS accepts
`plain`, an attacker who intercepts the challenge learns the verifier directly,
defeating the whole point. A safe Client must offer **S256 only** and never fall
back to `plain`.

In this project: `internal/pkce` produces **S256-only** pairs and *deliberately
exposes no `plain` option* — the downgrade simply isn't reachable. It's confirmed
against the RFC 7636 test vector in the unit tests.

### `nonce` — stops `id_token` replay (OIDC-specific)

**The parameter:** a second unguessable random value, generated per request and sent
in step 1. The AS embeds it as a claim inside the `id_token` it issues. After
verifying the token, the Client checks the `nonce` claim equals the value it
generated for *this* flow.

> **Term check — replay attack:** an attacker captures a valid message (here, a
> signed `id_token`) and re-submits it later to impersonate the original.

**Without it:** a signed `id_token` is a self-contained proof of identity. If an
attacker captures one — from logs, a compromised channel, a shared device — they
could present that same valid, correctly-signed token to your Client in a *new* login
attempt and be accepted as that user. The signature checks out; the token is
genuine; it's just being reused. The `nonce` binds each `id_token` to one specific
login request: a replayed token carries the *old* nonce, which won't match the new
request, so it's rejected.

In this project: the `nonce` is generated in `internal/state`, threaded through the
request in `internal/oauth`, and checked *after* signature verification in
`internal/oidcverify` (`CheckNonce`). Note it's checked *caller-side* — the JWT
library verifies the token is genuine, but binding it to *your* request is left to
you, which is precisely the kind of gap this project exists to close.

### One more: the callback `iss` check (RFC 9207) — stops mix-up attacks

Not one of the classic three, but the same shape of defence, so it belongs here.
When a Client talks to *more than one* Authorization Server, an attacker can try a
**mix-up attack**: trick the Client into sending a code it obtained from AS-A to the
token endpoint of AS-B (or vice-versa), crossing the wires. RFC 9207 adds an `iss`
(issuer) parameter to the callback so the Client can confirm the response came from
the AS it *expected*. This project checks it in `internal/oidcverify` (`CheckIssuer`)
before doing anything with the code.

> Chapter 2 walks through each of these as a hands-on "footgun" with the failing and
> passing test cases. Here the goal is only that you understand *why each one exists*.

---

## 6. What OIDC adds: the `id_token` — and why an access token is not proof of identity

Now the payoff of section 1. Everything so far (`state`, PKCE, the code exchange)
is plain OAuth 2.0 — pure *authorization*. The Client ends up holding an **access
token**: a ticket that the Resource Server accepts. But consider what that access
token actually tells the Client about *who the user is*:

**Nothing reliable.** An access token is designed to be consumed by the *Resource
Server*, not understood by the Client. In many systems it's an opaque string — the
Client literally cannot read it. Even when it's readable, its contents and audience
are the Resource Server's concern. Using "I received an access token" or "the access
token has a `sub` field" as your login signal is the classic footgun, for a concrete
reason: an access token is a **bearer** credential (like that movie ticket — whoever
holds it, uses it). A malicious or buggy app could hand your Client an access token
it obtained for a *different* purpose, and if your Client treats "valid access token"
as "valid login", it can be tricked into logging in the wrong user. The access token
answers "may the bearer access resource X?", never "who is the bearer?"

**OIDC's fix is a separate, purpose-built identity document: the `id_token`.**

> **Term check — `id_token`:** a **JWT (JSON Web Token)** — a JSON payload that is
> *cryptographically signed* by the Authorization Server. "Signed" means the AS
> used a private key so that anyone with the matching public key can verify the
> token was issued by that AS and hasn't been altered. Unlike an access token, the
> `id_token` is *meant for the Client to read*, and it exists specifically to say
> "here is who just authenticated."

An `id_token` only counts as proof of identity if you verify it. The essential
claims (fields) and why each matters:

| Claim | Meaning | Why you must check it |
|---|---|---|
| `iss` (issuer) | Which AS issued this token. | Confirms it came from the AS you trust, not an attacker's. |
| `aud` (audience) | Which Client the token is *for* (your `client_id`). | An `id_token` minted for a *different* Client is not yours to accept — checking `aud` stops you honouring someone else's token. |
| `exp` (expiry) | When the token stops being valid. | An expired token must be rejected; identity claims go stale. |
| `nonce` | The per-request value from section 5. | Binds this token to *your* login request, stopping replay. |
| `sub` (subject) | The stable, unique ID of the user. | *This* — not anything in the access token — is your reliable answer to "who are you?" |

**Verifying the signature is where hand-rolled crypto goes to die**, so this project
deliberately does *not* reinvent it: signature, `iss`, `aud`, and `exp` checks are
delegated to the maintained `coreos/go-oidc` library, which fetches the AS's public
keys (its JWKS) and validates the token. What the library leaves to the *caller* —
and what this project adds by hand — is binding the token to your request: the
`nonce` check and the callback `iss` check in `internal/oidcverify`. After all
checks pass, the Client reads `id_token.sub` as the authenticated user's identity
(`flow.go`: `Subject: idt.Subject`).

**The contrast, made concrete by this repo.** The Client Credentials grant
(`go run ./cmd/oauthclient -mode m2m`) is machine-to-machine: no user, no browser,
and therefore *no `id_token`*. `internal/clientcreds` structurally refuses to let you
misread it as a login — its `Result` type has **no `Subject` and no `IDToken`
field** at all. There is literally nothing to mistake for a user. That is the whole
"authorization vs. authentication" lesson turned into a type signature: if there was
no authentication, the code gives you nothing that looks like an identity.

```mermaid
flowchart TB
  subgraph AT["Access token — an authORIZATION ticket"]
    A1["Audience: the Resource Server"]
    A2["Answers: may the bearer access resource X?"]
    A3["Often opaque to the Client"]
    A4["NOT proof of who the user is"]
  end
  subgraph IT["id_token — an authENTICATION document (OIDC)"]
    B1["Audience: your Client (aud = client_id)"]
    B2["Answers: who just authenticated? (sub)"]
    B3["Signed JWT: verify iss / aud / exp / signature / nonce"]
    B4["THIS is your login signal"]
  end
```

---

## 7. Where to go next

You now have the mental model: OAuth grants *access* via tokens without sharing
passwords; the Authorization Code flow (with PKCE) is how a Client obtains those
tokens safely; `state`, PKCE, and `nonce` each close one specific attack; and OIDC's
`id_token` — verified, not merely received — is the only thing that answers "who are
you?"

Chapter 2 turns each of these from theory into a concrete **footgun**: the mistake,
the attack it enables, and the passing/failing tests in this repo that prove the
defence works. Read it next.

**→ [Chapter 2 — The footguns, and how they're defended](./02-footguns.md)**

---

<!-- nav -->
prev: — · [index](../README.md) · [next: 02-footguns »](./02-footguns.md)
**English** · [繁體中文](../zh-Hant/01-concepts.md) · [简体中文](../zh-Hans/01-concepts.md)
