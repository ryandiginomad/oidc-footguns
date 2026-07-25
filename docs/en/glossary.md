<!-- nav -->
prev: [« 03-architecture](./03-architecture.md) · [index](../README.md) · next: —
**English** · [繁體中文](../zh-Hant/glossary.md) · [简体中文](../zh-Hans/glossary.md)

# Glossary

One-line, teaching-tone definitions for every term used in this project's docs. If a
term reads strangely in isolation, it's explained in more depth (with the attack it
defends against, where relevant) in [Chapter 1](./01-concepts.md) or
[Chapter 2](./02-footguns.md) — this page is a quick lookup, not a replacement for
reading them.

---

**Access token** — the credential the Client uses to call the Resource Server. It
answers "may the bearer access resource X?", never "who is the bearer?" — it's a
**bearer** credential (whoever holds it, gets in, like a movie ticket), often opaque
to the Client, and is *not* proof of identity even when it happens to be readable.

**Authorization code** — the short-lived, single-use value the Authorization Server
hands back to the Client's `redirect_uri` after the user logs in and consents. It is
not a token itself — it's a claim ticket the Client redeems for tokens at the `/token`
endpoint, over the back channel, so the valuable tokens never travel through the
leakier front channel (browser URLs, history, `Referer` headers).

**Authorization Server (AS)** — the trusted party that authenticates the Resource
Owner and issues tokens. In the hotel analogy it's the front desk: it checks your ID
and programs the keycard. This project's `internal/mockidp` package plays this role
for local testing; `internal/provider` can point the same Client at a real AS
(Google).

**Client** — the third-party app requesting access on the Resource Owner's behalf. It
never sees the user's password — it only ever receives a token from the Authorization
Server. The code in this repository *is* the Client (also called the "relying party"
when talking about its OIDC/identity role).

**Confidential vs. public client** — a **confidential client** can keep a secret (a
`client_secret`) safely, because it runs on a server the user can't inspect — the
Client Credentials grant in this project (`internal/clientcreds`) is a confidential
client authenticating with such a secret. A **public client** cannot keep a secret
(a mobile app or SPA, where anyone can decompile the binary or read the JS), so it
must rely on PKCE instead of a client secret to protect the code exchange.

**Client Credentials grant** — the OAuth grant for machine-to-machine calls: no user,
no browser, no consent screen. The Client authenticates directly with its own
credentials and gets an access token for itself. Because there's no user in the
picture, there is no `id_token` either — this project's `internal/clientcreds.Result`
type structurally has no `Subject` or `IDToken` field, so there's nothing to
accidentally misread as a login.

**id_token** — the JWT that OIDC adds on top of OAuth, purpose-built to answer "who
just authenticated?" Unlike an access token, it's meant for the Client to read; after
verifying its signature and claims (`iss`, `aud`, `exp`, `nonce`), the Client trusts
its `sub` claim as the user's identity. This is the whole reason OIDC exists.

**JWKS (JSON Web Key Set)** — the set of public keys an Authorization Server
publishes (this project's mock AS serves it at `/jwks`) so that anyone holding an
`id_token` can fetch the matching public key and verify its signature. This project
delegates JWKS fetching and signature verification to `coreos/go-oidc` rather than
hand-rolling it.

**JWT (JSON Web Token)** — a JSON payload that is cryptographically signed, so anyone
with the issuer's public key can verify who issued it and that it hasn't been
altered. The `id_token` is a JWT; access tokens *may* be JWTs too, but the Client
should never treat that as license to trust their contents the way it trusts a
verified `id_token`.

**Mix-up attack** — an attack where a Client talking to more than one Authorization
Server gets tricked into sending a code obtained from AS-A to AS-B's token endpoint
(or vice-versa), crossing the wires between two providers it trusts. Defended by
checking the callback's `iss` (issuer) parameter, per RFC 9207, before doing anything
with the code.

**nonce** — a random, unguessable value the Client generates per login attempt, sends
in the initial redirect, and later finds echoed back inside the verified `id_token`.
Its whole job is stopping replay: a captured, genuinely-valid `id_token` from a
*previous* login carries the *old* nonce, so replaying it into a new flow fails the
check.

**OIDC (OpenID Connect)** — the thin identity layer built on top of OAuth 2.0. Where
OAuth only grants access, OIDC adds a verifiable answer to "who are you?" via the
`id_token`. This project's core lesson is not confusing the two.

**OAuth 2.0** — the standard for **delegated authorization**: letting an app get
limited, revocable access to your resources without ever seeing your password. On
its own it makes no identity guarantees — that's what OIDC adds.

**PKCE (Proof Key for Code Exchange, RFC 7636, "pixy")** — a defense that ties the
code exchange to a secret only the Client that started the flow knows, so a stolen
authorization code is useless on its own. **S256** is the required hashing method
(`code_challenge = BASE64URL(SHA256(code_verifier))`); the RFC's `plain` method
(challenge equals verifier, unhashed) is a downgrade that defeats the point, and this
project's `internal/pkce` doesn't even expose it as an option.

**redirect_uri** — the Client URL the Authorization Server sends the user's browser
back to with the authorization code. It's security-critical because it's where the
code lands; an attacker who can redirect that callback elsewhere can steal the code.
This project ships an exact-match allowlist for it in `internal/redirect` — honestly
flagged in the README as implemented and unit-tested but *not yet wired into* the
flow engine.

**refresh token** — a longer-lived token used to obtain a fresh access token without
sending the user through login again. This project practices **token rotation**
(below) on refresh rather than reusing the same refresh token indefinitely.

**Relying party** — the OIDC-specific name for the Client, used when emphasizing its
role in *identity*: it "relies on" the Authorization Server's `id_token` to know who
the user is, rather than authenticating the user itself.

**Resource Owner** — the human who owns the protected data and can grant access to
it. In the hotel analogy, the guest. Usually "you" — usually, but not always: the
Client Credentials grant has no Resource Owner at all, which is exactly why it has no
`id_token`.

**Resource Server** — the server holding the protected data, which accepts tokens and
serves the resource. In the hotel analogy, the room door lock: it checks the keycard
but doesn't re-verify who's holding it, which is exactly why a stolen access token is
dangerous.

**scope** — the set of specific permissions a Client is requesting (e.g. `openid
email`), sent in the initial redirect to the Authorization Server. It's how OAuth
achieves *limited* access instead of the all-or-nothing access of sharing a password.

**state** — an unguessable random value the Client generates before redirecting,
sends in step 1 of the flow, and checks for an exact match when the callback comes
back. It stops CSRF on the callback: without it, an attacker can trick your browser
into completing *their* login flow inside *your* Client session.

**Token rotation** — on every refresh-token use, the Authorization Server issues a
*new* refresh token and the old one is discarded — never reused. This project's
mock AS and `internal/oauth.Refresh` implement exactly this, so a stale, previously-used
refresh token is rejected if it's replayed later.
