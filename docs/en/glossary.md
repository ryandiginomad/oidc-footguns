<!-- nav -->
**English** · [繁體中文](../zh-Hant/glossary.md)
prev: [« 03-architecture](./03-architecture.md) · [index](../README.md) · next: —

# Glossary

Every term these chapters use, in the sense this project uses it. Each entry gives the
plain meaning first and then the reason you would care, which is usually a check in
[Chapter 1](./01-concepts.md) or a footgun in [Chapter 2](./02-footguns.md).

---

**Access token**: the string a client presents to an API so the API hands over data, like a
ticket that admits whoever holds it. It carries permission and no identity, and reading a login
out of one is where Chapter 1 starts.

**Authentication**: proving who somebody is, the way a passport does at a border. OAuth on its
own never answers that question, and every part of OIDC exists because something has to.

**Authorization**: granting permission for one specific thing, without establishing who is
asking. A cinema ticket works this way and so does an access token, which is why neither can
stand in for a login.

**Authorization code**: a short-lived, single-use value the Authorization Server drops on your
callback URL once the user approves. You redeem it for tokens over a direct server call, so no
token ever passes through browser history or a `Referer` header.

**Authorization Code flow**: OAuth's five-step recipe for an app acting on behalf of a
logged-in human, and the one this repo implements. Redirect, login, code back, exchange, call
the API; the defences in Chapter 1 each plug one hole in that sequence.

**Authorization Server (AS)**: whichever party already holds the user's password, checks it,
and issues the tokens. `internal/mockidp` plays that part locally and `internal/provider`
points the same client at Google, so no password ever reaches this code.

**Back channel**: a direct server-to-server request the browser never sees. Redeeming the code
happens here, which is the whole reason steps 3 and 4 of the flow were not merged into one.

**Bearer**: describes a credential that works for whoever is holding it, with no question asked
about how they got it. Access tokens are bearer credentials, so a stolen one works at once and
the Resource Server has no way to notice.

**Client**: OAuth's name for the app requesting access on the user's behalf, which is what the
code in this repository is. It never handles the user's password, so everything it can get
wrong is a check it either ran or skipped.

**Client Credentials grant**: machine-to-machine OAuth, where an app authenticates as itself
and no user, browser, or consent screen appears. No `id_token` comes back because nobody was
authenticated, and `clientcreds.Result` has no `Subject` field to mistake for one.

**Confidential client**: one that runs somewhere the user cannot inspect, so it can hold a
`client_secret` and prove itself with it. `go run ./cmd/oauthclient -mode m2m` is such a
client; an app you ship to a user's device is not.

**Footgun**: code that reads sensibly, compiles, runs without error, and is insecure anyway.
OAuth has an unusual number of them because the specs leave so many checks to the caller, and
skipping one costs nothing until somebody attacks.

**Front channel**: everything that travels through the user's browser, meaning redirects and
URLs. Anyone with an extension, a proxy, or the history file can read it and sometimes rewrite
it, which is all footgun 3's downgrade needs.

**id_token**: the signed document naming the user who just authenticated, and the one thing
OIDC adds to OAuth. Read it only after checking signature, `iss`, `aud`, `exp` and `nonce`;
skipping `aud` accepts a token minted for another app.

**JWKS (JSON Web Key Set)**: published public keys, fetched over HTTP, that let anyone verify a
signature the Authorization Server made. The mock provider serves its own at `/jwks`, so a
forgery refused in these tests was refused by real cryptography.

**JWT (JSON Web Token)**: JSON that has been signed, so anyone holding the issuer's public key
can tell who issued it and that nobody edited it since. An `id_token` is a JWT; an access token
may be one too, and readable is not the same as trustworthy.

**Mix-up attack**: sending a code obtained from one Authorization Server to a different one's
token endpoint, after an attacker crossed the wires between two providers you trust. RFC 9207
has the AS stamp `iss` on the callback; `CheckIssuer` compares it.

**nonce**: an unguessable value your client invents for one login attempt and expects back
inside the verified `id_token`. A replayed token carries an older one and fails, and
`CheckNonce` treats a missing value on either side as failure.

**OAuth 2.0**: RFC 6749 and the specs around it, the standard for letting an app act on your
behalf without ever seeing your password. It hands out permissions and promises nothing about
identity, which is the gap OIDC was written to fill.

**OIDC (OpenID Connect)**: identity layered on top of OAuth 2.0, delivering a checkable answer
to "who just authenticated?" as the `id_token`. Not confusing that answer with an access token
is what this whole project is about.

**PKCE (Proof Key for Code Exchange, RFC 7636)**: tying the code exchange to a secret only the
app that started the flow knows. A stolen code is then useless on its own, and `internal/pkce`
offers no constructor that builds the weaker `plain` pair.

**Public client**: one that cannot keep a secret, because anyone can decompile the binary or
read the JavaScript. It authenticates with a `client_id` that was never private, which leaves
PKCE as the only thing binding the exchange to it.

**redirect_uri**: your client's own URL, registered with the provider, that the browser returns
to carrying the code. Steer that callback elsewhere and you collect codes, which
`internal/redirect` guards against, though no non-test file imports it yet.

**refresh token**: what you trade for a fresh access token once the old one expires, without
sending the user through login again. The doc comment on `RefreshResult` tells callers they
MUST store the returned token and discard the one they sent.

**Relying party**: another name for the Client, used when the subject is identity rather than
access. It relies on the Authorization Server's `id_token` to learn who the user is, instead of
checking a password itself.

**Resource Owner**: you, in almost every flow: the human who owns the data and decides who may
reach it. The Client Credentials grant has no Resource Owner at all, which is exactly why it
returns no `id_token`.

**Resource Server**: an API holding the protected data, which takes a token and serves whatever
the token allows. It never re-checks who is holding that token, which is what makes a stolen
access token worth stealing.

**S256**: PKCE's hashed method, whose challenge is `BASE64URL(SHA256(code_verifier))`. RFC 9700
says clients SHOULD use it and servers MUST check a presented verifier against the recorded
challenge and method; it does not ban `plain`.

**scope**: how much access the client is asking for, sent in the redirect as a list such as
`openid email`. It is what makes delegated access limited, instead of the all-or-nothing you
get from handing somebody your password.

**state**: random bytes your client generates before the redirect and compares, byte for byte,
when the callback arrives. It is the only thing tying a callback to the browser that started
the flow, and `x/oauth2` attaches one but never compares it.

**Token rotation**: issuing a new refresh token on every refresh and killing the old one. The
mock provider here does exactly that, so a client that keeps its original token looks to the
provider like a thief replaying a stolen one.

---

<!-- nav -->
**English** · [繁體中文](../zh-Hant/glossary.md)
prev: [« 03-architecture](./03-architecture.md) · [index](../README.md) · next: —
