<!-- nav -->
**English** · [繁體中文](../zh-Hant/00-overview.md) · [简体中文](../zh-Hans/00-overview.md)
prev: — · [index](../README.md) · [next: 01-concepts »](./01-concepts.md)

# Chapter 0: Run it first

OAuth is hard to learn by reading. Messages travel between four parties, half of
them ride inside browser redirects you never see, and the mistakes that matter
produce no error at all. So before any of that, watch one happen on your own
machine:

```bash
go run ./cmd/oauthclient
```

That is the entire setup. No account to create, no client ID to fetch from a
cloud console, no redirect URI to register with anybody, nothing to configure.
The identity provider ships inside this repo (`internal/mockidp`) and starts in
the same process as the client. It signs its tokens with a fresh RSA key and
publishes a JWKS the way a real provider does, so the verification you are about
to watch is genuine verification of a genuine signature.

Here is what the command does with those few seconds. It starts that provider,
opens a callback listener on a random loopback port, generates the values the
flow needs, and sends your browser to the provider's `/authorize`. The provider
redirects straight back, so the only browser tab you see is one telling you to
close it. The client then trades the authorization code for tokens, verifies the
`id_token` that comes back, and writes the result to disk. Every step prints as
it happens, with secrets cut down to their first and last four characters:

```text
→ mock OIDC provider at http://127.0.0.1:53178
→ generated state=kZ9x…4Qw2 nonce=7fTb…u1Kd pkce_verifier=Mn3p…zR7a (S256)
→ opening browser to authorize…
→ callback received: code=code…9bQ1 state=kZ9x…4Qw2 iss=http://127.0.0.1:53178
→ flow OK. subject=user-123 access_token=acce…Xm2v
→ tokens saved 0600 to demo.tokens.json
```

Six lines, and that is a complete Authorization Code flow with PKCE, end to end,
against a real (if mock) authorization server. The last one is quietly doing more
than it says. `demo.tokens.json` is written atomically at mode `0600`, and the package
that wrote it refuses to *read* any token file whose permissions are looser than
that. A demo run cannot leave a world-readable secret in your working directory,
and cannot silently trust one it finds there.

Which is not the same as safe. A `0600` file is still a plaintext secret sitting
on a disk, and `internal/tokenstore` says so in its own doc comment: production
belongs in an OS keychain, and that is roadmap rather than done. Where a defence
in here is built but not yet wired into the live flow, these docs say so out loud
instead of counting it.

If you have clicked "Sign in with Google" a thousand times and never had to build
the other side of that button, this guide was written for you. In OAuth's own
vocabulary, the thing you just ran is the **client**, also called the relying
party: the app that wants to log a user in, or act on their behalf. Not the
browser, and not the identity provider. Nothing here is meant to be imported as a
dependency. It is one complete, correct-by-default client in Go, small enough to
read line by line, and these docs exist to say why each of those lines is there.

Because running it shows you the shape of the protocol and tells you nothing
about which lines are load-bearing. Take a single one.

Somewhere in `internal/oauth`, the client generated a random `state` before the
redirect and compared it against the value that came back on the callback. Delete
the comparison. Run the demo again. It still works. Browser opens, code arrives,
session starts, and nothing prints in red.

Now watch an attacker use that. He begins a real login against your app with his
own account and follows it far enough to be holding a valid authorization code,
then stops without redeeming it. Instead he gets your browser to fetch your
callback URL carrying his code, which an `<img>` tag on any page you visit is
enough to do.

Your client sees a well-formed callback, exchanges the code, and hands you a
session bound to his account. You are now logged in as him. Every card number,
file, and private note you save from that moment lands somewhere he can log into
and read at leisure. The login worked. That is precisely what makes it so hard to
notice.

The comparison you deleted is what stops him. He cannot guess 256 bits of
randomness that were generated for your browser's flow and never left it, so his
forged callback shows up carrying the wrong `state`, and `Flow.Finish` refuses it
with `state mismatch: possible CSRF` before going anywhere near the code. The
comparison runs in constant time, so it cannot be probed a byte at a time either.

Then the third part, which is the one that keeps the claim honest.
`internal/oauth/attack_test.go` contains no happy path at all; a separate
end-to-end test covers that. This file exists to attack. It drives a genuine
authorization request, overwrites the returned `state` with `"tampered-state"`,
and asserts the exchange fails. Same file, same shape, for a mix-up issuer, a
forged signature, a replayed `nonce`, a wrong audience, and a wrong PKCE
verifier, one at a time, every one of them asserted rejected.

Three beats, then: the version you would plausibly have written, the attack that
lands on it, and a test that fires that same attack at the shipped code and
demands a refusal.

```mermaid
flowchart LR
  A["Naive version<br/>(check omitted)"] -->|"attacker input"| B["Exploit succeeds<br/>(shown, not shipped)"]
  C["Fixed version<br/>(this repo's code)"] -->|"same attacker input"| D["attack_test.go asserts:<br/>REJECTED"]
```

A hole like that missing `state` check has a name in this repo. A **footgun** is
a place where the protocol politely hands you the gun: code that reads sensibly,
compiles, runs without error, passes every test you would have thought to write,
and is quietly insecure anyway. OAuth and OIDC have an unusual number of them,
because the specs leave so many of the checks to the caller, and skipping one
costs you nothing until the day someone attacks. Chapter 2 walks through nine,
each with the naive code, the fix, and the test.

The demo has a second mode as well. `go run ./cmd/oauthclient -mode m2m` runs the
Client Credentials grant against the same mock provider, this time configured as
a confidential client holding a secret. No browser opens. No `id_token` comes
back either, because no user appears anywhere in that exchange, and the result
type has no field for a subject to be read out of. Chapter 2 explains why
returning no identity there is a defence rather than a gap.

All of this assumes the vocabulary is already yours. If `state`, PKCE, `nonce`,
and `id_token` are words you have watched go past without ever having to defend
one, start a chapter earlier. Chapter 1 builds each piece out of the trouble it
was invented to fix, opening with an access token that is completely genuine,
correctly issued, properly signed, and still tells you nothing whatsoever about
who is holding it. Chapter 3 and the glossary sit behind those two, for the
wiring and the terms, whenever you want them.

**→ [Chapter 1: OAuth 2.0 and OIDC, built up from the problem](./01-concepts.md)**

---

<!-- nav -->
**English** · [繁體中文](../zh-Hant/00-overview.md) · [简体中文](../zh-Hans/00-overview.md)
prev: — · [index](../README.md) · [next: 01-concepts »](./01-concepts.md)
