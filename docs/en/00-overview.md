<!-- nav -->
prev: — · [index](../README.md) · [next: 01-concepts »](./01-concepts.md)
**English** · [繁體中文](../zh-Hant/00-overview.md) · [简体中文](../zh-Hans/00-overview.md)

# Chapter 0 — Overview

## 1. What this is

`oidc-footguns` is a **correct-by-default OAuth 2.0 / OIDC client** (in OAuth
terms, a "relying party") written in Go. "Client" here means the app that wants
to log a user in or act on their behalf — not a browser, not the identity
provider. Concretely, it runs the **Authorization Code flow with PKCE**
end-to-end against a **built-in mock provider** (`internal/mockidp`) that
lives in the same process. That last part matters for how you'll use this
repo: there's no external identity provider to register with, no client ID to
obtain, no redirect URI to configure anywhere. Clone it, run one command, and
you're watching a real authorization-code exchange happen against a real
(if mock) authorization server, entirely on your own machine.

```bash
go run ./cmd/oauthclient
```

That single command starts the mock provider, drives the full flow, verifies
the identity token it gets back, and saves the resulting tokens to
`demo.tokens.json` with the file permissions locked down (`0600`) — while
printing each step to your terminal with secrets masked. There's also a
Client Credentials (machine-to-machine) mode; see Chapter 2 for why that mode
deliberately hands back no user identity at all.

The point of this repo isn't "here is a library, go integrate it." It's "here
is what a *correct* OAuth/OIDC client looks like, line by line, including the
mistakes it's specifically built not to make."

## 2. Who this guide is for

You can write code, but you have never personally implemented an OAuth or
OIDC flow — you've maybe clicked "Sign in with Google" a thousand times as a
user, but never had to build the client side of that button. Concepts like
`state`, PKCE, `nonce`, or `id_token` are names you've seen in passing, not
things you could explain the purpose of.

**If any of those terms are unfamiliar, don't start here — start with
[Chapter 1 — Concepts](./01-concepts.md).** It builds OAuth and OIDC up from
the problem each piece solves, with no assumed prior knowledge. This overview
assumes you'll read that chapter (or already know its contents) before moving
into the footguns themselves.

## 3. The footguns teaching method

A "footgun" is a way the API or the protocol *lets* you shoot yourself in the
foot — code that looks reasonable, runs without error, and is quietly
insecure. OAuth and OIDC are unusually rich in these, because the protocol
has several places where skipping a check produces a client that works
perfectly in every manual test and fails only when someone attacks it.

This project teaches each footgun with the same three-beat structure,
repeated for every defence in the table below:

1. **Naive breaks.** We show the version of the code you'd plausibly write if
   you'd never seen this repo — the one that omits the check — and describe
   concretely how an attacker exploits its absence.
2. **Fix.** We show the actual defence this repo ships, and why it closes
   exactly that hole and nothing more.
3. **Proven test.** We point at the adversarial test that attacks the fixed
   code and asserts the attack is rejected — so the claim "this is defended"
   isn't a comment in a README, it's a passing test you can run yourself.

The proof lives in `internal/oauth/attack_test.go`. It doesn't test the happy
path — the end-to-end test elsewhere does that — it exists purely to attack:
it feeds the flow tampered `state`, a mix-up issuer, a forged token
signature, a replayed `nonce`, and a wrong audience, one at a time, and
asserts every single one is **rejected**. Chapter 2 walks through each of
these footguns individually, pointing at the exact naive code, the exact
fix, and the exact test that proves it.

```mermaid
flowchart LR
  A["Naive version<br/>(check omitted)"] -->|"attacker input"| B["Exploit succeeds<br/>(shown, not shipped)"]
  C["Fixed version<br/>(this repo's code)"] -->|"same attacker input"| D["attack_test.go asserts:<br/>REJECTED"]
```

## 4. How to read

The chapters build on each other in order:

1. **[01 — Concepts](./01-concepts.md)** — OAuth and OIDC from first
   principles: the four roles, the Authorization Code flow, and why `state`,
   PKCE, and `nonce` exist. Read this first if any of those terms are new.
2. **02 — Footguns** *(next)* — each defence in the table above, taught as
   naive-breaks / fix / proven-test.
3. **03** and the **glossary** — deeper mechanics and terms, referenced from
   the earlier chapters as you need them.

Reading is enough to follow the ideas, but this repo is built to be *run*:

```bash
go run ./cmd/oauthclient
```

Run it once before or alongside Chapter 2 — seeing the real flow print each
step (state generated, redirect issued, code exchanged, token verified) makes
the footgun-by-footgun walkthrough concrete instead of abstract.

**→ [Chapter 1 — Core concepts: OAuth 2.0 and OIDC from first principles](./01-concepts.md)**

---

<!-- nav -->
prev: — · [index](../README.md) · [next: 01-concepts »](./01-concepts.md)
**English** · [繁體中文](../zh-Hant/00-overview.md) · [简体中文](../zh-Hans/00-overview.md)
