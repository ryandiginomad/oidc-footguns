# oidc-footguns guide

One OAuth 2.0 and OIDC client in Go, small enough to read line by line, with a
mock identity provider in the same repo so `go run ./cmd/oauthclient` works with
no account, no client ID, and no network. Every defence in it arrives with the
attack that lands when you leave it out, and with a test that fires that attack
at the shipped code and demands a refusal.

Read forward from chapter 0. If `state`, PKCE, `nonce`, and `id_token` are
already words you have had to defend, chapter 2 is the part you came for.

| Chapter | What happens in it | English | 繁體中文 |
|---|---|---|---|
| **0. Run it first** | One command, six lines of output, and a deleted `state` comparison that hands your session to somebody else. | [read](en/00-overview.md) | [閱讀](zh-Hant/00-overview.md) |
| **1. Concepts** | The protocol built up out of the trouble it was invented to fix, opening with a genuine token that says nothing about who is holding it. | [read](en/01-concepts.md) | [閱讀](zh-Hant/01-concepts.md) |
| **2. Footguns** | Nine of them, each with the naive code, the attacker walking through it, the fix, and the test that asserts the refusal. | [read](en/02-footguns.md) | [閱讀](zh-Hant/02-footguns.md) |
| **3. Architecture** | Which package owns which decision, what the mock provider cannot tell you, and where the finished work stops. | [read](en/03-architecture.md) | [閱讀](zh-Hant/03-architecture.md) |
| **Glossary** | Every term in the sense this project uses it, each with the attack it exists to stop. | [read](en/glossary.md) | [閱讀](zh-Hant/glossary.md) |

If you only want the demo running, the [root README](../README.md) has the commands.
