<!-- nav -->
[English](../en/02-footguns.md) · **繁體中文** · [简体中文](../zh-Hans/02-footguns.md)
[« 01-concepts](./01-concepts.md) · [index](../README.md) · [03-architecture »](./03-architecture.md)

# 第 2 章 — Footgun 們，以及它們如何被防禦

第 1 章建立了心智模型：OAuth 授予*存取權*（access）、OIDC 證明*身分*（identity），而 Authorization Code + PKCE flow 就是 Client 安全取得 token 的方式。這一章是回報時刻。它會逐一拆解一個天真（naive）的 OAuth/OIDC client 會被攻陷的每一種具體方式——也就是 *footgun*（自傷陷阱）——並說明錯誤本身、它讓哪種攻擊成立、這個 repo 出貨的防禦手段，以及證明該防禦確實有效的測試。

以下每一小節都遵循**相同的四拍格式**，所以你可以用任何順序閱讀：

1. **這個 footgun 是什麼** — 直白說明錯誤本身。
2. **naive 版本為什麼會被攻破** — 具體的攻擊情境，不是空談。
3. **正確版本如何防禦** — 這個 repo 實際做了什麼，附真實 code path。
4. **測試如何證明** — 若防禦回歸（regress）就會失敗的 adversarial 或 unit test，附檔案與函式連結。

開始前先說一句誠實話。這個專案在「函式庫做的」和「我們手工做的」之間畫了一條硬線。簽章與標準 claim 檢查委派給有維護的 `coreos/go-oidc` 函式庫——手刻 JWT 加密*本身*就是一種 footgun（footgun 5）。手寫的防禦是函式庫留給呼叫端（caller）的請求綁定（request-binding）檢查。而當某個防禦已經寫好、但**尚未接進實際 flow**時，這一章會大聲說出來（footgun 7）。roadmap 絕不會被包裝成已完成。

全篇引用的 adversarial 測試位於 `internal/oauth/attack_test.go` 與 `internal/oauth/refresh_attack_test.go`；各防禦的 unit test 則放在對應套件旁邊。

---

## Footgun 1 — Callback 上的 CSRF

**這個 footgun 是什麼。** 你的 Client 的 callback URL（`/callback`）會接受任何送達的 authorization code，卻沒有辦法判斷*這個瀏覽器*是不是真的發起這個 flow 的那個。callback 是一個普通的 GET request；任何人都可以構造一個連結指向它。

**naive 版本為什麼會被攻破。** 這就是*登入 CSRF*（login CSRF，又稱 account fixation）。攻擊者用**自己的**帳號啟動一個真實的 OAuth flow，一路走到拿到一個合法的 authorization code 為止，但不去兌換它。取而代之，他們誘騙你已登入的瀏覽器去造訪你 Client 的 callback URL，但帶的是*攻擊者的* code（一個 image tag、一個連結、一個 redirect）。你的 Client 看到一個格式正確的 callback，兌換了 code，然後悄悄把*你的*session 綁到*攻擊者的*帳號上。從那一刻起，你儲存的一切——付款方式、上傳的檔案、筆記——都流入一個攻擊者掌控、之後可以隨時登入的帳號。你根本不會發現：登入「成功了」。

**正確版本如何防禦。** 在 redirect 之前，Client 產生一個無法猜測的 `state` 值並記住它。Authorization Server 會在 callback 上把 `state` 原樣回傳。Client 只在回傳的 `state` 與自己儲存的相符時才接受這次 callback——而且是用*常數時間*（constant time）比對，這樣比對過程就不會被 timing 攻擊探測。因為攻擊者猜不到綁在你瀏覽器這次 flow 上的 `state`，他們偽造的 callback 會帶著錯誤的 `state`，因而被拒絕。

- 產生：`internal/state` → `NewRandomString()` 產生 256 位元熵（32 個來自 `crypto/rand` 的隨機位元組，以 base64url 編碼成 43 個字元）。
- 比對：`internal/state` → `ConstantTimeEqual()` 包裝了 `crypto/subtle.ConstantTimeCompare`。
- 執行點：`internal/oauth` → `Flow.Finish()` 在對 code 做任何事情之前，就先以 `state mismatch: possible CSRF` 拒絕（`flow.go` 裡的 `ConstantTimeEqual(req.State, cb.State)` guard）。

**測試如何證明。** `TestAttack_stateMismatchRejected`（`internal/oauth/attack_test.go`）先跑一次真實的 authorization request，然後把回傳的 `state` 覆寫成 `"tampered-state"`——正是一個偽造 callback 的樣子——並斷言 `Finish` 會回傳錯誤。在 unit 層級，`TestConstantTimeEqual`（`internal/state/state_test.go`）釘死了比較器的行為，包括不同長度的輸入必定判定為不相等。

---

## Footgun 2 — id_token 重放攻擊

**這個 footgun 是什麼。** 你驗證了一個 `id_token` 確實是由 Authorization Server 簽發的，然後就把它當成一次新鮮的登入。但簽章只證明這個 token *曾經在某個時間點被 AS 簽發過*——不能證明它屬於*現在正在發生的*這次登入嘗試。

**naive 版本為什麼會被攻破。** 一個已簽章的 `id_token` 是一份自成一體、可攜帶的身分證明。如果攻擊者截獲了一個合法的 token——來自一份 server log、一台共用裝置、一份外洩的備份、一個被入侵的 proxy——他們就可以把這個同樣正確簽章的 token 拿到你的 Client 上、發起一次*全新的*登入嘗試。每一項簽章檢查都會通過，因為這個 token 貨真價實；它只是被*重放*（replay）了而已。若沒有逐次請求的綁定，你的 Client 無法分辨「使用者剛剛認證過」和「有人重新提交了上週的 token」。

**正確版本如何防禦。** Client 為每次請求產生一個全新、無法猜測的 `nonce`，並在 `/authorize` 時送出去。AS 會把它以 claim 的形式嵌入 `id_token` 裡。**在**函式庫驗證過 token 為真之後，Client 會檢查 `nonce` claim 是否等於它為*這次* flow 產生的值。被重放的 token 帶的是舊的 `nonce`，不會相符，因此被拒絕。這個檢查刻意放在呼叫端進行：JWT 函式庫確認 token 是真的，但把它綁定到*你的*請求則留給你——這正是這個專案存在的目的所在的那個缺口。空的 nonce 會被當成失敗處理，而不是放行，所以 replay 防護不會被悄悄跳過。

- 檢查：`internal/oidcverify` → `CheckNonce(want, gotFromToken)` — 用常數時間比較器，在值為空*或*不相符時拒絕。
- 順序：`internal/oauth` → `Flow.Finish()` 先呼叫 `verifier.Verify(...)`，*然後*才呼叫 `CheckNonce(req.Nonce, idt.Nonce)`——nonce 只會在 token 已經被驗證過之後才被檢查。

**測試如何證明。** `TestAttack_replayedNonceRejected`（`internal/oauth/attack_test.go`）完成一次真實的 authorization 步驟，然後把 flow 記住的 nonce 換成 `"a-different-nonce-than-the-token-carries"`——模擬一個綁定到*不同*請求的 `id_token` 卻出現在這次 callback 裡——並斷言 `Finish` 會拒絕它。

---

## Footgun 3 — PKCE 降級攻擊

**這個 footgun 是什麼。** PKCE（Proof Key for Code Exchange）把 code 兌換綁定到一個只有原始 Client 知道的秘密上。RFC 7636 定義了*兩種*方法：`S256`，Client 送出 `BASE64URL(SHA256(verifier))`；以及 `plain`，challenge 直接*等於* verifier，完全不做雜湊。任何提供或接受 `plain` 的 client——即使只是當作「備援」——都有降級 footgun。

**naive 版本為什麼會被攻破。** PKCE 的整個重點在於：即使攻擊者截獲了前端通道（front-channel）的 `code_challenge`，仍然無法完成兌換，因為他們還需要未經雜湊的 `code_verifier`，而這個值根本不會走前端通道。用了 `plain` 的話，challenge *就是* verifier——所以截獲 challenge 的攻擊者能直接得知 verifier，並自行兌換被偷走的 authorization code。光是在 `S256` 之外還提供 `plain` 就已經很危險：中間人（man-in-the-middle）可以把請求降級成 `plain`，讓保護失效。

**正確版本如何防禦。** `internal/pkce` 套件只產生 **S256-only** 的配對，API 上*完全沒有 `plain` 選項*——降級不是一個可以被關掉的設定，而是根本無法在這個 API 裡被觸及。這個套件把雜湊計算委派給官方的 `golang.org/x/oauth2` helper（`GenerateVerifier`、`S256ChallengeFromVerifier`），而 `Pair.Method` 永遠是字串 `"S256"`。flow engine 在 `/authorize` 時透過 `oauth2.S256ChallengeOption` 接進來，在 token 兌換時透過 `oauth2.VerifierOption`（`internal/oauth`、`Flow.Start` / `Flow.Finish`）。

**測試如何證明。** `internal/pkce/pkce_test.go` 裡有三個測試把這件事鎖死：`TestNewPair_challengeIsS256OfVerifier` 斷言 method 是 `"S256"`，並且——關鍵的一點——challenge **不等於** verifier（這正是 `plain` 會產生的結果）；`TestChallengeMatchesRFC7636Vector` 把輸出釘死在官方 RFC 7636 Appendix B 的測試向量上,所以任何對雜湊計算的意外變動都會被抓到；而在 flow 層級,`TestAttack_wrongPKCEVerifierRejected`（`internal/oauth/attack_test.go`）確認 token endpoint 會拒絕一次 verifier 與先前送出的 challenge 不相符的兌換。

---

## Footgun 4 — Mix-up 攻擊

**這個 footgun 是什麼。** 當一個 Client 要與**不止一個** Authorization Server 對話時（比如「用 Google 登入」*以及*「用企業 IdP 登入」），它必須知道某個 callback 是*從哪一個* AS 來的。如果它只是憑假設判斷,一個能操控或影響其中一個 AS 的攻擊者就能把兩者的線路接錯。

**naive 版本為什麼會被攻破。** 這就是經典的 *mix-up 攻擊*,需要一張圖來說明。受害者原本打算透過誠實的 AS（**AS-A**）登入,但攻擊者運營著 Client 同樣信任的第二個伺服器（**AS-Evil**）。攻擊者操縱受害者,讓 authorization *request* 送到 AS-A,同時卻讓 Client 誤以為回應是來自 AS-Evil——於是它把 code（或用於兌換的憑證）送去*錯誤的* token endpoint。如果 Client 拿 AS-A 的 code 到 AS-Evil 的 endpoint 兌換,攻擊者就能收割它；如果它拿攻擊者提供的 code 到 AS-A 兌換,卻誤以為那是 AS-Evil,線路就是反過來被接錯。無論哪一種,「我到底在跟哪個 AS 講話?」這個混淆本身就是漏洞。

```mermaid
sequenceDiagram
  autonumber
  participant U as User (browser)
  participant C as Client (multi-AS)
  participant A as AS-A (honest)
  participant E as AS-Evil (attacker)

  Note over C: Client 同時信任 AS-A 與 AS-Evil
  U->>C: 開始登入(攻擊者引導向 AS-Evil)
  C->>U: 導向 AS-A 的 /authorize
  U->>A: 在 AS-A 上完成認證
  A->>U: 帶著合法的 AS-A code 導回
  U->>C: Callback — 但這是哪個 AS 發的?
  Note over C: naive client 假設是 AS-Evil →<br/>把 AS-A 的 code 送去 AS-Evil 的 token endpoint
  C->>E: POST /token(AS-A 的 code)
  E-->>C: 攻擊者現在握有一個合法的 AS-A code
  Note over C: RFC 9207 修法:AS-A 在 callback 上蓋上 iss=AS-A;<br/>Client 因為 iss 與預期的 AS 不符而拒絕
```

**正確版本如何防禦。** RFC 9207 在 authorization *回應*(也就是 callback)上加了一個 `iss`(issuer,發行者)參數。Client 會記錄自己是用哪個 issuer 發起這次 flow 的,並在 callback 上、*在碰 code 之前*先確認回傳的 `iss` 與那個預期的 issuer 相符。一個接錯線的回應會帶著錯誤的 `iss`,因而被拒絕。

- 檢查:`internal/oidcverify` → `CheckIssuer(want, gotFromCallback)` — 如果預期的 issuer 沒設定、callback 沒帶 `iss`,或兩者不相符(常數時間比較),就拒絕,並回傳 `iss mismatch: possible mix-up attack`。
- 執行點:`internal/oauth` → `Flow.Finish()` 在 `state` 檢查之後、code 兌換之前,呼叫 `CheckIssuer(f.Issuer, cb.Iss)`。

**測試如何證明。** `TestAttack_issMismatchRejected`(`internal/oauth/attack_test.go`)跑一次真實的 authorization 步驟,把 callback 的 `iss` 覆寫成 `"https://evil.example"`,並斷言 `Finish` 會拒絕它。

---

## Footgun 5 — id_token 偽造

**這個 footgun 是什麼。** 一個 `id_token` 唯有在你*驗證*過它之後才算是身分證明——它的簽章(證明是 AS 簽發、且未被竄改)、它的 `aud`(證明它是為*你的* `client_id` 鑄造的)、它的 `iss`(受信任的 issuer),以及它的 `exp`(尚未過期)。跳過其中任何一項——或者更糟,直接解出 JWT、相信裡面的 claim 卻不檢查簽章——都會把 `id_token` 變成一個攻擊者可以任意編輯的文字檔。

**naive 版本為什麼會被攻破。** JWT 說穿了就是 base64url 編碼的 JSON,後面接一個簽章。如果你不驗簽就讀 `sub`,攻擊者可以把 `sub` 改成任何使用者、以他們的身分登入。如果你驗了簽章卻跳過 `aud`,攻擊者可以把一個為*另一個*應用程式鑄造的 `id_token` 重放到你這裡。如果你跳過 `exp`,過期的身分聲明會被永遠視為有效。

**正確版本如何防禦——以及為什麼要委派出去。** 這是這個 repo 刻意**不**手刻的唯一一個 footgun,因為**手刻 JWT 加密本身就是一種 footgun**:JWKS 金鑰輪替(key rotation)、演算法混淆(`alg: none`、RS256 對 HS256)、以及常數時間的簽章檢查,正是自訂程式碼最容易引入新漏洞的地方。所以簽章、`aud`、`iss`、`exp` 的驗證都委派給有維護的 `coreos/go-oidc` 函式庫。**呼叫端**從 provider 建構一個 `*oidc.IDTokenVerifier`(以預期的 `client_id` 作為 audience 設定),把它傳入 `Flow.Finish`,`Flow.Finish` 會在 `internal/oauth` 裡呼叫 `verifier.Verify(ctx, rawID)`;任何簽章/aud/iss/exp 失敗都會回傳錯誤,flow 會 fail closed(失敗時關閉,而非放行)。刻意在呼叫端建構這個 verifier(在真實 flow 裡是 `cmd/oauthclient`、在 adversarial 測試裡則是各自的測試 setup)——這正是讓測試能夠注入 mock provider 的 verifier 的關鍵。`internal/oidcverify` 的套件文件明白寫出這個切分:函式庫負責 token 本身的有效性,呼叫端負責請求綁定(nonce、callback 的 iss)。

**測試如何證明。** `internal/oauth/attack_test.go` 裡有兩個 adversarial 測試直接對委派出去的 verifier 出手:`TestAttack_forgedSignatureRejected` 用一把*不同*、不在 provider JWKS 裡的 RSA 金鑰鑄造一個 `id_token`(甚至沿用了真實的 `kid` header),並斷言 `verifier.Verify` 會拒絕它;`TestAttack_wrongAudienceRejected` 鑄造一個*正確*簽章、但 audience 是 `"a-different-client"` 的 token,並斷言 audience 檢查會拒絕它。這兩者都是拿真正的 `coreos/go-oidc` verifier 去驗證的,不是 stub。

---

## Footgun 6 — 靜態儲存的 token

**這個 footgun 是什麼。** token(access token、refresh token、`id_token`)必須在多次執行之間被持久化(persist)在某處。如果它們落到一個機器上其他使用者也能讀取的檔案裡,即使每一個*協定*步驟都做對了,token 依然算是外洩。

**naive 版本為什麼會被攻破。** refresh token 是一個長效的持有型憑證(bearer credential)——誰握有它,誰就能鑄造新的 access token。把 token 寫進一個所有人或同群組可讀的檔案(`0644`)裡,意味著任何其他本機使用者、任何備份工作、任何 log 收集代理都能撿走它。一個更隱蔽的變體是:*非原子性*(non-atomic)的寫入方式,可能在寫入的過程中暫時留下一個部分寫入、短暫可被任何人讀取的檔案,或是在程式崩潰後留下一個被截斷的檔案。

**正確版本如何防禦。** `internal/tokenstore` 做了三件事:(1)`Save` 先在*同一個目錄*建立一個 `0600` 的暫存檔,明確地把它 `Chmod` 成 `0600`(防範 umask 的怪異行為),然後用 `os.Rename` 把它換到正式位置——所以寫入是**原子性**的,而且結果永遠是 `0600`,即使目標檔案原本就以較寬鬆的權限存在也一樣;(2)`Load` **拒絕**讀取任何權限比 `0600` 寬鬆的檔案(`perm&0o077 != 0`),以一個可行動的錯誤 fail closed,而不是悄悄相信一個已經外洩的檔案。套件文件坦承 OS keychain 才是更強的正式環境選擇——`0600` 檔案是為了一個自成一體、跨平台的 demo 所做的刻意、有記錄在案的取捨(這和 README 的 roadmap 一致)。

**測試如何證明。** 在 `internal/tokenstore/tokenstore_test.go` 裡:`TestSave_writes0600` 斷言一個剛儲存的檔案權限恰好是 `0600`;`TestLoad_refusesInsecurePerms` 把一個檔案 chmod 成 `0644`,並斷言 `Load` 會回傳錯誤;`TestSave_overwritesPreexistingLoosePermsTo0600` 事先建立一個 `0644` 的檔案,並斷言 `Save` 會把它強制改回 `0600`——證明這條原子性 rename 的路徑會修正一個已經外洩的檔案,而不是繼承它的權限。

---

## Footgun 7 — Open redirect

**這個 footgun 是什麼。** `redirect_uri` 是 authorization code 被送達的地方。如果 Client(或 AS)用*前綴(prefix)*、*子字串(substring)*,或任何模糊比對來接受 redirect 目標,攻擊者就能構造一個能通過檢查、卻指向他們自己控制的地方的 URL——於是 code 就落入攻擊者手裡。

**naive 版本為什麼會被攻破。** 模糊比對永遠有辦法繞過。`startswith("https://app.example/callback")` 會被 `https://app.example/callback.evil.com` 或 `https://app.example/callback/../evil` 打敗;子字串比對會被 `https://evil.com/https://app.example/callback` 打敗;像 `...?next=evil` 這種在 query string 上加東西的手法,也能溜過天真的比對。只要檢查接受了以上任何一種,就會變成一個洩漏 code 的 open redirect。

**正確版本如何防禦。** `internal/redirect` 實作了一個**完全相符(exact-match)的 allowlist**:僅僅是一個集合成員測試(set membership test),沒有別的。`Allowed(uri)` 只有在 `uri` 逐位元組(byte-for-byte)是已註冊集合的成員時才回傳 true(空字串一律拒絕)。沒有前綴邏輯、沒有 normalization、沒有子字串——套件文件直白地寫著,前綴/子字串比對「可被繞過且被禁止」。

> ⚠️ **誠實的限制。** 這個 allowlist 已經實作並經過 unit test,但**尚未接進 flow engine**。`internal/oauth` 目前使用固定的 loopback `redirect_uri`,並依賴 provider 自己註冊的 redirect 比對;`flow.go` 裡的套件文件直接寫明這一點,README 也把「把 allowlist 接進 flow」列為已知限制/roadmap 項目。所以這個防禦已經存在、且*在獨立情況下*被證明有效——但尚未在端到端(end-to-end)的層面被強制執行。請把它當成一個「已就緒、待採用」的元件,而不是一個正在運作的 flow 防線。

**測試如何證明。** `TestAllowlist_exactMatchOnly`(`internal/redirect/redirect_test.go`)註冊一個完全相符的 URI,斷言它會被允許,然後餵進一整批近似但不同的變體——`.../callback/../evil`、`callback.evil.com`、子字串嵌入攻擊、`?next=evil` 的尾綴、scheme 互換(`https` 對 `http`),以及空字串——並斷言**每一個**都會被拒絕。

---

## Footgun 8 — 把 M2M token 誤認為使用者登入

**這個 footgun 是什麼。** Client Credentials grant 是給機器對機器(machine-to-machine, M2M)認證用的:一個服務*以自己的身分*進行認證,沒有人類、也沒有瀏覽器參與。因此它**不會發出 `id_token`**,也**不帶任何使用者身分**。這個 footgun 就是把它回傳的 access token 當成有使用者登入過。

**naive 版本為什麼會被攻破。** 如果你的登入程式碼路徑把「我拿到一個 access token」等同於「有使用者認證過」,那麼一個代表*機器*、而不是人的 M2M token 就能被餵進去。裡面沒有 `sub` 可以識別使用者,所以最好的情況是你讓一個幽靈(phantom)登入了;最壞的情況是,如果你從機器範圍的 claim 硬湊出一個身分,你就把一個服務帳號和一個人類的 session 混為一談。這正是第 1 章「authorization 對 authentication」那種混淆的最具體形式。

**正確版本如何防禦。** `internal/clientcreds` 讓這個錯誤*在結構上就不可能發生*,而不只是不建議。它的 `Result` 型別只有 `AccessToken`、`TokenType`、`Expiry`——**沒有 `Subject`、沒有 `IDToken`、沒有任何 claims 欄位**。回傳值裡完全沒有任何東西可以被誤認為使用者身分。這個 grant 是透過官方的 `golang.org/x/oauth2/clientcredentials` helper 執行的。就像第 1 章說的:如果根本沒有發生 authentication,程式碼就不會遞給你任何看起來像身分的東西。

**測試如何證明。** `TestResult_hasNoUserIdentity`(`internal/clientcreds/attack_test.go`)用 reflection 斷言 `Result` struct 沒有暴露 `IDToken`、`Subject`、`IDTokenClaims`、`User` 裡的任何一個欄位——所以只要有人加上這樣一個欄位,這個測試就會*立刻失敗*,把這個保證鎖進型別本身。另外,`TestAttack_wrongSecretRejected` 確認當 client secret 錯誤時,這個 grant 會 fail closed。

---

## Footgun 9 — 重放過期的 refresh token

**這個 footgun 是什麼。** 實行 *refresh token 輪替(rotation)* 的 provider,每次你 refresh 時都會發回一個**新的** refresh token,並讓舊的失效。如果你的 Client 在輪替之後還繼續使用原本的 refresh token,它會失敗——更重要的是,重放一個已經被輪替掉的 refresh token,是判定 token 被竊(token theft)的一個公認訊號(一個被偷走的 token 和合法的那個同時被使用)。

**naive 版本為什麼會被攻破。** 假設你的 Client 做了 refresh,卻忽略回應裡的新 refresh token,繼續留著一開始那個。下一次 refresh 時,那個 token 已經過期了——provider 會拒絕它,你的 session 就斷了。更深層的原因是:輪替機制存在的意義在於,如果攻擊者偷走一個 refresh token 並使用它,輪替會讓攻擊者或合法的 client 之中有一方,接下來會出示一個已經失效的 token,讓 provider 能夠*偵測到*這次竊取。一個死抱著舊 token 不放的 client,不但自己會斷線,還會破壞這個偵測機制。

**正確版本如何防禦。** `internal/oauth` → `Flow.Refresh()` 使用 `x/oauth2` 的 `TokenSource`,它會送出 `grant_type=refresh_token`,並回傳一個 `RefreshResult`,其中 `RefreshToken` 欄位帶著**provider 實際回傳的那個值——也就是被輪替過的那一個**。文件註解明確要求呼叫端必須(MUST)持久化回傳的 `RefreshToken`,並丟棄它原本傳進去的那個。一個被輪替掉或以其他方式無效的 token,會在 `src.Token()` 這一步就失敗,方法會 fail closed。

**測試如何證明。** 在 `internal/oauth/refresh_attack_test.go` 裡:`TestAttack_staleRefreshRejected` 跑一次完整的 flow,先做一次 refresh(這會把 token 輪替掉),接著用那個已經過期的原始 token 嘗試*第二次* refresh,並斷言它會被拒絕——同時證明了輪替確實發生、而且舊 token 真的死了。`TestAttack_forgedRefreshRejected` 斷言一個憑空捏造的 refresh token 會直接被拒絕。

---

## 小結回顧

| # | Footgun | 防禦 | 由誰證明 |
|---|---|---|---|
| 1 | Callback 上的 CSRF | 無法猜測的 `state` + 常數時間比較 | `TestAttack_stateMismatchRejected`、`TestConstantTimeEqual` |
| 2 | id_token 重放攻擊 | 逐次請求的 `nonce`,在驗證後由呼叫端檢查 | `TestAttack_replayedNonceRejected` |
| 3 | PKCE 降級攻擊 | 只有 S256;API 裡沒有 `plain` | `TestChallengeMatchesRFC7636Vector`、`TestNewPair_challengeIsS256OfVerifier` |
| 4 | Mix-up 攻擊 | callback `iss` 檢查(RFC 9207) | `TestAttack_issMismatchRejected` |
| 5 | id_token 偽造 | 透過 `coreos/go-oidc` 的 JWKS 做簽章/aud/iss/exp 驗證(委派) | `TestAttack_forgedSignatureRejected`、`TestAttack_wrongAudienceRejected` |
| 6 | 靜態儲存的 token | 原子性 `0600` 寫入,拒絕不安全的權限 | `TestSave_writes0600`、`TestLoad_refusesInsecurePerms` |
| 7 | Open redirect | 完全相符的 allowlist — ⚠️ **已建置並測試,但尚未接進 flow** | `TestAllowlist_exactMatchOnly` |
| 8 | 把 M2M token 誤認為使用者登入 | Client Credentials 的 `Result` 沒有身分欄位 | `TestResult_hasNoUserIdentity` |
| 9 | 重放過期的 refresh token | 輪替:採用新 token、拒絕舊的 | `TestAttack_staleRefreshRejected`、`TestAttack_forgedRefreshRejected` |

用 `go test ./...` 把它們全部跑一遍。第 3 章會拉遠視角看*架構*——這些套件如何組合、flow engine 位於何處,以及程式碼為什麼是這樣拆分的。

**→ [第 3 章 — 架構](./03-architecture.md)**

---

<!-- nav -->
[English](../en/02-footguns.md) · **繁體中文** · [简体中文](../zh-Hans/02-footguns.md)
[« 01-concepts](./01-concepts.md) · [index](../README.md) · [03-architecture »](./03-architecture.md)
