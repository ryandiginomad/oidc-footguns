<!-- nav -->
[English](../en/03-architecture.md) · **繁體中文** · [简体中文](../zh-Hans/03-architecture.md)
[« 02-footguns](./02-footguns.md) · [index](../README.md) · [glossary »](./glossary.md)

# 第三章 — 架構：程式碼是怎麼組起來的

第一、二章回答了「OAuth/OIDC 是什麼」以及「每個防線為什麼存在」。這一章要回答一個不同的問題：**如果你冷不防打開這個 repo，該怎麼找到方向？程式碼為什麼被切成現在這樣？**

簡短版本是：這個專案是一個單純的 OAuth/OIDC **Client**（relying party，依賴方），而每個跟安全相關的決策都被拆成一個獨立的小套件，讓那個決策容易被*找到*、容易*單獨測試*，而且很難*不小心*出錯。一個要翻三個檔案、散落在一個 500 行函式裡才能看見的 footgun（自傷陷阱），遲早會被踩到；但一個住在 `internal/pkce`、自帶測試檔的 footgun，才是你能推理清楚的。

如果這一章你只記得一句話：**flow engine（`internal/oauth`）是指揮，其他每個 `internal/*` 套件都是它指揮的一項樂器，而真正危險的加密學被刻意交給有人維護的函式庫去做。**

---

## 1. Client（relying party）的結構

這裡的一切都是一個 *client*。沒有產品伺服器、沒有使用者資料庫、沒有 web 框架 —— 只有正確驅動一個 authorization-code + PKCE flow（以及一個 machine-to-machine flow）、並安全處理回傳結果的程式碼。正是這個窄範圍的聚焦，讓整個版面小到可以放進你的腦子裡。

以下是完整的目錄樹，附上每個部分一句話的職責：

```
cmd/oauthclient/         進入點 — 把所有東西接起來、跑 demo
internal/
  oauth/                 flow engine（Start / Finish / Refresh）— 指揮
  state/                 不可猜測的隨機值 + constant-time 比對
  pkce/                  只支援 S256 的 PKCE pair（沒有 'plain' — 降級路徑根本不存在）
  oidcverify/            go-oidc 不會幫你做的 caller-side 檢查（nonce、callback iss）
  tokenstore/            token-at-rest：atomic 0600 檔案，拒絕不安全的權限
  clientcreds/           machine-to-machine grant — 刻意不回傳 id_token
  provider/              給真實 provider（如 Google）預先組好的 Flow 設定、環境變數讀憑證
  redirect/              exact-match 的 redirect_uri allowlist（見 §4 — 尚未接進 flow）
  mockidp/               一個真的會簽章的 OIDC provider，只用於 demo + hermetic 測試
```

### `cmd/oauthclient` — 進入點與組裝

`main.go` 是唯一一個把所有部件組裝起來的地方，讀它是了解 runtime 樣貌最快的方式。它有兩個模式，靠一個 flag 選擇：

- `-mode authcode`（預設）跑完整的瀏覽器 flow：啟動 in-process 的 mock provider、對它建一個 `coreos/go-oidc` verifier、在 localhost 開一個**隨機**埠號的 callback 伺服器（`127.0.0.1:0`）、開瀏覽器到 authorization URL、等待 redirect、然後呼叫 flow engine 並儲存 token。
- `-mode m2m` 對同一個 mock provider（設定為 confidential client）跑 Client Credentials grant —— 沒有瀏覽器、沒有使用者、沒有 `id_token`。

`main.go` 裡有兩個細節值得留意，因為它們反映的是這個專案的價值觀，而不是隨手寫的：

1. **列印時遮蔽敏感資訊。** 一個小小的 `mask()` helper 會把 `access-abc…xyz` 變成 `abc…xyz`，讓 demo 可以旁白每個步驟，同時真正的 token 永遠不會完整地留在你的終端機捲軸紀錄或螢幕錄影裡。
2. **Callback handler 是 non-blocking 的。** 一個意外的第二次 callback（重整、雙擊）絕不能卡死 handler 的 goroutine，所以它用 `select { case ch <- …: default: }` 送出後就繼續往下走。

不過，所有跟安全相關的東西都住在 `main.go` *之下*的 `internal/` 裡。進入點只負責組裝；它本身不對安全性做任何決策。

### `internal/oauth` — flow engine（指揮）

這是整個專案的核心。`flow.go` 定義了三個型別，描述一次 flow 的生命週期：

- **`Flow`** — 一個 client 的*靜態*設定：`ClientID`、`ClientSecret`、`AuthURL`、`TokenURL`、`RedirectURI`、`Scopes`，以及預期的 `Issuer`。建一次，重複使用。
- **`Request`** — *每次 flow* 的狀態，必須在「redirect 出去」跟「redirect 回來」之間存活：為*這次*登入嘗試產生的 `State`、`Nonce`、PKCE `Verifier`，加上要送使用者去的 `AuthCodeURL`。這正是 `state` 和 `nonce` 這兩道防線所依賴的「記住我送出了什麼，才能檢查回來的東西」狀態。
- **`Result`** — 一次完成的 flow 的結果：token 加上驗證過的 `Subject`。

這個 engine 對外開放三個方法，依序讀它們，*就等於*把第一章的 flow 重讀一次：

- **`Start()`** 向 `internal/state` 要一組新鮮的 `state` 和 `nonce`，向 `internal/pkce` 要一組 S256 pair，然後用 `x/oauth2` 把這三者全部組進 authorization URL。
- **`Finish()`** 按照刻意安排的順序跑檢查 —— 先拒絕 authorization error、比對 `state`（constant-time）、檢查 callback 的 `iss`，*然後*才交換 code（連同 PKCE verifier 一起送出）、*然後*透過 go-oidc 驗證 `id_token` 的簽章、*最後*才檢查 `nonce`。這個順序不是裝飾性的：不需要網路的、便宜的「request 綁定」檢查要在 token 交換之前跑；而 nonce 檢查要等到簽章被證實為真之後才跑（在一個未驗證的 token 上檢查一個 claim 是沒有意義的）。
- **`Refresh()`** 用 refresh token 換一個新的 access token，並且**採用 provider 回傳的任何輪替過的 refresh token** —— 呼叫端被這個型別的 doc comment 告知：要保存新的、丟棄舊的，因為重複使用一個已輪替的 token，正是 provider 用來偵測憑證被竊的訊號。

Flow engine 本身不*實作*各個防線；它*指揮*它們。它呼叫的每一個檢查,都是一行程式碼委派給下面某個聚焦的套件。

### 單一職責的防線套件們

底下每一個套件都刻意做得很小。小到整個介面一眼就能看完,它的測試檔也能窮舉涵蓋通過路徑*以及*每一種拒絕路徑。

- **`internal/state`** — 為 `state` 和 `nonce` 產生帶有 256 位元熵（32 bytes、base64url）的加密學隨機字串,並提供 `ConstantTimeEqual`,一個建立在 `crypto/subtle` 之上、timing-safe 的比對函式。Flow engine 裡的 `state` 檢查、以及 `oidcverify` 裡的 `nonce`/`iss` 檢查,都走這同一個比對函式,讓 timing-safety 這個性質只在一個地方被保證,而不是每個呼叫點各自重新實作(然後各自實作錯)。
- **`internal/pkce`** — 用官方的 `x/oauth2` helper 產生**只支援 S256** 的 verifier/challenge pair。API 裡刻意*完全沒有* `plain` 選項;第二章提到的降級 footgun 不是靠「防住它」處理,而是被弄成**結構上不可能發生** —— 你無法向這個套件要求那個不安全的變體,因為它根本不存在。
- **`internal/oidcverify`** — JWT 函式庫留給*你*自己做的兩項檢查:`CheckNonce`(驗證過的 `id_token` 裡的 `nonce` claim,是不是跟我為這次 request 產生的那個一致?)以及 `CheckIssuer`(callback 的 `iss` 參數,是不是跟我一開始鎖定的 issuer 一致 —— RFC 9207 的 mix-up 防禦?)。兩者都**拒絕空值**:缺少 nonce 或缺少 `iss` 代表保護*不存在*,這被當成失敗處理,而不是放行。
- **`internal/tokenstore`** — token-at-rest(靜態儲存)的處理。`Save` 先寫進同目錄下的一個暫存檔(建立時就是 `0600`)、明確 `chmod` 一次以閃避 umask 的怪癖、再 `rename` 到位 —— 所以結果是**原子性**的 `0600`,就算之前存在一個權限較寬鬆的舊檔也一樣,而且中途當機也不會留下寫到一半的 token 檔。`Load` 則直接拒絕讀取任何權限比 `0600` 寬鬆的 token 檔(fail-closed,見 §3)。
- **`internal/clientcreds`** — machine-to-machine 的 Client Credentials grant。設計本身*就是*教訓所在:它的 `Result` 型別**沒有 `Subject` 欄位,也沒有 `IDToken` 欄位**。因為這個 grant 裡根本沒有使用者,所以也就沒有東西可能被誤認成一次登入。第一章提到的「授權(authorization)vs. 認證(authentication)」的區別,在這裡是靠*型別簽章*來強制執行,而不是靠一則要你小心一點的註解。
- **`internal/provider`** — 為一個真實 provider(Google 的固定端點是寫死的)組出一個可以直接用的 `oauth.Flow`。憑證**只能從環境變數**讀取,少一個就直接回傳錯誤,而不是組出一個半設定好的 flow(fail-closed,見 §3)。
- **`internal/redirect`** — 一個**exact-match**(完全比對)的 `redirect_uri` allowlist(prefix 比對和子字串比對都可被繞過,所以刻意不提供)。它已經完整實作且有單元測試,但誠實地說,它**尚未被接進 flow engine** —— 見 §4。

### `internal/mockidp` — 讓整套系統自給自足的 provider

`mockidp` 不是 client 的一部分;它扮演 **Authorization Server**,讓整套系統可以在零外部依賴的情況下跑起來、跑測試。它是一個貨真價實、正確的最小 provider:它為每個process 產生一把 RS256 金鑰、簽發真正的 `id_token` JWT,並且發布一份 discovery document *以及*一個 JWKS 端點,讓*真正的* `coreos/go-oidc` verifier 可以抓到它的公鑰,並用跟對 Google 一模一樣的方式驗證 token。它同時在 token 端點強制執行 PKCE、並輪替 refresh token,所以那些對抗性測試有一個真正的對手可以推。它在架構中的角色在 §3 有更完整的說明。

---

## 2. 什麼是手寫的,什麼是委派出去的

這整個專案最重要的架構決策是**什麼「不要」自己寫。** 一個安全性 client,裡面充滿了你永遠不該自己動手寫的程式碼,也充滿了只有*你*才能寫的程式碼 —— 因為它依賴你的應用情境。把這條線畫對,就是「一個安全的 client」跟「一個看起來沒問題、其實有微妙漏洞的 client」的差別。

這個專案遵循的規則是:

> 把加密學、以及標準化、不依賴情境的驗證,委派給有人維護的函式庫。只手寫那些函式庫*做不到*的、依賴 request 綁定的檢查 —— 因為那些檢查依賴只有你的 client 才握有的狀態。

### 委派給 `coreos/go-oidc`(以及 `x/oauth2`)

- **`id_token` 簽章驗證** —— 抓 provider 的 JWKS、比對 key ID、檢查 RSA/EC 簽章。這正是手刻加密學會死得最慘的地方:一些細微的錯誤(接受 `alg: none`、把簽章金鑰跟驗證金鑰搞混、金鑰輪替處理錯誤)往往是靜默且災難性的。
- **標準 claim 驗證** —— `id_token` 本身的 `aud`、`iss`、`exp`。在 flow engine 裡這是單一一行 `verifier.Verify(ctx, rawID)` 呼叫;任何一種失敗都會回傳錯誤,flow 就此停止。
- **Code 交換、PKCE 編碼、refresh 機制** —— `golang.org/x/oauth2` 負責組 authorization URL、執行 `/token` 交換、編碼 S256 的 PKCE 參數、並驅動 refresh-token 的 `TokenSource`。`clientcreds` 同樣用該函式庫的 `clientcredentials` helper 來處理 M2M grant。

把這些委派出去不是偷懶 —— 這是*更安全*的選擇。一個有人維護的函式庫會拿到安全性修補;你自己 fork 出來的加密學程式碼不會。

### 這個 repo 裡手寫的部分

以下是函式庫*做不到*的檢查,因為它們要拿回傳的東西,去跟只有你的 client 為這次特定登入所產生的狀態做比對:

- **`nonce` 綁定**(`oidcverify.CheckNonce`)—— go-oidc 會確認 token 是真的、沒過期,但只有*你*知道你在*這次* request 裡放了哪個 nonce。把驗證過的 token 綁回你的 request,是呼叫端的責任。
- **Callback `iss` 檢查**(`oidcverify.CheckIssuer`,RFC 9207)—— 一種 mix-up 防禦,拿 redirect 裡的 issuer 跟你一開始鎖定的那個做比對。同樣地,只有你的 client 知道自己原本打算跟哪個 AS(Authorization Server)講話。
- **`state` / CSRF**(`state` 套件 + flow engine 裡的比對)—— redirect 之前產生,callback 時檢查。純粹是 client 端的狀態。
- **PKCE 限定為 S256**(`pkce`)—— 函式庫*本身可以*編碼 `plain`;「絕不提供它」這個安全性決策,才是手寫的部分。
- **Token-at-rest**(`tokenstore`)—— token 怎麼存、存在哪裡,完全是 client 自己的責任;沒有任何 OAuth 函式庫會幫你做這件事。

```mermaid
flowchart TD
  cmd["cmd/oauthclient<br/>進入點 · 組裝 · demo"]

  subgraph engine["internal/oauth — flow engine（指揮）"]
    oauth["Start / Finish / Refresh"]
  end

  subgraph handwritten["手寫的防線"]
    state["internal/state<br/>隨機值 + constant-time 比對"]
    pkce["internal/pkce<br/>只支援 S256 的 pair"]
    oidcverify["internal/oidcverify<br/>nonce + callback iss"]
    tokenstore["internal/tokenstore<br/>0600 atomic 檔案"]
    redirect["internal/redirect<br/>exact-match allowlist"]
  end

  subgraph delegated["委派給有人維護的函式庫"]
    gooidc["coreos/go-oidc<br/>JWT 簽章 · aud · iss · exp · JWKS"]
    xoauth["golang.org/x/oauth2<br/>code 交換 · PKCE 編碼 · refresh"]
  end

  clientcreds["internal/clientcreds<br/>M2M grant — 沒有 id_token"]
  provider["internal/provider<br/>真實 provider 設定 · 環境變數憑證"]
  mockidp["internal/mockidp<br/>demo + hermetic 測試用 provider"]

  cmd --> oauth
  cmd --> clientcreds
  cmd --> tokenstore
  cmd -->|建立 verifier| gooidc
  cmd -. 僅 demo / 測試用 .-> mockidp
  provider -->|建立 Flow| oauth

  oauth --> state
  oauth --> pkce
  oauth --> oidcverify
  oauth --> xoauth
  oauth -->|驗證 id_token| gooidc
  oidcverify --> state
  clientcreds --> xoauth

  redirect -. 尚未接進 §4 .-> oauth
```

從 `redirect` 拉到 engine 那條虛線,畫得很誠實:allowlist 確實存在也有測試,但 engine 目前還沒呼叫它(§4)。

---

## 3. 設計決策

有兩個決策形塑了整個系統的行為,兩者都值得明講,因為它們在真實的程式碼庫裡很容易被弄錯。

### Mock provider 讓測試保持 hermetic(自我封閉、不依賴外部)

`internal/mockidp` 的存在,是為了讓**自動化測試套件永遠不碰網路。** 一個依賴 `accounts.google.com` 的測試,又慢又容易 flaky(不穩定)、CI 裡還得放憑證、而且只要別人的服務出點狀況就會壞掉 —— 更糟的是,一次綠燈的測試結果,反映的其實是 Google 的服務可用性,而不是你自己程式碼的狀況。

聰明的地方在於,這個 mock 不是回傳罐頭字串的 stub。它是一個*真正*會簽章的 provider:它產生一把 RSA 金鑰、簽發貨真價實的 JWT、並提供一個 JWKS 端點。這代表 end-to-end 測試驅動的是**真正的** `coreos/go-oidc` verifier —— 跟對 Google 跑的一模一樣的程式碼 —— 走過完全相同的簽章與 claim 驗證路徑。對抗性測試接著可以用 mock 公開出來的 `SignIDToken` 去*偽造* token(錯誤的 audience、重放的 nonce、錯誤的 issuer),再斷言 client 會全部拒絕。你因此得到了對著真實 provider 測試的保真度,卻沒有它的脆弱性。唯一沒被自動測試到的,是真正的 Google 端點本身 —— 這是刻意的,§4 有誠實的說明。

### 全面 fail-closed(失敗時關閉,而不是放行)

當某個必要的東西缺失或看起來不對勁時,程式碼會**大聲失敗,而不是在一個降級、不安全的狀態下苟延殘喘。** 幾個具體的例子:

- **憑證缺失。** 如果 `GOOGLE_OAUTH_CLIENT_ID` 或 `GOOGLE_OAUTH_CLIENT_SECRET` 沒設定,`provider.Google` 會回傳錯誤,而不是組出一個半設定好的 flow,去嘗試一個未經認證的 request。
- **Request 綁定的值缺失。** `oidcverify.CheckNonce` 和 `CheckIssuer` 直接拒絕*空值*:缺少 `nonce` 或 `iss`,代表這道保護根本不存在,這是一種失敗,而不是放行。
- **不安全的 token 檔案。** `tokenstore.Load` 拒絕讀取任何權限比 `0600` 寬鬆的 token 檔,而不是讀了一個全世界都能讀的祕密,然後自求多福。
- **任何驗證失敗都會讓 flow 停下來。** 錯誤的簽章、錯誤的 audience、過期的 token、不吻合的 state、或失效的 refresh token,每一種都會讓 flow engine 回傳一個錯誤 —— 沒有「先這樣繼續」的路徑。

對安全性程式碼來說,fail-closed 是正確的預設值:「使用者看到一個錯誤、然後重試」這種失敗模式,遠比「使用者被靜默地登入成別人」要好得多。

---

## 4. 路線圖與誠實的限制

這一節刻意寫得很直白。這個專案的整個前提,就是把 footgun *弄成看得見*,所以要是假裝一個只做了一半的防線是完整的,就違背了初衷了。有三件事,**不是**你第一眼可能會以為的那樣:

- **Redirect allowlist 尚未接進 flow engine。**
  `internal/redirect` 實作了一個 exact-match allowlist,而且有單元測試,但 `internal/oauth` **並沒有**呼叫它。目前 demo 用的是固定的 loopback redirect,實際的強制執行則依賴*provider 端*登記過的 redirect_uri 比對。把 allowlist 接進 engine,是一個已知、已被追蹤的限制 —— `flow.go` 裡的程式碼註解明講了這件事,§2 圖裡那條虛線也反映了這一點。看 README 防線表格裡「open redirect」那一列時,請把這個但書放在心上。

- **Token-at-rest 是一個 `0600` 檔案,不是作業系統的 keychain。** `internal/tokenstore` 已經把檔案這部分做得很仔細 —— 原子寫入、明確 `0600`、拒絕讀取權限較寬鬆的檔案 —— 但一個 `0600` 檔案終究還是磁碟上的一份明文祕密。正式環境的程式碼應該用作業系統的 keychain(macOS Keychain、Windows Credential Manager、Linux Secret Service)。Keychain 後端是**規劃中**的項目;目前這個 store 是為了一個自我封閉、跨平台的 demo 所做的刻意、有文件記錄的取捨,而且套件自己的 doc comment 也正是這麼寫的。

- **對接真實 Google 的整合,是一條有文件記錄的手動路徑,而不是自動化測試。** `internal/provider` 確實把 Google 接上了,README 也一步步帶你跑起來,但自動化測試套件**從不連線到 Google** —— 這正是讓測試保持 hermetic 的原因(§3)。真實 provider 的路徑目前是手動驗證的。一個用環境變數旗標開關、opt-in 的整合測試,是可能的後續項目,但今天還沒有在 CI 裡跑。

以上這些都不會削弱這個專案*確實*展示出來的東西;它們是一個 MVP 誠實的邊界 —— 這個 MVP 的優先順序,是把核心的 request 綁定與驗證相關的 footgun 做得具體、可測試。準確知道「做完的部分停在哪裡」,本身就是讀懂安全性程式碼的一部分。

---

## 你現在到了哪裡

你現在有了完整的地圖:`cmd/oauthclient` 負責組裝各個部件;`internal/oauth` 指揮整個 flow;每個 `internal/*` 套件都只負責一個決策,所以能被單獨找到、單獨測試;危險的加密學被刻意委派給 `coreos/go-oidc` 和 `x/oauth2`;只有 client 自己才做得到的 request 綁定檢查是手寫的;mock provider 讓每個測試都保持 hermetic;整套系統 fail-closed;而三個限制被誠實地標示出來,而不是被掩蓋過去。

從這裡開始,[glossary](./glossary.md) 是查任何名詞的快速索引,而第[一](./01-concepts.md)、[二](./02-footguns.md)章,現在你已經能看到每個概念活在程式碼的哪個角落了,值得重讀一次。

---

<!-- nav -->
[English](../en/03-architecture.md) · **繁體中文** · [简体中文](../zh-Hans/03-architecture.md)
[« 02-footguns](./02-footguns.md) · [index](../README.md) · [glossary »](./glossary.md)
