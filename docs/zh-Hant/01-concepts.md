<!-- nav -->
[English](../en/01-concepts.md) · **繁體中文** · [简体中文](../zh-Hans/01-concepts.md)
[« 00-overview](./00-overview.md) · [index](../README.md) · [下一章：02-footguns »](./02-footguns.md)

# 第 1 章 — 核心觀念：從第一原理理解 OAuth 2.0 與 OIDC

本章假設你會寫程式，但從未實作過 OAuth 或 OIDC。我們會從「它解決什麼問題」開始建立每一個觀念——而不是從一張 API 清單開始——這樣讀完之後你就能理解這個專案其餘原始碼的每一行**為什麼**存在。每個術語第一次出現時都會附上說明。

如果你只記得一句話：**OAuth 2.0 是關於「授予存取權」；OIDC 是關於「證明身分」，兩者不是同一件事。** 下一節會拆解這個區別為什麼是絕大多數實務錯誤的根源。

---

## 1. 授權（Authorization）vs. 認證（Authentication）——大多數 bug 背後的混淆

這兩個詞看起來很像，日常對話中也常被交替使用，但它們回答的是完全不同的問題：

- **認證（Authentication）** 回答的是 *「你是誰？」*——它建立的是身分。在邊境出示護照，就是認證。
- **授權（Authorization）** 回答的是 *「你被允許做什麼？」*——它授予的是一項權限，而不必在乎你是誰。
  電影票就是授權：它讓**持有者**在晚上 7 點進第 3 廳。帶位員從不核對你的名字，誰拿著票誰就能進去。

陷阱就在這裡。**OAuth 2.0 本身是一個授權協定。** 它發出的東西就像一張電影票——一個授予存取某項資源的權杖（token）。它從來就不是設計來告訴你持有者**是誰**的。如果你把這張票當成護照來用（「這個 token 回來了，所以使用者 Alice 已經登入了」），你就是在一個完全不對身分做任何保證的協定之上，蓋了一套認證系統。這是 OAuth 最古老、也最具破壞性的錯誤之一。

**OIDC（OpenID Connect）** 是疊加在 OAuth 2.0 之上的一層薄薄的身分層，專門用來以可驗證的方式回答「你是誰？」這個問題。它引入了一份專用的身分文件——`id_token`——與存取用的票券分開。我們會在第 6 節回頭深入談這件事，這也是本文件中最重要的一個觀念，沒有之一。

> **術語check。**
> - *OAuth 2.0* — 一個開放標準（RFC 6749 及其後續），用於**委派授權（delegated authorization）**：讓一個應用程式代表你行動，而不需要你的密碼。
> - *OIDC（OpenID Connect）* — 疊加在 OAuth 2.0 之上的標準，加入了**認證（authentication）**（可驗證的身分）。
> - *token（權杖）* — 一段不透明或結構化的字串，代表被授予的權限，或一項身分主張。可以想成「票券」或「識別證」，由受信任的一方發出。

---

## 2. OAuth 2.0 到底解決了什麼問題？

想像一下 OAuth 出現之前的世界。一個線上沖印網站想要匯入你 Google 帳號裡的照片。唯一能用的工具就是：*把你的 Google 帳號密碼交給沖印網站，讓它以你的身分登入。*

這是災難性的做法，而且值得精確地說明*為什麼*：

1. **是完全存取，而不是限定範圍的存取。** 拿到你的密碼，沖印網站就能讀你的信、刪你的檔案、改你的復原設定——什麼都能做。你原本只想讓它看**照片**。
2. **沒有到期時間，也無法個別撤銷。** 唯一能切斷存取的方法就是改密碼，而這會同時弄壞你給過密碼的其他每一個應用程式。
3. **你的機密現在放在別人的伺服器上。** 你信任的每一個應用程式，都變成一個你的密碼可能外洩的地方。
4. **無法究責。** 沖印網站的流量和你本人的流量無法區分。沒有人能分辨出「你」跟「代表你行動的一個應用程式」有什麼不同。

OAuth 2.0 的存在正是為了解決這個問題：**讓第三方應用程式在完全看不到你密碼的前提下，取得對你資源的有限、可撤銷的存取權。**

它用的機制是*透過 token 委派存取權*。你不用交出密碼，而是直接向已經持有你密碼的那一方（Google）進行認證，然後 Google 發給該應用程式一個**token**——一張範圍狹窄、有時效、可撤銷的票，上面寫著「持有者可以讀取照片，僅此而已，到週二為止」。應用程式永遠學不到你的密碼；你可以撤銷這個 token 而不必動到任何其他東西；而且這個 token 的範圍僅限於你同意的部分。

> **術語check——delegated access（委派存取）：** 你把一項具體、有限的權限**委派**給一個應用程式，而不是透過分享憑證讓它冒充你。

---

## 3. 四個角色

OAuth 定義了四個角色。精確地為它們命名，就能消除大部分的混淆，因為協定裡的每一則訊息，都是「角色 X 跟角色 Y 說話」。以下用一個日常比喻來說明——想像一下住飯店：

| 角色 | 是什麼 | 飯店比喻 |
|---|---|---|
| **Resource Owner（資源擁有者）** | 擁有資料、能授予存取權的人。通常就是「你」。 | **房客**——你擁有自己的住宿，也決定誰能進你的房間。 |
| **Client（客戶端）** | 想代表擁有者取得存取權的第三方應用程式。 | 你允許代表你行動的**代客泊車 / 客房服務 app**。 |
| **Authorization Server（授權伺服器，AS）** | 對擁有者做認證、並發出 token 的受信任一方。 | **櫃檯**——核對你是誰，並幫你寫入一張鑰匙卡。 |
| **Resource Server（資源伺服器，RS）** | 保存受保護資料的伺服器；它接受 token 並提供資源。 | **房門鎖**——它不認識你，只檢查鑰匙卡。 |

這張表裡有兩件事極其重要：

- **Client 永遠不會拿到你的密碼。** 它跟櫃檯（Authorization Server）對話，由櫃檯做實際的身分核對。Client 拿到手的永遠只有一張鑰匙卡（token）。
- **Resource Server 不會重新核對你是誰。** 房門鎖接受任何有效的鑰匙卡。這正是為什麼一個被偷走的 access token 很危險，也正是為什麼*access token 不是身分證明*（見第 6 節）。

用這個專案的術語來說：你正在研讀的程式碼**就是 Client**——一個正確驅動整個流程的「依賴方（relying party）」。`internal/mockidp` 這個 package 扮演**Authorization Server**（並發出 token）；真正部署時，同一個 Client 會指向 Google 或其他 provider（`internal/provider`）。

```mermaid
flowchart LR
  RO["Resource Owner<br/>（你，這個人類）"]
  C["Client<br/>（這個應用程式 / 依賴方）"]
  AS["Authorization Server<br/>（櫃檯：認證你，<br/>發出 token）"]
  RS["Resource Server<br/>（房門鎖：檢查 token，<br/>提供資料）"]

  RO -->|"1 - 授予同意"| AS
  C -->|"2 - 向 AS 索取 token<br/>（永遠看不到密碼）"| AS
  AS -->|"3 - 發出 token 給 Client"| C
  C -->|"4 - 帶著 token 呼叫"| RS
  RS -->|"5 - 回傳受保護的資料"| C
```

---

## 4. Authorization Code flow，逐步拆解

OAuth 有好幾種「流程（flow）」（也稱為*grant type*——取得 token 的各種配方）。這個專案實作的、也是你在做「代表已登入使用者行動」的應用程式時應該使用的，是**Authorization Code flow**。現行的最佳實務（OAuth 2.1）已把它訂為預設選項，而且*要求*必須搭配 PKCE（我們會在第 5 節解釋）一起使用。我們先看不含防禦機制的流程骨架，讓你看清楚結構：

1. **重導向到 Authorization Server。** Client 不會向使用者索取密碼。它會把使用者的瀏覽器重導向到 AS 的 `/authorize` 端點（endpoint），並帶上自己的 `client_id`、希望收到回覆的 `redirect_uri`，以及 `scope`（正在請求的具體權限，例如 `openid email`）。
2. **使用者認證並同意。** 在 AS 自己的頁面上——不是 Client 的頁面——使用者登入（真正的認證發生在這裡）並核准所請求的 scope。Client 對這整個過程完全看不到。
3. **AS 帶著短效的 code 重導向回去。** AS 讓瀏覽器回到 Client 的 `redirect_uri`，並在網址中附上一個**authorization code**——一個一次性、短效的值。關鍵是，這個 code *不是* token；它是一張你要拿去兌換 token 的兌換券。
4. **Client 用 code 換取 token（走 back channel）。** Client 直接對 AS 的 `/token` 端點發出伺服器對伺服器的呼叫，把 code 送過去。AS 驗證後回傳**access token**（若走 OIDC，還會附上 `id_token`）。這一步是透過瀏覽器看不到、也動不了手腳的直接 HTTPS 連線完成的。
5. **Client 使用 access token** 呼叫 Resource Server 取得真正的資料。

為什麼要用「先給 code、再兌換」這種兩段式的舞步，而不是直接把 token 放進網址裡送回來？因為網址是*會漏的*：它會留在瀏覽器歷史紀錄、伺服器日誌，以及 `Referer` 標頭裡。authorization code 被刻意設計成短效、單次使用，而真正值錢的 token 只走那條瀏覽器看不見的 back channel。這個 code 對小偷來說幾乎沒用——*前提*是兌換這一步本身受到保護，而這正是 PKCE（下一節）所保證的事。

以下是**這個專案實際實作**的完整流程，包含第 5 節介紹的三道防線（`state`、PKCE、`nonce`）以及回呼時的 `iss` 檢查。這忠實對應到 `internal/oauth/flow.go` 的實作：

```mermaid
sequenceDiagram
  autonumber
  participant U as User (browser)
  participant C as Client (this app)
  participant AS as Authorization Server

  Note over C: Start()：產生 state、nonce，<br/>以及一組 PKCE verifier/challenge（S256）
  C->>U: 重導向到 /authorize<br/>（client_id、redirect_uri、scope、<br/>state、nonce、code_challenge）
  U->>AS: 跟隨重導向
  AS->>U: 登入 + 同意頁面
  U->>AS: 認證並核准
  AS->>U: 重導向到 redirect_uri<br/>（code、state、iss）
  U->>C: 送出 callback 參數
  Note over C: Finish()：state 不符就拒絕（CSRF）<br/>iss 不符就拒絕（mix-up 攻擊，RFC 9207）
  C->>AS: POST /token（code + PKCE code_verifier）
  AS->>C: access_token + id_token（+ refresh_token）
  Note over C: 驗證 id_token 的簽章/aud/iss/exp（go-oidc）<br/>接著檢查 nonce 是否相符（防重放）
  C->>C: 儲存 token（0600 檔案）；Subject = id_token.sub
```

> **術語check。**
> - *endpoint（端點）* — 伺服器上做單一件事的特定網址（`/authorize`、`/token`）。
> - *redirect_uri* — AS 把使用者送回去的 Client 網址。這是安全關鍵：code 就是落在這裡。（見第 2 章的「open redirect」——這個專案為此提供了精確比對的 allowlist，不過 README 誠實地標註：這份 allowlist 有單元測試涵蓋，但*尚未接進*流程引擎本身。）
> - *scope* — 正在請求的一組權限。
> - *back channel / front channel* — *front channel（前端通道）* 是瀏覽器（可見、可被竄改，透過重導向進行）；*back channel（後端通道）* 是伺服器對伺服器的直接呼叫（瀏覽器看不到）。敏感步驟都應該走 back channel。
> - *refresh token* — 效期較長的 token，用來在不必讓使用者重新走一次登入流程的情況下換取新的 access token。這個專案會做輪替：refresh 時採用新的 refresh token 並丟棄舊的（`internal/oauth`，`Refresh`）。

---

## 5. 為什麼會有 PKCE、`state`、`nonce`

第 4 節那個赤裸的流程有三個具體的漏洞。以下每個參數剛好各自補上一個。理解一項防禦機制最好的方式，就是想像它所阻擋的攻擊長什麼樣子，所以下面每一項都會先說明「沒有它會怎樣」。

### `state` — 阻擋 callback 上的 CSRF

**這個參數：** 一個 Client 在重導向*之前*產生的、不可猜測的隨機值，在第 1 步送出，並預期在第 3 步原封不動地收回來。收到 callback 時，Client 會拿回傳的值跟自己儲存的值比對；不符就中止。

> **術語check——CSRF（Cross-Site Request Forgery，跨站請求偽造）：** 一種攻擊手法，受害者的瀏覽器被誘騙發出一個由攻擊者精心構造的請求，並搭上受害者現有 session 的順風車。

**沒有它會怎樣：** 攻擊者用*自己的*帳號啟動一個 OAuth flow，取得產生出來的 authorization code，然後誘騙你已登入的瀏覽器去打你 Client 的 callback 網址，並帶上攻擊者的 code。你的 Client 看到一個外觀有效的 callback，就完成了兌換——結果*你*的 session 被無聲無息地綁到了*攻擊者*的帳號上（這叫「login CSRF」/ 帳號綁定攻擊）。你以為自己在用自己的帳號，實際上是在把你的資料餵進他的帳號裡。因為 `state` 是不可猜測的，而且綁定到*你*這個瀏覽器的這一次 flow，偽造的 callback 會帶著錯誤的 `state`，因而被拒絕。

在這個專案裡：`state` 在 `internal/state` 產生（256 位元的熵），並在 `internal/oauth` 中以常數時間比較（`flow.go`：`state mismatch: possible CSRF`）。

### PKCE — 阻擋被攔截或被降級的 authorization code

> **術語check——PKCE（Proof Key for Code Exchange，RFC 7636，唸作 "pixy"）：** 一種把 code 兌換綁定到一個只有原始 Client 才知道的祕密的機制。運作方式如下：
> - 在重導向之前，Client 先產生一個隨機祕密，稱為**code_verifier**。
> - 第 1 步只送出它的雜湊值——**code_challenge**，計算方式是 `BASE64URL(SHA256(code_verifier))`，稱為**S256**方法。
> - 到第 4 步兌換 code 時，才送出原本的 `code_verifier`。
> - AS 重新對這個 verifier 做雜湊，檢查是否跟先前收到的 challenge 相符。只有啟動這個 flow 的那個 Client，才能產生出相符的 verifier。

**沒有它會怎樣：** 在某些 authorization code 可能被攔截的平台上——例如行動裝置上有惡意應用程式註冊了同一個自訂 URL scheme、`Referer` 外洩、或有代理伺服器在中間——偷到 code 的人可以直接拿去兌換 token。單靠這個 code 就足夠了。有了 PKCE，偷到的 code 就沒用了：小偷手上沒有 `code_verifier`，兌換就會失敗。

**「降級」這個 footgun 特別值得一提：** RFC 7636 也定義了一種 `plain` 方法，讓 challenge*等於* verifier（不做雜湊）。如果 Client 或 AS 接受 `plain`，攔截到 challenge 的攻擊者就能直接得知 verifier，整個機制的意義就沒了。安全的 Client 必須**只提供 S256**，絕不退回 `plain`。

在這個專案裡：`internal/pkce` 只產生**S256** 配對，而且*刻意不提供 `plain` 選項*——降級這條路根本走不通。這在單元測試中已對照 RFC 7636 的測試向量做過驗證。

### `nonce` — 阻擋 `id_token` 重放（OIDC 特有）

**這個參數：** 第二個不可猜測的隨機值，每次請求各自產生，並在第 1 步送出。AS 會把它當作一個 claim 嵌進發出的 `id_token` 裡。驗證完 token 之後，Client 會檢查 `nonce` claim 是否等於它為*這次*流程產生的值。

> **術語check——重放攻擊（replay attack）：** 攻擊者擷取一則有效的訊息（這裡指的是一個經過簽章的 `id_token`），之後再重新送出，以冒充原始發送者。

**沒有它會怎樣：** 一個經過簽章的 `id_token` 是一份自足的身分證明。如果攻擊者從日誌、被入侵的通道，或共用裝置中擷取到一份，他們就能在一次*新的*登入嘗試中，把這個同樣有效、簽章也正確的 token 出示給你的 Client，並被當成那個使用者接受。簽章沒問題、token 也是真的；問題只是它被重複使用了。`nonce` 把每一個 `id_token` 綁定到一次特定的登入請求：一個被重放的 token 帶著*舊的* nonce，跟新的請求對不上，因此會被拒絕。

在這個專案裡：`nonce` 在 `internal/state` 產生，透過 `internal/oauth` 貫穿整個請求，並在 `internal/oidcverify` 中於簽章驗證*之後*被檢查（`CheckNonce`）。注意這是在*呼叫端*檢查的——JWT 函式庫只驗證 token 本身是真的，但把它綁定到*你的*請求，這件事得靠你自己來做，而這正是這個專案想要補上的那個缺口。

### 再加一項：callback 的 `iss` 檢查（RFC 9207）——阻擋 mix-up 攻擊

這不是經典三件套之一，但屬於同一種防禦形狀,所以放在這裡一起講。當一個 Client 同時跟*不止一個*Authorization Server 對話時，攻擊者可以嘗試**mix-up 攻擊**：誘騙 Client 把從 AS-A 拿到的 code 送到 AS-B 的 token 端點（或反過來），把兩邊的線接錯。RFC 9207 在 callback 中加入一個 `iss`（issuer）參數,讓 Client 能夠確認這個回應確實來自它*預期*的那個 AS。這個專案會在對 code 做任何動作之前,先在 `internal/oidcverify` 中檢查它（`CheckIssuer`）。

> 第 2 章會把上面每一項都變成一個實作出來的「footgun」，附上失敗與通過的測試案例。這裡的目標只是讓你理解*每一項為什麼存在*。

---

## 6. OIDC 加了什麼：`id_token`——以及為什麼 access token 不是身分證明

現在來到第 1 節的重點。到目前為止的一切（`state`、PKCE、code 兌換）都是純粹的 OAuth 2.0——純粹的*授權*。Client 最終拿到的是一個**access token**：一張 Resource Server 會接受的票。但仔細想想,這個 access token 到底告訴了 Client 什麼關於「使用者是誰」的資訊：

**什麼都沒有,不可靠。** access token 的設計是要給*Resource Server*消費,而不是讓 Client 讀懂。在很多系統裡它是一個不透明的字串——Client 根本讀不了它。就算它可以被讀取,它的內容跟受眾也是 Resource Server 該關心的事。把「我收到了一個 access token」或「這個 access token 裡有一個 `sub` 欄位」當成你的登入判斷依據,是最經典的 footgun,原因很具體：access token 是一種**bearer（持有者）**憑證(就像那張電影票一樣——誰拿著誰就能用)。一個惡意或有 bug 的應用程式,可能把它為了*另一個*目的取得的 access token 交給你的 Client,如果你的 Client 把「access token 有效」當成「登入有效」,它就可能被騙去把錯的使用者當成已登入。access token 回答的是「持有者可不可以存取資源 X？」,從來不是「持有者是誰？」

**OIDC 的解法是一份獨立、專門打造的身分文件：`id_token`。**

> **術語check——`id_token`：** 一個**JWT（JSON Web Token）**——一份經過 Authorization Server *加密簽章*的 JSON payload。「簽章」的意思是 AS 用了一把私鑰,讓任何持有對應公鑰的人都能驗證這個 token 確實是那個 AS 發出的,而且沒有被竄改過。跟 access token 不同,`id_token` *就是設計來給 Client 讀的*,它存在的目的正是要說「這是剛剛完成認證的人是誰」。

`id_token` 只有在你**驗證**過它之後,才算得上是身分證明。以下是幾個必要的 claim(欄位)以及為什麼每一個都很重要：

| Claim | 意義 | 為什麼一定要檢查 |
|---|---|---|
| `iss`（issuer，發行者） | 是哪個 AS 發出這個 token 的。 | 確認它確實來自你信任的那個 AS,而不是攻擊者的。 |
| `aud`（audience，受眾） | 這個 token 是*給哪個* Client 用的(你的 `client_id`)。 | 一個為*另一個*Client 發出的 `id_token` 不該由你接受——檢查 `aud` 可以阻止你誤認了別人的 token。 |
| `exp`（expiry，過期時間） | 這個 token 何時失效。 | 過期的 token 必須被拒絕;身分主張是會過時的。 |
| `nonce` | 第 5 節提到的那個逐請求的值。 | 把這個 token 綁定到*你的*登入請求,阻止重放。 |
| `sub`（subject,主體） | 使用者的穩定、唯一識別碼。 | *這個*——而不是 access token 裡的任何東西——才是你對「你是誰？」這個問題可靠的答案。 |

**驗證簽章,正是手刻加密程式碼死得最慘的地方**,所以這個專案刻意*不*重新發明它：簽章、`iss`、`aud`、`exp` 的檢查都委託給維護良好的 `coreos/go-oidc` 函式庫,由它去抓取 AS 的公鑰(它的 JWKS)並驗證 token。這個函式庫留給*呼叫端*去做的——也就是這個專案親手加上的部分——是把 token 綁定到你的請求：`internal/oidcverify` 裡的 `nonce` 檢查與 callback 的 `iss` 檢查。所有檢查都通過之後,Client 才會把 `id_token.sub` 讀作已認證使用者的身分(`flow.go`：`Subject: idt.Subject`)。

**這個對比,這個 repo 讓它變得具體可見。** Client Credentials grant(`go run ./cmd/oauthclient -mode m2m`)是機器對機器的流程:沒有使用者、沒有瀏覽器,因此也*沒有 `id_token`*。`internal/clientcreds` 從結構上就杜絕了你把它誤讀成一次登入的可能——它的 `Result` type**完全沒有 `Subject`、也沒有 `IDToken` 欄位**。根本沒有任何東西可以被誤認成使用者。這正是「授權 vs. 認證」這一課,被具體化成了一份 type 定義：如果根本沒有發生過認證,程式碼就不會給你任何看起來像身分的東西。

```mermaid
flowchart TB
  subgraph AT["Access token — 一張授權(authORIZATION)票"]
    A1["Audience：Resource Server"]
    A2["回答：持有者可以存取資源 X 嗎？"]
    A3["對 Client 來說通常是不透明的"]
    A4["不是使用者身分的證明"]
  end
  subgraph IT["id_token — 一份認證(authENTICATION)文件(OIDC)"]
    B1["Audience：你的 Client（aud = client_id）"]
    B2["回答：剛剛完成認證的人是誰？（sub）"]
    B3["已簽章的 JWT：驗證 iss / aud / exp / 簽章 / nonce"]
    B4["這才是你的登入判斷依據"]
  end
```

---

## 7. 接下來去哪裡

現在你已經有了完整的心智模型:OAuth 透過 token 授予*存取權*,而不必分享密碼;Authorization Code flow(搭配 PKCE)是 Client 安全取得這些 token 的方式;`state`、PKCE、`nonce` 各自封住一種特定的攻擊;而 OIDC 的 `id_token`——經過驗證,而不只是收到——才是唯一能回答「你是誰？」的東西。

第 2 章會把上面每一項從理論變成一個具體的**footgun**:那個錯誤本身、它會打開什麼樣的攻擊,以及這個 repo 裡證明防禦有效的通過/失敗測試。接著讀下去。

**→ [第 2 章 — 各種 footgun,以及它們是如何被防禦的](./02-footguns.md)**

---

<!-- nav -->
[English](../en/01-concepts.md) · **繁體中文** · [简体中文](../zh-Hans/01-concepts.md)
[« 00-overview](./00-overview.md) · [index](../README.md) · [下一章：02-footguns »](./02-footguns.md)
