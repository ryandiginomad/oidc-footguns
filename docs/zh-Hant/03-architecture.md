<!-- nav -->
[English](../en/03-architecture.md) · **繁體中文**
[« 上一章：02-footguns](./02-footguns.md) · [index](../README.md) · [下一章：glossary »](./glossary.md)

# 第 3 章：程式碼是怎麼擺的

第 2 章那些檢查，全部塞進同一個函式也做得出來。把值生出來、組網址、接住 callback、比對、兌換、驗證、把 token 存好。單一檔案三百行，整套測試照樣全綠。

半年後，你帶著一個問題回來打開那個檔案：nonce 現在還有在比對嗎？除了把整個函式讀一遍，沒有更小的東西回答得了你。你要找的那個比對，是兌換那堆管線中間的一個 `if`；如果三月某次重構把它拔掉了，畫面看起來一模一樣。第 2 章那九個洞全都有這個性質。每一個都在自己缺席的那一格隱形，而能抓到那次刪除的測試，剛好是沒人想到要寫的那一支。

所以這份程式碼是往另一個方向切的。一個決策一個 package，旁邊就擺它的測試檔，再由單獨一具引擎照固定順序把它們叫過來。`internal/pkce` 連 import 和 doc comment 一起算，二十七行。它照樣是一個 package，因為一道有地址的防禦，才是別人走得過去查看的防禦。

```
cmd/oauthclient/   進入點：把零件接起來，跑 demo
internal/
  oauth/           flow 引擎：Start / Finish / Refresh
  state/           256 bit 隨機值，常數時間比對
  pkce/            只給 S256 的 verifier/challenge 組
  oidcverify/      go-oidc 留給呼叫端的那兩項檢查
  tokenstore/      原子性的 0600 token 檔，拒讀權限太鬆的
  clientcreds/     機器對機器的 grant，不帶 id_token
  provider/        Google 的 endpoint，憑證從環境變數來
  redirect/        精確比對的 redirect_uri allowlist（尚未接上，見 §4）
  mockidp/         會簽章的 OIDC provider，給 demo 和測試用
```

這張清單裡沒有產品伺服器。沒有使用者資料庫，沒有 session 層，沒有 web 框架。在這裡的是 OAuth 意義上的 client：驅動整趟 flow、並處理回來那些東西的那個應用程式。

---

## 1. 零件，一個一個看

### `cmd/oauthclient`，接線的地方

它的 package comment 一句話交代了 runtime 的形狀：它「跑一趟 authorization-code + PKCE 的 OIDC flow（預設），或用 `-mode m2m` 跑 Client Credentials 的機器對機器 flow，對手是內建的 mock provider，每一步都印出來，祕密都遮過」。

預設模式會把那台 provider 起起來，對它造一個 `coreos/go-oidc` verifier，在 `127.0.0.1:0` 開 callback 監聽讓作業系統挑一個閒著的 port，把瀏覽器送去 authorization URL，再把回來的東西交給 flow 引擎。`-mode m2m` 幾乎全部跳過。沒有監聽、沒有瀏覽器、沒有使用者，結尾也沒有 `id_token`。

`main.go` 裡有兩個習慣，離開這個 demo 也還用得上。

祕密送到終端機之前先遮掉。`mask()` 留頭四個字元和末四個字元，而八個字元以內的東西一律變成 `********`，不留線索。demo 因此可以把一趟真 flow 的每一步都旁白出來，同時你的捲軸紀錄或螢幕錄影裡不會留下一份還能用的 token。

callback handler 從不阻塞。它在 `select` 裡往一個容量為一的 buffered channel 送，配一個 `default` 分支，所以多冒出來的第二次 callback（一次重整，或是某個連結預覽機器人去抓了那個網址）會被丟掉，不會有一條 goroutine 停在那裡陪整個行程活到最後。

關於進入點的一個預期在這裡破掉，直說比繞著寫便宜。`main.go` 確實做了一個安全決策：`provider.Verifier(&oidc.Config{ClientID: clientID})` 把這個 client 願意接受的 audience 釘死了。它坐在接線層，沒有擺進引擎，為的是讓測試能塞自己的 verifier 進去。這筆交易，第 2 章從防禦那一側拆過。同一層完全沒有測試檔；`go test ./...` 對 `cmd/oauthclient` 印的是 `no test files`，整套測試碰得到的東西都住在 `internal/` 底下。

### `internal/oauth`，引擎

一百五十一行，五個型別，其中三個承載一次登入的狀態。這三個怎麼分，就是這個設計的大半。

`Flow` 放不會動的東西：client id、可選的 secret、兩個 endpoint 網址、redirect URI、scope，以及你預期的 issuer。造一次，之後每次登入都用它。

接著是不能不動的那一半：

```go
// Request is the per-flow state we must remember between Start and Finish.
type Request struct {
	State       string
	Nonce       string
	Verifier    string
	AuthCodeURL string
}
```

四個欄位，其中三個是為單獨一次登入嘗試生出來的祕密。這個 struct 回答的，是每個真實 client 站在重導向面前都得回答的問題：我得存什麼、存到哪，才能在瀏覽器回來的時候手上還有它？

`State` 弄丟，callback 就沒有東西可以拿來比。`Verifier` 弄丟，兌換走不完。一張簽過名的短命 cookie 可以，一筆放在伺服器端的短期記錄也可以。引擎對選哪一種不表意見，但它把這四個值一一取了名字，你就沒辦法不小心跳過「要存在哪」這個問題。

`Result` 把迴圈收起來：token 加上 `Subject`。那個 subject 讀自驗過的 `id_token`，callback 帶回來的東西一概不算數。

三個 exported 方法讀起來就是第 1 章那趟 flow。`Start` 向 `internal/state` 要新的 `state` 和 `nonce`，向 `internal/pkce` 要一組 S256 pair，再讓 `x/oauth2` 把 authorization URL 圍著它們組出來。`Finish` 跑七個步驟，順序挑過兩次：不花錢的本機檢查排在網路來回之前，所以偽造的 callback 死的時候，手上那張 code 還沒被兌換過；而 nonce 比對排在簽章驗證之後，因為在那之前，那個 claim 只是攻擊者給的一串字。`Refresh` 會採用 provider 送回來的那張 refresh token，`RefreshResult` 的 doc comment 用大寫把義務寫死：呼叫端 MUST 存下新的那張，並丟掉自己遞進去的那張。

那七步每一步都是一行，把工作交到別處，所以 `Finish` 的函式本體讀起來像一張清單，不像一段演算法。

### 那些防禦 package

剩下七個 package 每一個都小到一眼看得完，而且被越少東西 import 越好。同時拉進其中三個的，只有 `internal/oauth`。往下走，這張圖幾乎是平的：`oidcverify` import 了 `state`，其餘防禦 package 彼此沒有任何 import。平坦本身就是這樣切的目的。一個只知道一個決策的 package，改不動第二個決策。

亂數和比對都住在 `internal/state`，總共二十九行。`NewRandomString` 從 `crypto/rand` 抽 32 個 byte 做 base64url 編碼，43 個字元裡帶著 256 bit 熵，而 `state` 和 `nonce` 共用這一支函式，因為需求一模一樣。`ConstantTimeEqual` 包住 `crypto/subtle`。那支函式的 doc comment 不替結果吹牛，老實記下長度不同時會提前短路，所以被比對的兩個值有多長，這件事沒被保護。

PKCE 拿到一個 package 的理由跟它的大小無關。`New()` 回傳的 `Pair`，`Method` 是字面值 `"S256"`，而 package doc 提到 `plain` 只有一個用途：說明這個 package 刻意不提供那個方法。exported 的介面上沒有任何東西跟這句話牴觸。沒有參數、沒有選項、也沒有第二個建構函式生得出弱的那個變體，所以第 2 章 footgun 3 的降級在這裡沒有東西可以抓。

`coreos/go-oidc` 不做的那兩項檢查，就是 `internal/oidcverify` 的全部，三十九行、兩個函式。兩支函式一共回五種錯誤字串，而那些字串就是規格：`nonce missing: cannot confirm replay protection`、`nonce mismatch: possible id_token replay`、`issuer not configured: cannot verify callback iss`、`iss missing from callback: cannot defend against mix-up`，以及 `iss mismatch: possible mix-up attack`。兩邊的比對都走 `state.ConstantTimeEqual`，時間安全這個性質因此只在一個地方被保證，不會每個呼叫點各自重寫一遍。

檔案系統的活全被隔離在 `internal/tokenstore`。`Save` 在目標目錄裡開一個暫存檔，明確 chmod 成 `0600` 以防 umask 有意見，再 rename 就位；即使原本那裡躺著一個權限比較鬆的檔案，結果照樣是 `0600`，而且行程死掉之後不會留下一份寫到一半的 token 檔。它呼叫 `Sync` 兩次，rename 之前對暫存檔一次，之後對所在目錄一次，所以這份寫入撐得住的不只是行程崩潰，還包括停電；目錄那一次是盡力而為，因為 Windows flush 不了目錄 handle。回程那道拒絕是一行 mode 算術，`if perm := fi.Mode().Perm(); perm&0o077 != 0`，它回的錯誤會把看到的權限模式講出來。

有一個 package 靠一個不存在的欄位防守。`clientcreds.Result` 帶著 `AccessToken`、`TokenType`、`Expiry`，而那個「沒有」擋掉的事故，第 2 章走過一遍了。結構上有意思的是這個保證不花任何 runtime：沒有程式碼在跑，沒有東西可以被設錯，唯一失去它的方式是有人把欄位加回去。所以有一支測試用 reflection 走過整個 struct，只要冒出一個就判失敗。

真實世界的設定是 `internal/provider` 唯一的工作。三個常數釘住 Google 的 issuer、authorization endpoint 和 token endpoint；client id 和 secret 只從 `GOOGLE_OAUTH_CLIENT_ID` 和 `GOOGLE_OAUTH_CLIENT_SECRET` 讀，別的地方一概不讀；兩個少一個，函式就回錯誤，不會交出一個半配好的 `Flow` 去發一次沒有認證的請求。

最後是 `internal/redirect`，二十六行的精確比對 allowlist，拿六個差一點點的變體測過，而 repo 裡沒有任何非測試檔 import 它。這代表什麼，§4 會說。

### `internal/mockidp`，線的另一端

它扮演 Authorization Server，存在的理由是讓 `go run ./cmd/oauthclient` 和 `go test ./...` 在一台沒有帳號、沒有憑證、也沒有網路的機器上都跑得起來。

`Handler()` 註冊四條路由：`/.well-known/openid-configuration`、`/jwks`、`/authorize`、`/token`。後面撐著的是每個行程現鑄的一把 2048 bit RSA 金鑰、用 `go-jose` 簽出來的真 JWT、token endpoint 上拿 `/authorize` 當時記下的 challenge 做的 PKCE 強制執行，還有每次使用都輪替的 refresh token。把 JWKS 公開出來，是讓其餘部分站得住的那一步。跑在這台 provider 前面的 verifier，跟會跑在 Google 前面的是同一份 `coreos/go-oidc` 程式碼，一樣透過 HTTP 抓金鑰，一樣去驗一個它從沒見過的簽章。

依賴照 import 實際的樣子畫出來，整張圖長這樣：

```mermaid
flowchart TD
  cmd["cmd/oauthclient<br/>進入點 · 接線 · demo"]

  subgraph engine["internal/oauth：flow 引擎"]
    oauth["Start / Finish / Refresh"]
  end

  subgraph handwritten["這個 repo 自己寫的"]
    state["internal/state<br/>隨機值 + 常數時間比對"]
    pkce["internal/pkce<br/>只給 S256 的 pair"]
    oidcverify["internal/oidcverify<br/>nonce + callback iss"]
    tokenstore["internal/tokenstore<br/>0600 原子性檔案"]
    redirect["internal/redirect<br/>精確比對 allowlist"]
  end

  subgraph delegated["委派給有人維護的函式庫"]
    gooidc["coreos/go-oidc<br/>JWT 簽章 · aud · iss · exp · JWKS"]
    xoauth["golang.org/x/oauth2<br/>code 兌換 · PKCE 編碼 · refresh"]
  end

  clientcreds["internal/clientcreds<br/>M2M grant，沒有 id_token"]
  provider["internal/provider<br/>真 provider 設定 · 環境變數憑證"]
  mockidp["internal/mockidp<br/>demo + hermetic 測試用的 provider"]

  cmd --> oauth
  cmd --> clientcreds
  cmd --> tokenstore
  cmd -->|建立 verifier| gooidc
  cmd -. 僅 demo / 測試 .-> mockidp
  provider -->|建立 Flow| oauth

  oauth --> state
  oauth --> pkce
  oauth --> oidcverify
  oauth --> xoauth
  oauth -->|驗證 id_token| gooidc
  oidcverify --> state
  clientcreds --> xoauth

  redirect -. 尚未接上，見 §4 .-> oauth
```

底下那條虛線是故意畫成虛的。這張圖上其他每一條邊，都是一句你 grep 得到的 import。

---

## 2. 哪些自己寫，哪些借來

`id_token` 的簽章檢查是一次函式庫呼叫。站在它旁邊的那兩個比對，是自成一個 package 的三十九行手寫程式碼。畫這條線的規則短到背得起來：

> 把密碼學，還有那些標準化、不看上下文的 claim 檢查，交出去。只有需要一個「你自己的 client 生出來、別人手上沒有」的值的比對，才自己寫。

### 為什麼簽章檢查不寫在這裡

驗一個簽章聽起來是一件事。第 2 章數過，在它裡面引進漏洞的方式有五種：JWKS 快取、金鑰輪替、演算法 allowlist、`kid` 挑選，還有常數時間比對。演算法處理錯了，失敗的通報方式是一次成功的登入，而那是一個安全檢查所能產出的最糟糕的錯誤報告。

於是 `Flow.Finish` 呼叫 `verifier.Verify(ctx, rawID)`，出來什麼錯誤就原樣回什麼。簽章、`aud`、`iss`、`exp` 全部落在同一個分支裡。

借東西有價，而這個 repo 裡看得到其中三筆。這個依賴替你的工具鏈訂了一個下限：`go.mod` 寫著 `go 1.25.0`、README 的需求欄列出 Go 1.25+，原因都是 `coreos/go-oidc/v3`。啟動時要先花一趟網路來回，還沒有任何使用者出現就得花，因為 `oidc.NewProvider(ctx, base)` 會去抓 discovery document。第三筆是你連它決定不做的事也一起繼承下來，而下一節那些檢查，當初就是這樣長出來的。

### 為什麼 `nonce` 檢查寫在這裡

要判斷這份 token 是真的，函式庫該有的東西都有。它不可能有的，是那個讓這份 token 屬於你的值：你的 client 為這一次登入、在瀏覽器離開之前生出來的 `nonce`。那個值從來沒離開過你的行程，所以沒有函式庫比對得了它，`oidc.IDToken` 把那個 claim 當成一個欄位交給你，讓你自己檢查。

同樣的形狀還有三次。callback 的 `iss` 比對，需要知道你當初打算跟哪一台 Authorization Server 講話，而那是一件關於你的設定、跟別人無關的事實。`state` 需要一個你在重導向之前生出來並存起來的值。至於 token 寫到磁碟的哪裡，這個問題沒有哪個 OAuth 函式庫有立場回答。

PKCE 的切法不一樣，而這一刀最能說明那條界線在哪。編碼交給 `x/oauth2`，S256 的雜湊也算它的，而它同樣樂意替你編出 `plain`。手寫的部分是「不提供 `plain`」這個決定。整件事的成果，是一個只 export 一個建構函式的 package，也是一個 client 面對「只有 Authorization Server 才擋得住的降級」時做得到的全部。函式庫給你機制；你的 client 能被說服切到它哪些設定上，由你自己管。

### 這樣切的代價

手寫的檢查刪得掉，而且刪掉不出聲，這正好是它們一開始成為 footgun 的那個性質。把 `oidcverify.CheckNonce` 從 `Finish` 拿掉，demo 照跑，真正要緊的那些測試會紅，只因為有人特地為這件事寫了它們，而編譯器一句話都不會說。這是擁有一項檢查要付的帳單，第 2 章那些對抗性測試就是付錢的方式。

這一刀還把「這次登入為什麼失敗」的答案拆散到兩個 codebase 裡。一次拒絕可能來自 `internal/oidcverify` 裡一行你十秒鐘讀得完的程式碼，也可能來自某個依賴裡的 JWKS 快取深處，而錯誤訊息是你唯一的線索。升級那個依賴，行為可能因此改變，而改動的那段程式碼這個 repo 裡沒有人寫過。拿它跟一個寫完之後再也沒人看過的手刻 JWT verifier 比，它仍然是比較好的那筆交易，也仍然是一筆交易。

照 `Finish` 實際執行的順序攤開來，那條界線長這樣：

```mermaid
flowchart TB
  subgraph here["這個 repo 自己做"]
    direction TB
    h1["Start：state.NewRandomString ×2<br/>state 和 nonce，各 32 bytes"]
    h2["Start：pkce.New<br/>S256 pair，沒有 plain 可選"]
    h3["Finish 第 1 步：callback 帶著 error 嗎？"]
    h4["Finish 第 2 步：state.ConstantTimeEqual"]
    h5["Finish 第 3 步：oidcverify.CheckIssuer<br/>callback 的 iss，RFC 9207"]
    h6["Finish 第 5 步：id_token 在嗎？"]
    h7["Finish 第 7 步：oidcverify.CheckNonce"]
  end

  subgraph lib["委派給函式庫"]
    direction TB
    l1["x/oauth2 AuthCodeURL<br/>配上 go-oidc 的 oidc.Nonce 選項"]
    l2["Finish 第 4 步：x/oauth2 Exchange<br/>code + PKCE verifier"]
    l3["Finish 第 6 步：go-oidc verifier.Verify<br/>JWKS · 簽章 · aud · iss · exp"]
  end

  h1 --> h2 --> l1
  l1 --> h3 --> h4 --> h5 --> l2
  l2 --> h6 --> l3 --> h7
  h7 --> done["Result.Subject = idt.Subject"]
```

一次登入跨越那條界線六次，順序由 client 自己握著。

---

## 3. 設計決策，以及它們的代價

### mock provider 讓每一支測試都不碰網路

`internal/mockidp` 存在，是為了讓整套測試永遠不去碰一個別人在營運的服務。把測試指向 `accounts.google.com`，你買到四個問題：跑一趟從幾毫秒變成幾秒、憑證得住在 CI 裡、某天一個你管不到的 provider 過得不順你就跟著壞，還有一次綠燈同時在回報 Google 的可用性和你自己的正確性，而你分不出哪個是哪個。

換成一個回傳罐頭字串的 stub，這四個問題一個都沒被真正解決，因為被測的程式碼會變成那個 stub 對 `coreos/go-oidc` 的想像，而不是那個函式庫本身。真的去簽，買到的才是保真度。`TestEndToEnd_happyPath` 驅動一次真的 authorization request 和一次真的 code 兌換，結尾那道檢查透過 HTTP 從 mock 的 JWKS 拉一把金鑰下來。接著 `TestAttack_wrongAudienceRejected` 用 provider export 出來的 `SignIDToken` 鑄一份簽章正確、收件人寫著 `"a-different-client"` 的 token，然後看 verifier 把它丟出去。

在你相信這裡的一次綠燈之前，這份保真度有三個限制該先知道。

mock 檢查 PKCE 的方式是呼叫 `pkce.ChallengeFromVerifier`；client 那一側掛上 challenge 走的是 `oauth2.S256ChallengeOption`。兩個不同的呼叫點，底下踩的是 `x/oauth2` 同一段推導，所以兩邊不可能在這件事上意見不合。把它錨到「一台真 provider 會算出什麼」的，是 `TestChallengeMatchesRFC7636Vector`：它把那支函式釘在 RFC 7636 附錄 B 的官方向量上，client 自己的行為在這裡不算基準。

它的 `/authorize` 收到什麼 `redirect_uri` 就往那裡導，不拿它跟任何東西比對。Google 會拒絕一個沒在它主控台註冊過的 `redirect_uri`；這台 mock 完全沒有做這個比對，而這一點會影響你怎麼讀 §4 的第一項。

還有，它裡面從頭到尾沒有登入頁面。mock 直接帶著一張 code 導回來，所以 flow 面向使用者的那一半，同意畫面也算在內，沒有任何東西跑過它。

### 每個方向都 fail closed

必要的東西缺席或看起來不對，程式碼就停。`provider.Google` 在環境變數沒設時回錯誤，不會造出一個之後會發出未認證請求的 flow。`oidcverify` 把缺席的 `nonce` 或缺席的 `iss` 都判成失敗，理由是一道沒跑過的保護，算不上一道通過了的保護。`tokenstore.Load` 拒讀一個全世界都讀得到的 token 檔，不會讀完再祈禱。`Finish` 裡任何一項驗證失敗都回錯誤，沒有哪個分支會越過它繼續往下走。

這四行排除掉的，是另一種行為：一個 client 把某人登了進來，而它本來該跑的某項檢查安安靜靜地沒跑。第 2 章整章的長度都花在這一個結局上。

Fail closed 會把帳單寄到整合那天。一家沒有實作 RFC 9207 的 provider 不會在 callback 上送 `iss`，這個 client 就直接停在一個工程師面前，而他得去查為什麼。這筆交易是拿 staging 環境裡一次大聲的失敗，去換掉正式環境裡一個安靜的洞，那個洞沒有人會遇到，直到有人動手攻擊。

---

## 4. 做完的工作停在哪裡

第 0 章承諾過，防禦已經寫好但還沒接進實際 flow 的，會被指名，不會被算進去。這個 repo 裡有三樣東西，第一眼讀起來比它實際的樣子強：

| 讀起來像 | 實際上 |
|---|---|
| client 會強制執行 `redirect_uri` allowlist | `internal/redirect` 寫好了也有 unit test；沒有任何非測試檔 import 它 |
| token 存得很安全 | 磁碟上一份明文的 `0600` 檔案；作業系統 keychain 還在計畫中 |
| Google 整合有測試覆蓋 | 整套測試從不連線到 Google；那條路徑靠手動跑 |

**那份 redirect allowlist 沒有接到任何東西上。** `internal/oauth` 不呼叫它，`flow.go` 開頭的 package doc 也是這麼寫的，§1 那張圖裡那條虛線就是為了這件事畫成虛的。demo 用的是固定的 loopback `redirect_uri`，強制執行留給 Authorization Server 自己那份註冊過的 URI 比對。Google 那邊，那道比對是真的。換成隨附的這台 mock provider 就沒有東西可以靠，因為 `mockidp` 收到什麼 `redirect_uri` 就往那裡導，所以跑一次 demo，沒有任何東西在強制檢查重導向的目的地。README 防禦表裡「open redirect」那一列，請讀成一個隨時可以採用的元件，別讀成一道現在站在那裡的守衛。

**token at rest 是一個檔案，而一個檔案就是一份明文祕密。** `internal/tokenstore` 把檔案這一段處理得很仔細，而仔細處理檔案有一個天花板，再仔細也抬不高。任何用你的身分在跑的東西都讀得到一個 `0600` 檔案。一個備份代理，還有一個會把工作目錄一起附上的 crash reporter，兩個都碰得到它，都不需要提權。

正式環境該用作業系統的 keychain，macOS Keychain 或 Windows Credential Manager 或 Linux Secret Service，這個 package 自己的 doc comment 就把那個寫成更強的答案。keychain 後端還在計畫中。今天出貨的，是為了一個「在三種作業系統上什麼都不裝就跑得一模一樣」的 demo 所做的、有記錄在案的取捨。

**從來沒有任何自動化的東西跟 Google 講過話。** `internal/provider` 確實把 endpoint 都接好了，README 也帶你一步步跑它，而每次 commit 都會綠的那套測試，不會連線到任何外部 provider，§3 花了一整頁辯護的就是這件事。真 provider 那條路徑靠手動跑，不然就是沒跑。一支用環境變數開關、opt-in 的整合測試可以補上這個缺口；還沒有人寫。而把一套 hermetic 測試當成「關於一台線上 provider」的證據，往哪個方向推論都會錯。

三樣都是一個 MVP 的邊緣，這個 MVP 把力氣花在把請求綁定和驗證那幾個 footgun 做得具體、做得可測。一份安全性程式碼停在哪裡，本來就是讀懂它的一部分。

這幾章裡有哪個名詞你當時滑過去了，詞彙表都有一行的條目，連同它存在要擋的那個攻擊。

**→ [詞彙表](./glossary.md)**

---

<!-- nav -->
[English](../en/03-architecture.md) · **繁體中文**
[« 上一章：02-footguns](./02-footguns.md) · [index](../README.md) · [下一章：glossary »](./glossary.md)
