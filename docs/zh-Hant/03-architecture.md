<!-- nav -->
[English](../en/03-architecture.md) · **繁體中文**
[« 上一章：02-footguns](./02-footguns.md) · [index](../README.md) · [下一章：glossary »](./glossary.md)

# 第 3 章：程式碼是怎麼擺的

第 2 章講的那些檢查，其實全部塞進同一個函式也寫得出來：產生隨機值、組出 authorization URL、接住 callback、比對、用 code 換 token、驗證、把 token 存起來。一個檔案三百行，整套測試照樣全部通過。

問題出在半年後。你回頭打開這個檔案，只想確認一件事：nonce 還有在比對嗎？要回答它，你只能把整個函式從頭讀一遍，沒有更小的單位可以查。你要找的那個比對，只是換 token 流程中間的一個 `if`；如果三月某次重構把它刪掉了，畫面上看不出任何差別。第 2 章的九個漏洞都有同一個特性：檢查在哪裡缺席，就在哪裡隱形，而能抓到這種刪除的測試，往往就是沒人想到要寫的那一支。

所以這份程式碼改用另一種切法：一個安全決策一個 package，每個 package 旁邊放自己的測試檔，再用一個引擎按固定順序呼叫它們。`internal/pkce` 連 import 和 doc comment 算進去也只有 27 行，還是獨立成一個 package，因為一道防禦要有自己明確的位置，別人才找得到、也才查得了它。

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

清單裡沒有產品的伺服器，也沒有使用者資料庫、session 層或 web 框架。這裡放的是 OAuth 定義下的 client：負責發起整趟 flow、並處理回傳內容的那個應用程式。

---

## 1. 零件，一個一個看

### `cmd/oauthclient`，接線的地方

它的 package comment 用一句話交代了執行時的樣貌：「對內建的 mock provider 跑一次 authorization-code + PKCE 的 OIDC flow（預設），或用 `-mode m2m` 改跑 Client Credentials 的機器對機器 flow，每一步都印出來，敏感值都先遮罩」。

預設模式會先啟動這台 mock provider，對著它建立 `coreos/go-oidc` 的 verifier，在 `127.0.0.1:0` 開一個 callback 監聽（port 交給作業系統挑一個空的），把瀏覽器導向 authorization URL，最後把回來的請求交給 flow 引擎。`-mode m2m` 則幾乎跳過上面全部：沒有監聽、沒有瀏覽器、沒有使用者，流程結束時也沒有 `id_token`。

`main.go` 裡有兩個寫法，離開這個 demo 也值得帶走。

第一個是敏感值在印到終端機之前都先遮罩。`mask()` 只保留前四個和後四個字元，長度八個字元以下的值則直接回傳 `********`，不留任何線索。這讓 demo 可以完整印出一次真實 flow 的每一步，而 terminal 的 scrollback 和螢幕錄影裡都不會留下一份還能使用的 token。

第二個是 callback handler 永遠不會阻塞。它在 `select` 裡往容量為 1 的 buffered channel 送資料，並帶一個 `default` 分支，所以意外冒出的第二次 callback（例如使用者按了重新整理，或某個連結預覽 bot 抓了這個 URL）會直接被丟棄，不會讓一條 goroutine 卡在那裡直到 process 結束。

有一個關於進入點的慣例在這裡被打破了，直接說明比繞著寫更省事。`main.go` 確實做了一個安全決策：`provider.Verifier(&oidc.Config{ClientID: clientID})` 把這個 client 願意接受的 audience 固定下來。這個決策放在組裝層而不是引擎裡，是為了讓測試能注入自己的 verifier；第 2 章已經從防禦的角度分析過這筆取捨。

另一方面，這一層完全沒有測試檔：`go test ./...` 對 `cmd/oauthclient` 印出的是 `no test files`，測試套件實際覆蓋的程式碼全部在 `internal/` 底下。

### `internal/oauth`，引擎

整個 package 151 行、五個型別，其中三個負責承載一次登入的狀態。設計的重點大半就在這三個型別怎麼分工。

`Flow` 存放不會變動的部分：client id、選填的 secret、兩個 endpoint 的 URL、redirect URI、scope，以及你預期的 issuer。建立一次之後，每次登入都重複使用同一個。

再來是每次登入都不一樣的部分：

```go
// Request is the per-flow state we must remember between Start and Finish.
type Request struct {
	State       string
	Nonce       string
	Verifier    string
	AuthCodeURL string
}
```

四個欄位，其中三個是專為單次登入產生的機密值。每個真實的 client 走到重新導向這一步，都得回答同一個問題：我要存哪些東西、存在哪裡，瀏覽器回來時才拿得回來？這個 struct 就是那個問題的答案。

弄丟 `State`，callback 回來就沒有東西可以比對；弄丟 `Verifier`，換 token 的步驟就走不完。存放方式可以是簽章過的短效 cookie，也可以是伺服器端的短期紀錄，引擎不替你選。但它把這四個值一一列成具名欄位，你就不可能在不知不覺中跳過「要存哪裡」這個問題。

`Result` 負責收尾：內容是各個 token 加上 `Subject`，而這個 subject 是從驗證過的 `id_token` 讀出來的，不採用 callback 帶回來的任何值。

三個 exported 方法對應的就是第 1 章描述的 flow。`Start` 向 `internal/state` 要一組新的 `state` 和 `nonce`，向 `internal/pkce` 要一組 S256 的 pair，再交給 `x/oauth2` 把 authorization URL 組出來。

`Finish` 執行七個步驟，順序經過兩層考量。不用網路的本機檢查排在網路來回之前，所以偽造的 callback 被擋下時，authorization code 都還沒被用掉；nonce 比對則排在簽章驗證之後，因為簽章驗過之前，那個 claim 只是攻擊者說了算的一串字。`Refresh` 會採用 provider 回傳的新 refresh token，`RefreshResult` 的 doc comment 用大寫的 MUST 寫明呼叫端的義務：必須把新 token 持久化，並丟棄剛剛送出去的舊 token。

這七個步驟每一步都只有一行，把實際工作轉交給其他 package，所以 `Finish` 的本體讀起來像一張檢查清單，不像一段演算法。

### 各個防禦 package

剩下的七個 package 都小到可以一眼看完，而且刻意讓 import 它們的地方越少越好。唯一同時用到其中三個的是 `internal/oauth`；再往下，依賴圖幾乎是平的：`oidcverify` import 了 `state`，除此之外防禦 package 彼此互不 import。這種平坦正是切割的目的。一個 package 只知道一個決策，就不可能順手改壞第二個決策。

隨機值和比對都放在 `internal/state`，全部 29 行。`NewRandomString` 從 `crypto/rand` 取 32 個 byte 做 base64url 編碼，得到一個 43 字元、帶 256 bit 熵的字串；`state` 和 `nonce` 的需求完全相同，所以共用這個函式。`ConstantTimeEqual` 包了一層 `crypto/subtle`，它的 doc comment 沒有誇大效果，老實寫明長度不同時會提前回傳，所以「兩個值的長度」這項資訊並沒有被保護。

PKCE 獨立成一個 package，理由跟行數無關。`New()` 回傳的 `Pair` 裡，`Method` 是寫死的 `"S256"`；package doc 唯一提到 `plain` 的地方，是說明這個 package 刻意不提供這個方法。exported 介面也和這句話一致：沒有參數、沒有選項、沒有第二個建構函式能產生弱的變體，所以第 2 章 footgun 3 講的降級，在這裡找不到任何施力點。

`coreos/go-oidc` 不做的那兩項檢查，就是 `internal/oidcverify` 的全部內容：39 行、兩個函式。兩個函式合計會回傳五種錯誤字串，這些字串本身就是規格：`nonce missing: cannot confirm replay protection`、`nonce mismatch: possible id_token replay`、`issuer not configured: cannot verify callback iss`、`iss missing from callback: cannot defend against mix-up`、`iss mismatch: possible mix-up attack`。兩個函式的比對都經過 `state.ConstantTimeEqual`，常數時間比對這個性質只需要在一個地方保證，不必每個呼叫點各寫一次。

檔案系統相關的操作全部隔離在 `internal/tokenstore`。`Save` 先在目標目錄寫一個暫存檔，明確 chmod 成 `0600`（避免 umask 改變結果），再 rename 到定位。這樣即使原路徑上已經有一個權限較鬆的舊檔，最後的權限仍然是 `0600`；process 中途掛掉，也不會留下寫到一半的 token 檔。

`Save` 還呼叫了兩次 `Sync`：rename 之前對暫存檔一次，rename 之後對所在目錄一次，讓這筆寫入連斷電都撐得過。目錄那一次在 Windows 上只能做到 best-effort，因為 Windows 無法對目錄 handle 做 flush。讀取方向的把關則是一行權限運算，`if perm := fi.Mode().Perm(); perm&0o077 != 0`，回傳的錯誤會寫明實際看到的權限模式。

有一個 package 的防禦手段是「少一個欄位」。`clientcreds.Result` 只有 `AccessToken`、`TokenType`、`Expiry` 三個欄位；這個欄位的缺席能擋掉什麼事故，第 2 章已經完整講過。從結構上看，有意思的是這個保證沒有任何執行期成本：沒有程式在跑、沒有設定可以配錯，唯一會失去保證的方式，是有人把欄位加回去。所以有一支測試用 reflection 掃過整個 struct，一旦多出欄位就失敗。

對接真實環境的設定是 `internal/provider` 唯一的工作。三個常數寫死 Google 的 issuer、authorization endpoint 和 token endpoint；client id 和 secret 只從 `GOOGLE_OAUTH_CLIENT_ID` 和 `GOOGLE_OAUTH_CLIENT_SECRET` 這兩個環境變數讀取，沒有其他來源。兩者只要缺一個，函式就回傳錯誤，不會交出一個設定不完整、之後會發出未帶認證請求的 `Flow`。

最後是 `internal/redirect`：26 行的精確比對 allowlist，測試涵蓋六種只差一點點的變形，但整個 repo 沒有任何非測試檔 import 它。這件事代表什麼，§4 會交代。

### `internal/mockidp`，線的另一端

它扮演的是 Authorization Server。有了它，`go run ./cmd/oauthclient` 和 `go test ./...` 在一台沒有帳號、沒有憑證、也沒有網路的機器上都能執行。

`Handler()` 註冊四條路由：`/.well-known/openid-configuration`、`/jwks`、`/authorize`、`/token`。背後有一組每個 process 啟動時新產生的 2048 bit RSA 金鑰、用 `go-jose` 簽出來的真 JWT、在 token endpoint 拿 `/authorize` 當時收到的 challenge 強制檢查的 PKCE，還有每用一次就輪替一次的 refresh token。

公開 JWKS 是讓其他部分不摻假的關鍵。面對這台 mock provider 的 verifier，跟面對 Google 時執行的是同一份 `coreos/go-oidc` 程式碼：一樣透過 HTTP 抓金鑰，一樣驗證一個它之前沒看過的簽章。

依賴關係照 import 的實際狀況畫出來，整張圖如下：

```mermaid
flowchart TD
  cmd["cmd/oauthclient<br/>進入點 · 接線 · demo"]

  subgraph engine["internal/oauth：flow 引擎"]
    oauth["Start / Finish / Refresh"]
  end

  subgraph handwritten["這個 repo 自己寫的"]
    state["internal/state<br/>隨機值 + 常數時間比對"]
    pkce["internal/pkce<br/>只有 S256 的 pair"]
    oidcverify["internal/oidcverify<br/>nonce + callback iss"]
    tokenstore["internal/tokenstore<br/>原子寫入的 0600 檔案"]
    redirect["internal/redirect<br/>精確比對 allowlist"]
  end

  subgraph delegated["委派給持續維護的函式庫"]
    gooidc["coreos/go-oidc<br/>JWT 簽章 · aud · iss · exp · JWKS"]
    xoauth["golang.org/x/oauth2<br/>code 交換 · PKCE 編碼 · refresh"]
  end

  clientcreds["internal/clientcreds<br/>M2M grant，沒有 id_token"]
  provider["internal/provider<br/>真實 provider 設定 · 環境變數憑證"]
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

圖底部那條虛線是刻意畫成虛線的。圖上其餘每一條邊，都對應一行你可以 grep 到的 import。

---

## 2. 哪些自己寫，哪些借來

`id_token` 的簽章檢查只是一次函式庫呼叫；緊鄰著它的那兩個比對，卻是獨立成 package 的 39 行手寫程式碼。劃分兩者的規則短到可以背起來：

> 密碼學，還有標準化、不依賴上下文的 claim 檢查，交給函式庫。只有當比對需要用到「你自己的 client 產生、別人手上沒有」的值時，才自己寫。

### 為什麼簽章檢查不寫在這裡

驗證簽章聽起來是一件事，但第 2 章數過，光是這一件事裡就有五個引入漏洞的機會：JWKS 快取、金鑰輪替、演算法 allowlist、`kid` 的挑選、常數時間比對。其中演算法一處理錯，失敗會以「登入成功」的形式呈現，這是安全檢查能給出的錯誤回報裡最糟糕的一種。

所以 `Flow.Finish` 只呼叫 `verifier.Verify(ctx, rawID)`，出來什麼錯誤就原封不動往外丟。簽章、`aud`、`iss`、`exp` 的檢查全部集中在這一個分支。

借用函式庫有代價，這個 repo 裡看得到其中三項。第一，依賴替你的工具鏈設了下限：`go.mod` 寫 `go 1.25.0`、README 的需求列出 Go 1.25+，原因都是 `coreos/go-oidc/v3`。第二，啟動時要多花一次網路來回，而且發生在任何使用者出現之前，因為 `oidc.NewProvider(ctx, base)` 要抓 discovery document。第三，函式庫決定不做的事，你也一併繼承下來；下一節那些檢查，當初就是這樣長出來的。

### 為什麼 `nonce` 檢查寫在這裡

判斷 token 是不是真的，函式庫需要的資訊它都有。它拿不到的，是讓這個 token 屬於你的那個值：你的 client 在瀏覽器離開之前、為了這一次登入產生的 `nonce`。這個值從頭到尾沒離開過你的 process，任何函式庫都無從比對，所以 `oidc.IDToken` 把這個 claim 以欄位的形式交給你，讓你自己檢查。

同樣的模式還出現三次。callback 的 `iss` 比對需要知道你原本打算跟哪一台 Authorization Server 對話，這是只存在於你的設定裡的事實。`state` 需要一個你在重新導向之前產生並存起來的值。至於 token 要寫到磁碟的哪個位置，更不是任何 OAuth 函式庫有立場替你決定的事。

PKCE 的切法不太一樣，卻最能說明這條界線。編碼由 `x/oauth2` 負責，S256 的雜湊也包含在內，而它同樣樂意幫你編出 `plain`。手寫的部分只有一個決定：不提供 `plain`。落實出來就是一個只 export 單一建構函式的 package。這種降級最終只有 Authorization Server 擋得住，而這個 package 就是 client 這一側能做的全部。函式庫提供機制；你的 client 有哪些設定可以被外部說動，由你自己把關。

### 這樣切的代價

手寫的檢查可以被刪掉，而且刪掉時不會有任何聲音，這個特性就是它們一開始會變成 footgun 的原因。把 `oidcverify.CheckNonce` 從 `Finish` 拿掉，demo 照樣跑得起來，編譯器不會抱怨，只有那些專門為此而寫的測試會轉紅。自己擁有一項檢查就得付這筆帳，第 2 章那些模擬攻擊的測試就是付款的方式。

這樣切還有另一個代價：「這次登入為什麼失敗」的答案被分散到兩個 codebase。一次拒絕可能來自 `internal/oidcverify` 裡的某一行，你十秒鐘就能讀完；也可能來自依賴套件深處的 JWKS 快取，而錯誤訊息是你唯一的判斷線索。升級依賴也可能改變行為，改到的還是這個 repo 裡沒有人寫過的程式碼。不過，跟一個寫完就再也沒人看過的手刻 JWT verifier 相比，這仍然是比較划算的選擇；只是划算歸划算，代價還是存在。

按照 `Finish` 實際的執行順序把這條界線攤開，長這樣：

```mermaid
flowchart TB
  subgraph here["這個 repo 自己做"]
    direction TB
    h1["Start：state.NewRandomString ×2<br/>state 和 nonce，各 32 bytes"]
    h2["Start：pkce.New<br/>S256 pair，沒有 plain 可選"]
    h3["Finish 第 1 步：callback 有帶 error 嗎？"]
    h4["Finish 第 2 步：state.ConstantTimeEqual"]
    h5["Finish 第 3 步：oidcverify.CheckIssuer<br/>callback 的 iss，RFC 9207"]
    h6["Finish 第 5 步：有 id_token 嗎？"]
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

一次登入會跨越這條界線六次，而每次跨越的先後順序都掌握在 client 手上。

---

## 3. 設計決策，以及它們的代價

### mock provider 讓每一支測試都不碰網路

`internal/mockidp` 存在的目的，是讓測試套件永遠不必碰別人營運的服務。如果改把測試指向 `accounts.google.com`，你會同時得到四個問題：執行時間從毫秒級變成秒級；憑證得放進 CI；你管不到的 provider 哪天不穩，你的測試跟著失敗；一次綠燈同時反映 Google 的可用性和你自己的正確性，兩者無法區分。

換成一個只回傳寫死字串的 stub，這四個問題其實一個也沒真正解決，因為被測的東西會變成「stub 想像中的 `coreos/go-oidc`」，而不是函式庫本身。要有貼近真實的擬真程度，就得真的做簽章。

`TestEndToEnd_happyPath` 走過一次真的 authorization request 和一次真的 code 交換，最後的驗證透過 HTTP 從 mock 的 JWKS 抓金鑰。`TestAttack_wrongAudienceRejected` 則用 provider export 的 `SignIDToken` 簽出一份簽章正確、但 audience 是 `"a-different-client"` 的 token，確認 verifier 會把它擋下來。

在把這裡的綠燈當成證據之前，這份擬真程度有三個限制要先知道。

第一，mock 驗 PKCE 靠的是呼叫 `pkce.ChallengeFromVerifier`；client 掛上 challenge 走的是 `oauth2.S256ChallengeOption`。兩個不同的呼叫點，底層是 `x/oauth2` 的同一段推導，所以兩邊不可能算出不同結果。真正把它對齊到「真實 provider 會算出的值」的是 `TestChallengeMatchesRFC7636Vector`：它拿 RFC 7636 附錄 B 的官方測試向量當基準，而不是拿 client 自己的行為當基準。

第二，mock 的 `/authorize` 對請求帶來的 `redirect_uri` 照單全收，直接導過去，不做任何比對。Google 會拒絕沒有在主控台註冊過的 `redirect_uri`，mock 完全沒有這道比對，這會影響你怎麼解讀 §4 的第一項。

第三，整個 mock 沒有登入頁面。它直接帶著 code 導回來，所以 flow 裡面向使用者的那一半（包括同意畫面）沒有被任何測試走過。

### 每個方向都 fail closed

必要的東西缺了、或看起來不對勁，程式就停下來。`provider.Google` 在環境變數沒設定時回傳錯誤，而不是建出一個之後會發出未認證請求的 flow。`oidcverify` 把 `nonce` 缺席和 `iss` 缺席都視為失敗，理由是：一項沒有執行到的保護，不能算通過了的保護。

`tokenstore.Load` 遇到權限鬆到其他使用者也讀得到的 token 檔就直接拒絕，而不是照讀然後祈禱沒事。`Finish` 裡任何一項驗證失敗都會回傳錯誤，沒有任何分支會跳過錯誤繼續執行。

反過來的行為，就是這四道防線要排除的：某項該執行的檢查悄悄沒有執行，client 卻照樣讓人登入成功。第 2 章整章講的都是這一種結局。

fail closed 的帳單會在整合當天寄到。沒有實作 RFC 9207 的 provider 不會在 callback 帶 `iss`，這個 client 就會直接停住，負責整合的工程師得去查原因。這筆交換的內容是：用 staging 環境裡一次大聲的失敗，換掉正式環境裡一個安靜的洞；那個洞平常沒有人會發現，直到有人拿它發動攻擊。

---

## 4. 做完的工作停在哪裡

第 0 章承諾過：已經寫好、但還沒接進實際 flow 的防禦，會直接點名，不會默默算進已完成的防禦裡。這個 repo 有三個地方，乍看之下比實際狀況強：

| 讀起來像 | 實際上 |
|---|---|
| client 有強制執行 `redirect_uri` allowlist | `internal/redirect` 寫好了、也有 unit test，但沒有任何非測試檔 import 它 |
| token 存放得很安全 | 磁碟上一個明文的 `0600` 檔案；OS keychain 還在規劃中 |
| Google 整合有測試涵蓋 | 測試套件從不連 Google；那條路徑只靠手動執行 |

**redirect allowlist 沒有接到任何地方。** `internal/oauth` 沒有呼叫它，`flow.go` 開頭的 package doc 就是這樣寫的，§1 那張圖的虛線也是為此而畫。demo 用的是固定的 loopback `redirect_uri`，實際的把關交給 Authorization Server 對註冊 URI 的比對。

對 Google 來說，那道比對真的存在；對內建的 mock provider 則沒有任何依靠，因為 `mockidp` 收到什麼 `redirect_uri` 就導去哪裡。也就是說，跑一次 demo，全程沒有任何元件在檢查重新導向的目的地。README 防禦表裡「open redirect」那一列，應該讀成一個可以隨時接上的元件，而不是一道目前有在運作的防線。

**存放在磁碟上的 token 是一個檔案，而檔案就是一份明文機密。** `internal/tokenstore` 把檔案處理這一段做得很仔細，但再仔細也有天花板：任何以你的使用者身分執行的程式，都讀得到 `0600` 的檔案。備份程式讀得到；會把工作目錄一起附上的 crash reporter 也讀得到，而且兩者都不需要提權。

正式環境應該用作業系統的 keychain：macOS 的 Keychain、Windows 的 Credential Manager，或 Linux 的 Secret Service。這個 package 自己的 doc comment 也把 keychain 列為更強的做法，只是 keychain 後端還在規劃中。今天出貨的版本是一筆記錄在案的取捨：demo 必須在三種作業系統上、不安裝任何東西，就跑出一致的結果。

**沒有任何自動化流程實際連過 Google。** `internal/provider` 確實把 endpoint 都設定好了，README 也一步步教你對著真實環境執行；但每次 commit 都轉綠的那套測試，從來不連任何外部 provider，§3 花了一整節辯護的就是這個性質。

真實 provider 這條路徑，只在有人手動執行時才會被走到。加一支用環境變數開關的 opt-in 整合測試可以補上這個缺口，只是目前還沒有人寫。在那之前，把 hermetic 測試的結果當成「真實 provider 上也會如此」的證據，不管往哪個方向推論都是錯的。

這三個都是 MVP 的邊界；這個 MVP 把力氣集中在把請求綁定與驗證相關的 footgun 做成具體、可測試的東西。讀一份安全性程式碼，知道它停在哪裡，本來就是讀懂它的一部分。

前面幾章若有哪個術語講得太快，詞彙表裡都有一行式的條目，並附上它存在要擋的那個攻擊。

**→ [詞彙表](./glossary.md)**

---

<!-- nav -->
[English](../en/03-architecture.md) · **繁體中文**
[« 上一章：02-footguns](./02-footguns.md) · [index](../README.md) · [下一章：glossary »](./glossary.md)
