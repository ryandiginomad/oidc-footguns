<!-- nav -->
[English](../en/02-footguns.md) · **繁體中文**
[« 上一章：01-concepts](./01-concepts.md) · [index](../README.md) · [下一章：03-architecture »](./03-architecture.md)

# 第 2 章：各種 footgun，以及它們是怎麼被防住的

九個，一個接一個。每一個都是那種編得過、跑得動、review 也挑不出毛病的程式碼，而它已經壞了。

底下每一個都有一支測試回答它：拿真的攻擊去打出貨版程式碼，然後要求它拒絕。這批 adversarial 測試分在三個檔案裡。`internal/oauth/attack_test.go` 收了七支，全部瞄準 flow 引擎；剩下的在 `internal/oauth/refresh_attack_test.go` 和 `internal/clientcreds/attack_test.go`。unit test 就擺在它負責的那個 package 旁邊。`go test ./...` 把全部跑一次，對手是 `internal/mockidp` 這台 mock provider，它用一把真的 RSA 金鑰簽 token。下面說某個偽造「被拒絕了」的時候，動手拒絕它的是一次貨真價實的簽章驗證，金鑰現查自一份活的 JWKS。

| Footgun | 證明它的測試 |
|---|---|
| [1. Callback 上的 CSRF](#footgun-1callback-上的-csrf) | `TestAttack_stateMismatchRejected` |
| [2. id_token 重放](#footgun-2id_token-重放) | `TestAttack_replayedNonceRejected` |
| [3. PKCE 降級](#footgun-3pkce-降級) | `TestAttack_wrongPKCEVerifierRejected` |
| [4. Mix-up 攻擊](#footgun-4mix-up-攻擊) | `TestAttack_issMismatchRejected` |
| [5. id_token 偽造](#footgun-5id_token-偽造) | `TestAttack_forgedSignatureRejected` |
| [6. 躺在磁碟上的 token](#footgun-6躺在磁碟上的-token) | `TestSave_overwritesPreexistingLoosePermsTo0600` |
| [7. Open redirect](#footgun-7open-redirect) | `TestAllowlist_exactMatchOnly` |
| [8. 把 M2M token 當成使用者登入](#footgun-8把-m2m-token-當成使用者登入) | `TestResult_hasNoUserIdentity` |
| [9. 重用被輪替掉的 refresh token](#footgun-9重用被輪替掉的-refresh-token) | `TestAttack_staleRefreshRejected` |

---

## Footgun 1：Callback 上的 CSRF

先看你第一次會寫出來的那個 callback handler。

```go
func callback(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	tok, err := conf.Exchange(r.Context(), code)
	if err != nil {
		http.Error(w, "exchange failed", http.StatusBadRequest)
		return
	}
	startSession(w, tok)
}
```

第 0 章已經帶攻擊者走過這個 handler，他手上那張 code 來自他自己的帳號，所以這裡從後面一步接下去。你現在登入的是他的帳號。這件事很難在腦袋裡擺穩，因為你什麼都沒被拿走。從這一秒起，你產出的每一樣東西都歸檔到一個他想登入就登入得進去的地方，而把你送到那裡的那次登入，一路順利。

這個 handler 少了什麼，那個少掉的東西本來又該從哪來？`golang.org/x/oauth2` 的 `conf.AuthCodeURL(state)` 收一個 `state` 參數，所以很多 client 確實生了，也確實送出去了。函式庫把它掛上重導向網址，接著就當這個值從來沒有存在過。`Exchange` 沒有 `state` 參數，沒有哪個變體收得下它，也沒有任何管道知道曾經有過一次 callback。你生出來的那個值要不要拿去比對，是你自己得寫的一行，不然就是根本不存在的一行。

產生方式、常數時間比對、doc comment 裡那條長度的但書，`internal/state` 的這幾件事第 1 章都拆過了。沒講的是這個比對站在哪一格。`Flow.Finish` 把它排在第二順位，前面只有「把 authorization error 攤開來」這一步，後面才輪到 `CheckIssuer` 和 `Exchange`。輪到它的時候，那張 code 一次都還沒被碰過。偽造的 callback 就死在那裡，手上握著一張沒兌換的 code。

`TestAttack_stateMismatchRejected`（`internal/oauth/attack_test.go:37`）驅動一次真的 `/authorize`，接住回來的 callback，把 `cb.State` 蓋成 `"tampered-state"`，然後要求 `Finish` 交出一個錯誤。它下面墊著 `TestConstantTimeEqual`（`internal/state/state_test.go:25`），把比較器釘在「其中一邊剛好是另一邊的前綴」那種輸入上。

---

## Footgun 2：id_token 重放

簽章講的是過去。它說：這份 payload 是 Authorization Server 鑄出來的，而且從那之後沒有人動過一個 byte。這句話它會一直講下去，句句屬實，直到這份 token 的效期走完。

底下這段程式碼把它當成在講現在：

```go
idt, err := verifier.Verify(ctx, rawIDToken)
if err != nil {
	return err
}
return startSession(idt.Subject) // 驗過了，所以就是登入了
```

兩行驗證，一個 session。網路上找得到的 OIDC 範例大半是這個形狀，而它少了一行。

發一份合法的 `id_token` 給攻擊者。來源不缺：一份把 request body 記下來的存取日誌、客服工程師隨手附在工單上的 `.har`、一份 crash dump、一個權限伸得比誰稽核過的都遠的瀏覽器擴充套件。他把它當成一次全新的登入，送進你的 client。簽章驗得過，因為伺服器真的簽了它。`iss` 對得上你信任的那個 issuer。`aud` 上寫的正是你的 `client_id`，畢竟這份 token 本來就是為你鑄的。只要他在一小時內動手，`exp` 也還開著。你做的每一項檢查都回報成功，而這份 token 是重放的。

這樣一份 token 能從哪裡送進來？任何一個會收下「不是你自己的 back channel 抓回來的」`id_token` 的入口。手機端把一份 `id_token` 貼給你的後端來開 session；hybrid flow 讓 `id_token` 走瀏覽器回來；SSO bridge 收合作夥伴遞過來的 token。單走 authorization code 會把暴露面收窄，因為 token 走的是攻擊者寫不進去的那條通道。義務則沒有跟著消失：既然你送了 `nonce`，你就得檢查它。

`Flow.Start` 生這個 nonce，用的是跟 `state` 同一個 256 bit 來源，再透過 `oidc.Nonce` 串進請求。`Flow.Finish` 呼叫 `oidcverify.CheckNonce(req.Nonce, idt.Nonce)` 的時機一定在 `verifier.Verify` 回來之後，絕不更早，因為簽章確認以前，那個 claim 只是攻擊者挑的一串字。`CheckNonce` 對任一邊的空值都拒絕，理由寫成 `nonce missing: cannot confirm replay protection`。缺席在這裡判失敗，沒有被算成一致。

一份貨真價實、剛剛鑄出來、簽章正確、收件人也確實寫著你的 token，只要它的 nonce 屬於另一次請求，照樣會被退。這件事有一支測試按著：`internal/oauth/attack_test.go:84` 的 `TestAttack_replayedNonceRejected` 把 flow 跑到 callback，再把 `req.Nonce` 換成 `"a-different-nonce-than-the-token-carries"`。光是綁錯對象，flow 就停了。空值那一半歸 `TestCheckNonce` 管，在 `internal/oidcverify/oidcverify_test.go:5`。

---

## Footgun 3：PKCE 降級

RFC 7636 給了兩種算 PKCE challenge 的方法，其中一種根本算不上 challenge。`S256` 送的是 `BASE64URL(SHA256(verifier))`。`plain` 送的是 verifier 本身，不做雜湊，只是換了個欄位名。它當年寫進規格，是為了 2015 年那些算不動 SHA-256 的裝置。

把它請回來的那段程式碼很少是誰在魯莽行事。多半是一塊相容性補丁：

```go
// 讓 2019 年那批 mobile build 還能動
method := "S256"
if !clientSupportsS256(userAgent) {
	method = "plain"
}
u := authURL(clientID, redirectURI, challengeFor(verifier, method), method)
```

攻擊者不必等這個分支被觸發。方法他自己挑就行，前提是他改得到那個正在送出去的 authorization request，而前端通道能站的位置不少：同一台裝置上搶註冊了你自訂 URL scheme 的另一個 app、別人編出來的 in-app 瀏覽器、公司 IT 要使用者裝上去的代理伺服器。

於是他改兩個欄位。`code_challenge_method` 變成 `plain`，`code_challenge` 換成他自己挑的值，叫它 `X`。使用者接著在真的 provider 上真的登入、真的按下同意。伺服器把 `X` 跟它即將發出的那張 code 存在一起，因為送到它面前的 challenge 就是它會留下的那一個。code 從他本來就在讀的那條通道回來，他收下。

現在他拿這張 code、你那個公開的 `client_id`，加上 `code_verifier=X`，往 token endpoint 送。`plain` 的規則是拿收到的 verifier 去比存下來那個 challenge，伺服器看到 `X` 等於 `X`，token 就交出去了。你的 app 晚一步拿同一張 code 去兌換，得到的回覆是這張已經用掉了。使用者那邊看到的，是一次沒有理由的登入失敗。

```mermaid
sequenceDiagram
  autonumber
  participant Y as 你的 app
  participant M as 攻擊者<br/>（站在前端通道上）
  participant AS as Authorization Server

  Y->>M: /authorize（method=S256，<br/>code_challenge=S256(v)）
  Note over M: 兩個欄位都改掉：<br/>method=plain、code_challenge=X
  M->>AS: /authorize（method=plain、code_challenge=X）
  AS-->>M: 帶著 code 導回來
  Note over M: 把 code 留下。<br/>X 是他挑的，verifier 等於在他手上
  M->>AS: POST /token（code、client_id、<br/>code_verifier=X）
  Note over AS: plain：verifier 等於存下的 challenge 嗎？<br/>X == X，是的
  AS-->>M: access_token + id_token
  Y->>AS: POST /token（code、code_verifier=v）
  AS-->>Y: 拒絕：這張 code 已經用掉了
```

`internal/pkce` 把它構得到的那一段處理掉了。`New()` 回傳的 `Pair`，`Method` 是字面值 `"S256"`，而整個 package 裡沒有任何參數、選項或第二個建構函式生得出別的東西。雜湊本身交給 `oauth2.GenerateVerifier` 和 `oauth2.S256ChallengeFromVerifier`。`Flow.Start` 用 `oauth2.S256ChallengeOption(p.Verifier)` 掛上 challenge，`Flow.Finish` 用 `oauth2.VerifierOption(req.Verifier)` 把原始 verifier 送回去。

這樣買到了什麼，得講清楚，因為上面那張圖拿去打一個只做 S256 的 client，一樣打得穿。強制執行這件事發生在 Authorization Server 那一端，而通往降級的路有兩條。規格替你關掉的是其中一條。

OAuth 2.0 的 security best current practice，也就是 RFC 9700，把兩邊的義務分得很開。Client **SHOULD** 用 S256，那份文件說它是唯一不會暴露 verifier 的方法。Server **MUST** 支援 PKCE，而且 **MUST** 拿收到的 verifier 去對它發 code 當下記下的 challenge 與 method。第二條要求殺掉的是比較便宜的那個攻擊：某人手上有你的 code 和你的 S256 challenge，就把那個 challenge 原樣當成 `code_verifier` 送回去，賭伺服器會直接拿兩個字串比對，而不是先算一次雜湊。上面那張圖它管不到，因為在那條路上，被記下來的 method 真的就是 `plain`，請求在抵達之前就被改寫過了。

RFC 9700 和 OAuth 2.1 的草案都沒有直接禁掉 `plain`；草案裡那些算不動 SHA-256 的 client 仍然可以用，由 server 自己選擇是否開放。所以把它從你這一側刪掉，刪掉的是你真正管得到的兩樣東西：一個不必攻擊者出手就把降級遞給他的分支，還有某人凌晨三點為了讓一個壞掉的 client 重新能動而扳下去的那個設定開關。

method 字串只是第一關。`TestNewPair_challengeIsS256OfVerifier`（`internal/pkce/pkce_test.go:8`）看完它，再去看真正分辨這兩種方法的那件事：斷言 challenge 不等於 verifier。拿 RFC 7636 附錄 B 的官方向量把推導釘死，好讓一個有算、但悄悄算錯的雜湊也躲不掉，這件事交給 `TestChallengeMatchesRFC7636Vector`（`internal/pkce/pkce_test.go:38`）。到了 flow 這一層，一趟已經走到正當 callback 的 flow，只要 `req.Verifier` 換成對不上先前那個 challenge 的字串，兌換就失敗（`TestAttack_wrongPKCEVerifierRejected`，`internal/oauth/attack_test.go:117`）。

---

## Footgun 4：Mix-up 攻擊

前面每一個 footgun，落點都是一個只跟一台 Authorization Server 講話的 client。這一個要兩台，而第二台比聽起來好弄。

你的登入頁面上有「使用 Google 登入」，也有「使用貴公司的 IdP 登入」，而後面那個選項是自助的：企業客戶自己註冊 issuer、自己的 endpoint、自己的 metadata 網址。攻擊者以客戶身分申請一個。他現在是你的 client 信任的 issuer 之一，什麼都沒攻破，而這就是全部的前置條件。

接下來看線是怎麼接錯的。

先讓受害者對著他的租戶啟動一次登入，一條連結就夠。你的 client 每一步都做對了。它生 `state`、生 `nonce`、生一組 PKCE，記下這趟 flow 屬於他的 issuer，再把瀏覽器導去他的 `/authorize`。那個 endpoint 歸他管，所以他沒有給登入頁面，而是回了一個自己的重導向，把瀏覽器送往 Google 真正的 `/authorize`，帶著你的 Google `client_id` 和你註冊過的 `redirect_uri`。受害者的 Google session 還活著，幾個月前也同意過你的 app，所以畫面上什麼都不會出現。Google 為受害者發了一張 code，把瀏覽器送去你的 callback。

callback 這下握著一張來自 Google 的 code，而它無從得知。參數就 `code` 和 `state` 兩個，`state` 對得上，本來就該對得上，因為這確實是你的 app 在這個瀏覽器裡啟動的那趟 flow。前面三節的防禦全部完好，只是沒有一個在回答這個問題。於是你的 client 去查它唯一有的那筆記錄，記錄說這趟 flow 屬於他的 issuer，Google 的 code 就這樣 POST 去了他的 token endpoint。

他自己拿去 Google 兌換，受害者的 token 落在他手上。你的 app 連同 code 一起送過去的 client 憑證，本來就是註冊在他那裡的，所以那部分不痛不癢，除非你的 client 在多家 provider 之間共用同一組 secret，而那是你順手該去翻一下的近路。

```mermaid
sequenceDiagram
  autonumber
  participant U as 使用者（瀏覽器）
  participant C as 你的 client<br/>（Google + 租戶 IdP）
  participant E as Evil-IdP<br/>（攻擊者的租戶）
  participant G as Google

  U->>C: 「使用 Evil-IdP 登入」
  Note over C: 記下：這趟 flow = Evil-IdP。<br/>state、nonce、PKCE 全都生好了
  C->>E: 導向 Evil-IdP 的 /authorize
  E-->>U: 再導往 Google 的 /authorize<br/>（你的 client_id、你的 redirect_uri）
  U->>G: 已登入，也早就同意過
  G-->>C: callback：code + state<br/>（state 相符，同一趟 flow）
  Note over C: 這是誰的 code？<br/>callback 沒說。<br/>記錄說是 Evil-IdP
  C->>E: POST /token（Google 的 code）
  Note over E: 拿去 Google 兌換，<br/>收下受害者的 token
  Note over C: RFC 9207：Google 會在 callback 上蓋 iss。<br/>CheckIssuer 拿它對 Evil-IdP，停在這裡
```

那格空白由 RFC 9207 填起來：Authorization Server 會在 authorization 回應上放一個 `iss`。`oidcverify.CheckIssuer(want, gotFromCallback)` 拿它跟這趟 flow 開始時的 issuer 比對，常數時間，並且在三個方向上拒絕：預期的 issuer 從來沒被設定、callback 根本沒帶 `iss`、以及兩者不符（回報 `iss mismatch: possible mix-up attack`）。`Flow.Finish` 在 `state` 比對之後立刻呼叫它，接錯線的 code 走不到 `Exchange`。

中間那個拒絕最有意思，也附了一張帳單。沒有實作 RFC 9207 的 provider 不會送 `iss`，這個 client 就直接停住，所以新接一家 provider 時它會大聲壞給你看。另一種選擇，是一個安安靜靜留在正式環境的洞，沒有人會遇到它，直到有人動手攻擊。少了安全參數就當成停下來的理由，這個習慣可以從這個檔案抄走。

造出一個 mix-up 真正會留下的那種 callback：`state` 仍然相符，`iss` 卻寫著 `https://evil.example`，然後看 `Finish` 拒收它。這支測試叫 `TestAttack_issMismatchRejected`，在 `internal/oauth/attack_test.go:46`。另外兩種拒絕，issuer 沒設定和 `iss` 缺席，由 `internal/oidcverify/oidcverify_test.go:24` 的 `TestCheckIssuer` 收下。

---

## Footgun 5：id_token 偽造

一個文字編輯器，一個 base64 編碼器，他要的就這些。JWT 是三段 base64url 用點串起來，中間那段是 JSON，讀它一把金鑰都不用。

```go
parts := strings.Split(rawIDToken, ".")
payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
var claims struct{ Sub, Email string }
json.Unmarshal(payload, &claims)
return startSession(claims.Sub)
```

沒有人會坐下來決定要寫這種東西。它是意外長出來的：有人要在 log 裡塞一行使用者 email，覺得去打 userinfo endpoint 太重，就抓了一個 decode helper；六週後，session 也從同一個 helper 蓋出來，因為 claim 反正就擺在那裡。整段程式碼裡 `Verify` 這個字從頭到尾沒出現過，所以 reviewer 沒有一個「漏掉的呼叫」可以抓。

這個標題下面藏了三種壞法，一種比一種難抓。

最直接的那種連攻擊都沒得演：完全不驗簽章。他把 `sub` 改成你們管理員的 user ID，把那一段重新編碼回去，他就是管理員。沒有金鑰，沒有時間差，沒有密碼學。

第二種，你驗了簽章，但演算法是從 header 讀來的，於是「該怎麼驗」這個決定權，你親手交給了他。`alg: none` 曾經是出貨函式庫接受的值：header 說 none，簽章那段是空的，驗證回報成功。另一個版本只要他多寫一行。provider 的 RSA 公鑰在你手上，它掛在 JWKS 上，本來就不是祕密；他把 `alg` 設成 `HS256`，拿那把公鑰當 HMAC 金鑰。照 header 分派的函式庫用你給的金鑰算 HMAC，算出來對上了，然後告訴你這份 token 有效。

第三種撐得過正確的密碼學。簽章驗得滴水不漏，`aud` 沒看，你就回到第 1 章那個攻擊者面前：一份由你信任的 issuer 老實簽出來的 token，鑄給他自己的 app，轉送到你這裡。你在簽章處理上再小心也碰不到它。它需要一個屬於自己的欄位。

```mermaid
sequenceDiagram
  autonumber
  participant M as 攻擊者
  participant Y as 你的 client
  participant J as issuer 的 JWKS

  Note over M: 解出 payload，把 sub<br/>改成管理員，再編碼回去
  M->>Y: alg=none，簽章那段留空
  Note over Y: 天真版：header 說 none，<br/>那就沒東西要檢查
  Y-->>M: 發出管理員的 session
  M->>Y: alg=HS256，HMAC 的金鑰用的是<br/>issuer 公開的那把 RSA 公鑰
  Note over Y: 天真版：header 說 HS256，<br/>那就用手上這把金鑰驗
  Y-->>M: 發出管理員的 session
  Note over Y: 這個 repo：verifier 由 oidc.Config{ClientID} 建出來。<br/>演算法來自金鑰，不來自 header
  Y->>J: 依 kid 取這把金鑰
  J-->>Y: RS256 公鑰
  Y-->>M: 拒絕
```

這一題，這個 repo 的防禦是決定不寫那段程式碼。JWKS 快取、金鑰輪替、演算法 allowlist、`kid` 挑選、常數時間的簽章比對，這五個地方全都能讓你在修掉一個舊漏洞的同時引進一個新的。`cmd/oauthclient/main.go` 用 `coreos/go-oidc` 造出 `provider.Verifier(&oidc.Config{ClientID: clientID})`，交給 `Flow.Finish`，後者呼叫 `verifier.Verify(ctx, rawID)`，錯誤原樣往上回。簽章、`iss`、`aud`、`exp` 全部掉進同一個分支，後面的程式一行都不會跑。

verifier 造在呼叫端而不是造在 flow 引擎裡面，是一次刻意的取捨，`Finish` 的 doc comment 寫明了：它讓出一點封裝性，換到的是注入 verifier 的能力，而少了這個能力，下面兩支測試根本存在不了。`internal/oidcverify` 的 package doc 畫的是同一條線。token 本身有沒有效，函式庫說了算；它屬不屬於這一次請求，呼叫端說了算。這條分界就是 `oidcverify` 裡剛好只有兩個函式的原因。

證明留給兩支測試。`internal/oauth/attack_test.go:66` 的 `TestAttack_forgedSignatureRejected` 現生一把 RSA 金鑰，簽出一份 `id_token`，裡面 issuer 正確、audience 正確、連這趟真實請求的 `nonce` 都是對的，接著把 provider 貨真價實的 `kid`（`mock-key-1`）蓋進 header，好讓 verifier 查得到一把存在的金鑰。那份 token 每一處都對，只差他弄不到的那一樣，而 `verifier.Verify` 退了它。`TestAttack_wrongAudienceRejected`（`internal/oauth/attack_test.go:95`）反過來走：mock provider 用自己的金鑰簽一份完全有效的 token，收件人寫 `"a-different-client"`，audience 檢查把它丟出去。兩邊的斷言都跑在真正的 `coreos/go-oidc` verifier 上，setup 裡沒有任何一處 stub。

---

## Footgun 6：躺在磁碟上的 token

假設前面每一項檢查都過了。flow 乾淨，`id_token` 驗過，而你手上握著一張要多少 access token 就給多少的 refresh token，你用 `os.WriteFile(path, b, 0644)` 把它寫出去，好讓下一次執行撿得到。

這台機器上其他每一個帳號都讀得到那個檔案。備份代理也讀得到，log 收集器也是，還有那個很貼心地把工作目錄一起附上的 crash reporter。

走 `internal/tokenstore` 存檔會繞遠路：先在同一個目錄開一個暫存檔，明確 `Chmod(0o600)`，以防 umask 有它自己的意見，再 rename 換到正式位置。結果永遠是 `0600`，即使目標檔案原本就存在、權限還比較鬆。行程中途死掉的話，你拿到的是舊檔案或新檔案，中間沒有寫到一半的狀態。`Load` 往另一個方向查，`perm&0o077 != 0` 的檔案它一律不讀，並且把看到的權限模式回報出來。

rename 買到的是原子性，而原子性不等於持久性。rename 有機會先落到磁碟，它指向的那些位元組卻還躺在 page cache 裡，於是停電之後你手上是一個目錄項，指著一個內容從來沒落地的檔案。拿回來的不是寫到一半的 token 檔，而是一個空的，而且權限檢查會很樂意把它讀進來。

要補起這個縫，得 flush 兩次而不是一次。`Save` 在 rename 之前對暫存檔呼叫 `Sync`，讓那些位元組變成持久的；接著打開所在的目錄，對它也呼叫一次 `Sync`，讓公開這些位元組的那個 rename 也變成持久的。漏掉的往往是第二次。寫一個檔案這件事，沒有任何地方會提示你還得把裝著它的資料夾也 flush 一遍。Windows 更是連目錄 handle 都 flush 不了，那次呼叫因此從設計上就是盡力而為，而 `TestSave_succeedsWhenDirectorySyncIsImpossible` 把底線釘住：一個行程連開都開不了的目錄，不可以讓存檔失敗。

它自己的 doc comment 標出了這一切的天花板：正式環境更強的答案是作業系統的 keychain，而 `0600` 檔案是為了一個要在三種作業系統上、什麼都不必安裝就跑得一模一樣的 demo，所做的一次有記錄在案的取捨。

`TestSave_overwritesPreexistingLoosePermsTo0600`（`internal/tokenstore/tokenstore_test.go:53`）先擺一個 `0644` 的檔案在那裡，讓 `Save` 寫過去，再量出 `0600`，於是你知道 rename 這條路徑會修好一個已經外洩的檔案，而非承接它的權限。反過來，一個好好的檔案被 chmod 成 `0644`，`Load` 就會回錯誤而不是讀它（`TestLoad_refusesInsecurePerms`，同一個檔案，第 38 行）。

---

## Footgun 7：Open redirect

這一個通常從 `strings.HasPrefix` 開始。

```go
if !strings.HasPrefix(uri, "https://app.example/callback") {
	return errBadRedirect
}
```

`https://app.example/callback.evil.com` 滿足它。`https://app.example/callback/../evil` 也滿足。改成子字串比對，換 `https://evil.com/?u=https://app.example/callback` 走進來。每一條模糊規則都有一個 URL 回應得了它，而那個 URL 會落在別的地方；找出來的獎品，是一張送到攻擊者手上的 authorization code。

`internal/redirect` 做集合成員判定，然後就沒了。`Allowed(uri)` 只在 `uri` 逐 byte 是已註冊集合的成員時回傳 true，空字串永遠是 false，沒有前綴邏輯、沒有正規化、也沒有解析結果可以吵。它的 doc comment 直接把前綴與子字串比對稱作「可被繞過，且被禁止」。

> ⚠️ **誠實的限制。** 這份 allowlist 已經寫好，也有 unit test。它還沒接進 flow 引擎。`internal/oauth` 用的是固定的 loopback `redirect_uri`，靠 provider 自己註冊的 redirect 比對，`flow.go` 開頭的 package doc 白紙黑字寫著這件事，README 也把它列為已知限制。請把它讀成一個「隨時可以採用」的元件，而不是一道現在正站在那裡的防線。

註冊一個 URI，確認它被允許，然後六個差一點點的變體逐一撞上來：`../evil` 的路徑穿越、`callback.evil.com` 的後綴、子字串嵌入、`?next=evil` 的尾綴、把 `http` 換成 `https`，還有空字串。每一個都被拒絕（`TestAllowlist_exactMatchOnly`，`internal/redirect/redirect_test.go:5`）。

---

## Footgun 8：把 M2M token 當成使用者登入

測試全綠，上線半年，沒有任何事故回報。互動式登入那條路是第 1 章那個正確版本，`state`、`nonce`、PKCE、驗過的 `id_token` 一應俱全，而且從上線第一天就是對的。壞掉的是第二條路，後來才加的，加的人當時並不是在做登入。

它是怎麼長到那裡去的？

你的 API 支援服務帳號，所以某個合作夥伴的後端握著一組 `client_id` 和 `client_secret`，對著你的使用者登入時用的同一台 Authorization Server 跑 Client Credentials grant。這裡沒有一步是錯的。那次交換為什麼不給 `id_token`，第 1 章結尾講過了；這裡要緊的是它照樣會給一張 access token，而同一個 issuer 發的 access token，長相全都一樣。

然後 mobile 團隊需要一個 session endpoint。他們把一張 access token POST 到 `/session`，後端拿去 introspect，答案裡有一個 `sub`，handler 就用那個 `sub` 蓋出 session。拿真的使用者一試就通，於是上線。

合作夥伴那張服務用的 token，是同一個 issuer 發的、有效的 access token。把它 POST 到 `/session`。不少 provider 會在 client-credentials token 的 `sub` 裡放 client 識別碼，所以 introspection 回答的是 `svc-partner-batch` 這類東西，你的 handler 為它開了一個 session，而你的 session 層授予的每一項權限，現在都歸一個「被開通成每晚批次讀取所有租戶資料」的主體所有。誰握著那組 client secret，一台 CI runner、一個設定檔 repo、一個燒進 image 的環境變數，誰就想鑄這張 token 就鑄。從頭到尾沒有使用者同意過，而 session 層看不出來。

`internal/clientcreds` 修不了那個 `/session` handler，它在另一個服務裡，寫的人沒讀過這個 package。它能做的只有一件事：拒絕成為身分的來源。它的 `Result` 長什麼樣，第 1 章展示過了；把型別做成那樣的理由，是它不會留下任何原料。doc comment 裡的一句警告，正好是那個趕著接 endpoint 的人會跳過的東西。

代價落在正當的那個情境上，抄這個型別之前你該先看到它。一個有正當理由想知道「是哪台機器在呼叫」的呼叫端，同樣從 `Result` 裡拿不到東西，只能改去打 introspection 或讀 token 自己的 claim。讓有用的那條路稍微不方便，換到的是危險的那條路構不著。

守著這條路的，是一個不存在的欄位。沒有程式碼在跑，沒有東西可以被設錯，而這個保證會一路成立到某個人趕時間加上一個方便欄位為止。所以這片空白上壓了一支測試。

要斷言一個欄位不存在，用的是 reflection：走過整個 struct，只要 `IDToken`、`Subject`、`IDTokenClaims` 或 `User` 之中任何一個冒出來就判失敗。那支測試是 `TestResult_hasNoUserIdentity`，`internal/clientcreds/attack_test.go:36`。一支關於型別形狀的測試，會在「加上那個欄位」的那支 pull request 上就炸開，比它會造成的事故早好幾個月。同一個檔案往前，第 13 行那支 `TestAttack_wrongSecretRejected` 顧的是這個 grant 的另一半：`client_secret` 錯了就 fail closed。

---

## Footgun 9：重用被輪替掉的 refresh token

bug 回報說使用者大約一小時後會被登出。refresh 第一次會成功，之後就再也不會，而且本機重現不出來，因為本機那台 provider 不做輪替。

```go
res, err := flow.Refresh(ctx, saved.RefreshToken)
if err != nil {
	return err
}
saved.AccessToken = res.AccessToken // 其他什麼都沒存
```

往好處讀，這段沒錯。你想要一張新的 access token，你要了，你拿到了，你存起來。回應裡同時還帶了一張新的 refresh token，被你丟掉了，而 provider 有做輪替：每一次 refresh 都鑄一張替代品，並讓剛才那張作廢。你的第二次 refresh 遞出去的是一具屍體。

這是看得見的那一半，也是無害的那一半。輪替存在的理由，是讓 provider 偵測得到竊取。一張被偷的 refresh token 如果跟合法的那張同時在用，後動手那一方遞出的，就是一張已經被輪替掉的 token，provider 看到一次它沒預期的重放，而慣例的反應是把那個使用者的整個 token family 撤掉。一個死抱著原始 token 不放的 client，每一次 refresh、每一個使用者、永遠，都在製造這個訊號。

順著往下走。要嘛 provider 的警報被你的流量淹掉，被人調成忽略，那真正的竊取就不會有人發現；要嘛警報照設計運作，你的使用者被一個運作正常的防禦登出。表面上是登出 bug，底下是一個壞掉的偵測器。

`Flow.Refresh` 用你傳進去的那張 token 造一個 `oauth2.TokenSource`，呼叫 `src.Token()`，回傳一個 `RefreshResult`，裡面帶著回來的那張 `RefreshToken`。那個型別的 doc comment 用祈使句寫下義務：呼叫端 **MUST** 存下回傳的 token，並丟掉自己遞進去的那張。一張過期或憑空捏造的 token 會在 `src.Token()` 這一步失敗，錯誤原樣回傳，不會退回上一個值。

好好採用輪替，自己也有一張帳單，而它會在你跑起第二個 replica 的那天送到。兩邊讀到同一張存下的 refresh token，兩邊都去 refresh，第二個遞出的是第一個已經輪替掉的那張，在 provider 眼裡跟竊取分不出來。一開始就決定哪個 process 擁有 refresh 這件事；等第一場撤銷風暴之後才補上一把鎖，是更糟的起點。

跑一趟完整的 flow，refresh 一次讓 mock provider 把原始 token 輪替掉，再拿同一張原始 token refresh 第二次，斷言它被拒絕：`TestAttack_staleRefreshRejected`（`internal/oauth/refresh_attack_test.go:11`）。一組斷言同時證明了輪替真的發生，以及舊 token 真的死了。`TestAttack_forgedRefreshRejected`（`internal/oauth/refresh_attack_test.go:44`）送出 `"totally-made-up-refresh-token"`，斷言它被回絕；`TestRefresh_rotatesAndReturnsNewTokens`（`internal/oauth/refresh_test.go:10`）從另一側守住 happy path。

---

九個洞，上面每一道防禦都住在一個只有單一職責的小 package 裡；第 3 章把這些 package 並排攤開，說明為什麼只有 flow 引擎被允許一次認得其中不只一個。

**→ [第 3 章：架構](./03-architecture.md)**

---

<!-- nav -->
[English](../en/02-footguns.md) · **繁體中文**
[« 上一章：01-concepts](./01-concepts.md) · [index](../README.md) · [下一章：03-architecture »](./03-architecture.md)
