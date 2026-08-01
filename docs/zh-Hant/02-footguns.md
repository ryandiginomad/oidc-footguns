<!-- nav -->
[English](../en/02-footguns.md) · **繁體中文**
[« 上一章：01-concepts](./01-concepts.md) · [index](../README.md) · [下一章：03-architecture »](./03-architecture.md)

# 第 2 章：各種 footgun，以及它們是怎麼被防住的

接下來是九個 footgun。它們的共同點是：程式碼編譯得過、跑得起來、也通得過 code review，但行為已經是錯的。

每個 footgun 都配有一支測試：把攻擊實際打在出貨的程式碼上，驗證程式碼會拒絕。這批 adversarial 測試分佈在三個檔案：`internal/oauth/attack_test.go` 有七支，全部針對 flow 引擎；其餘的在 `internal/oauth/refresh_attack_test.go` 和 `internal/clientcreds/attack_test.go`。unit test 則放在各自負責的 package 旁邊。

`go test ./...` 會執行全部測試，全部打在 `internal/mockidp` 的 mock provider 上，它用一把真實的 RSA 金鑰簽 token。所以下面提到某個偽造被拒絕時，實際做出拒絕的是一次真實的簽章驗證，金鑰來自即時抓取的 JWKS。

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

先看第一次動手時最直覺的 callback handler 寫法。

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

第 0 章已經示範過攻擊者怎麼利用這個 handler：他準備一張自己帳號的 authorization code，讓你的瀏覽器帶著它走完 callback。這裡從下一步接著講。此刻你登入的是攻擊者的帳號。這件事不好直覺理解，因為你沒有損失任何東西：從這一刻起，你在系統裡產生的所有資料都會存進一個攻擊者隨時能登入的帳號，而把你帶到這個狀態的那次登入，每一步都執行成功。

回頭看這個 handler 少了什麼。少掉的東西原本該由誰提供？`golang.org/x/oauth2` 的 `conf.AuthCodeURL(state)` 接受一個 `state` 參數，所以很多 client 確實會產生 `state`、也確實會送出去。但函式庫只把它掛到重導向的 URL 上，之後就不管了：`Exchange` 沒有 `state` 參數，沒有任何接受 `state` 的變體，也不知道 callback 發生過。比對 `state` 這件事，要嘛你自己寫一行，要嘛整個程式裡沒有這一行。

`internal/state` 的細節第 1 章都講過了：怎麼產生、常數時間比對、doc comment 裡關於長度的但書。第 1 章沒講的是這個比對排在流程的哪個位置。`Flow.Finish` 把它排在第二步：前面只有一步，就是先處理 callback 帶回來的 authorization error；後面才輪到 `CheckIssuer` 和 `Exchange`。也就是說，比對失敗時 authorization code 完全沒有被使用過。偽造的 callback 在這裡被擋下，code 也不會被兌換。

`TestAttack_stateMismatchRejected`（`internal/oauth/attack_test.go:37`）的做法：實際發起一次 `/authorize`，接住回來的 callback，把 `cb.State` 改成 `"tampered-state"`，再斷言 `Finish` 回傳錯誤。

它底下還有一支 `TestConstantTimeEqual`（`internal/state/state_test.go:25`），專門驗證其中一邊輸入是另一邊前綴的情況，確保比較器在這種輸入下也正確。

---

## Footgun 2：id_token 重放

簽章證明的是過去的事。它說的是：這份 payload 由 Authorization Server 簽發，而且簽發之後沒有人改過任何一個 byte。在 token 效期結束之前，這個陳述一直成立。

下面這段程式碼把它當成現在式的證明來用：

```go
idt, err := verifier.Verify(ctx, rawIDToken)
if err != nil {
	return err
}
return startSession(idt.Subject) // 驗過了，所以就是登入了
```

兩行驗證，接一個 session。網路上找得到的 OIDC 範例大多是這個寫法，而它少了一行。

假設攻擊者拿到一份合法的 `id_token` 複本。來源不難想：記錄了 request body 的 access log、客服工程師附在工單上的 `.har` 檔、一份 crash dump、一個權限範圍超出任何人稽核過的瀏覽器擴充功能。

他把這份 token 送進你的 client，當成一次新的登入。簽章驗證通過，因為伺服器確實簽過它；`iss` 符合你信任的 issuer；`aud` 就是你的 `client_id`，因為這份 token 本來就是簽發給你的；只要他在一小時內動作，`exp` 也還沒到。你做的每一項檢查都回報成功，但這是一次重放。

這份 token 能從哪裡送進來？任何一個會接受「不是你自己的 back channel 抓回來的 `id_token`」的入口都算：mobile client 把 `id_token` POST 給後端換 session、hybrid flow 讓 `id_token` 經過瀏覽器回傳、SSO bridge 接收合作夥伴轉交的 token。只走 authorization code flow 可以縮小暴露面，因為 token 走的通道攻擊者寫不進去；但該做的檢查沒有因此消失：只要送了 `nonce`，就必須驗證它。

`Flow.Start` 產生 nonce 的來源跟 `state` 相同，都是 256 bit 的隨機來源，再透過 `oidc.Nonce` 帶進請求。`Flow.Finish` 呼叫 `oidcverify.CheckNonce(req.Nonce, idt.Nonce)` 的時間點一定在 `verifier.Verify` 成功之後，不會提前，因為簽章確認之前，token 裡的 nonce claim 只是一串攻擊者可以自由填寫的字。

`CheckNonce` 遇到任一邊是空值就回傳錯誤，訊息是 `nonce missing: cannot confirm replay protection`：缺值算驗證失敗，不算通過。

`TestAttack_replayedNonceRejected`（`internal/oauth/attack_test.go:84`）把 flow 跑到 callback，再把 `req.Nonce` 換成 `"a-different-nonce-than-the-token-carries"`。這時 token 本身是真的、剛簽發、簽章正確、收件人也是你，只有 nonce 屬於另一次請求，flow 仍然拒絕：光是綁定錯誤就足以擋下。

空值的那一半由 `TestCheckNonce` 涵蓋，在 `internal/oidcverify/oidcverify_test.go:5`。

---

## Footgun 3：PKCE 降級

RFC 7636 定義了兩種產生 PKCE challenge 的方法，其中一種其實沒有 challenge 的作用。`S256` 送出的是 `BASE64URL(SHA256(verifier))`；`plain` 送出的就是 verifier 本身，不經雜湊，只是換了一個欄位名稱。`plain` 會寫進規格，是為了 2015 年當時算不動 SHA-256 的裝置。

會把 `plain` 加回來的程式碼很少是亂寫的，通常是為了相容舊 client 而加的：

```go
// 讓 2019 年那批 mobile build 還能動
method := "S256"
if !clientSupportsS256(userAgent) {
	method = "plain"
}
u := authURL(clientID, redirectURI, challengeFor(verifier, method), method)
```

攻擊者不需要等這個分支被執行。只要他改得到送出途中的 authorization request，method 可以由他自己指定。前端通道上可以動手的位置不少：裝在同一台裝置上、註冊了你的自訂 URL scheme 的另一個 app；別人打包的 in-app 瀏覽器；使用者被公司 IT 要求安裝的 proxy。

他改兩個欄位：`code_challenge_method` 改成 `plain`，`code_challenge` 改成他自己選的值，這裡叫它 `X`。接下來使用者在真正的 provider 完成真正的登入，也真的按下同意。伺服器收到的 challenge 是 `X`，就把 `X` 跟即將發出的 code 記在一起。code 沿著攻擊者本來就在監看的通道回來，他直接取走。

接著他把這張 code、你公開的 `client_id`、加上 `code_verifier=X` POST 到 token endpoint。`plain` 的驗證規則是把收到的 verifier 直接跟記下的 challenge 比對：`X` 等於 `X`，驗證通過，伺服器把 token 給了他。你的 app 稍後拿同一張 code 去兌換，得到的回應是 code 已被使用。使用者看到的只是一次不明原因的登入失敗。

```mermaid
sequenceDiagram
  autonumber
  participant Y as 你的 app
  participant M as 攻擊者<br/>（在前端通道上）
  participant AS as Authorization Server

  Y->>M: /authorize（method=S256，<br/>code_challenge=S256(v)）
  Note over M: 改掉兩個欄位：<br/>method=plain、code_challenge=X
  M->>AS: /authorize（method=plain、code_challenge=X）
  AS-->>M: 帶著 code 重導向回來
  Note over M: 留下 code。<br/>X 是他選的，所以 verifier 在他手上
  M->>AS: POST /token（code、client_id、<br/>code_verifier=X）
  Note over AS: plain：verifier 等於存下的 challenge 嗎？<br/>X == X，是的
  AS-->>M: access_token + id_token
  Y->>AS: POST /token（code、code_verifier=v）
  AS-->>Y: 拒絕：這張 code 已經用掉了
```

`internal/pkce` 處理它處理得到的部分。`New()` 回傳的 `Pair`，`Method` 欄位是字面值 `"S256"`；整個 package 沒有任何參數、選項或第二個建構函式能產生其他值。雜湊計算交給 `oauth2.GenerateVerifier` 和 `oauth2.S256ChallengeFromVerifier`。

`Flow.Start` 用 `oauth2.S256ChallengeOption(p.Verifier)` 附上 challenge，`Flow.Finish` 用 `oauth2.VerifierOption(req.Verifier)` 送回原始 verifier。

這樣做到底防住了什麼，需要說清楚，因為上面的攻擊流程對一個只用 S256 的 client 一樣有效。降級的強制防線在 Authorization Server 那一端，而走到降級有兩條路，規格替你關掉的是其中一條。

RFC 9700 是 OAuth 2.0 的 security best current practice，它把兩端的義務分開講。client 端 SHOULD 用 S256，文件說明這是唯一不會暴露 verifier 的方法；server 端 MUST 支援 PKCE，而且 MUST 拿收到的 verifier 對照發出 code 時記下的 challenge 和 method 驗證。

第二條要求擋掉的是成本較低的那種攻擊：拿到你的 code 和 S256 challenge 的人，把 challenge 原樣當成 `code_verifier` 送回去，賭伺服器直接比對字串而不先做雜湊。它擋不了上面流程圖的情況，因為在那條路上，伺服器記下的 method 確實是 `plain`：請求在送達之前就已經被改掉。

RFC 9700 和 OAuth 2.1 草案都沒有完全禁用 `plain`：草案仍然允許算不了 SHA-256 的 client 使用，由 server 決定要不要開放。所以在你這一側刪掉 `plain`，移除的是你控制得了的兩件事：一個攻擊者不必出手就能拿到降級的程式分支，以及某個凌晨三點被人打開、讓壞掉的 client 恢復運作的設定開關。

`TestNewPair_challengeIsS256OfVerifier`（`internal/pkce/pkce_test.go:8`）先檢查 method 字串，再檢查真正區分兩種方法的性質：斷言 challenge 不等於 verifier。`TestChallengeMatchesRFC7636Vector`（`internal/pkce/pkce_test.go:38`）用 RFC 7636 附錄 B 的官方測試向量驗證雜湊推導，這樣連「有算、但結果算錯」的實作也會被抓到。

flow 層級的驗證在 `TestAttack_wrongPKCEVerifierRejected`（`internal/oauth/attack_test.go:117`）：讓 flow 走到合法的 callback，把 `req.Verifier` 換成跟先前送出的 challenge 對不上的字串，斷言兌換失敗。

---

## Footgun 4：Mix-up 攻擊

前面的 footgun 都發生在只對接一台 Authorization Server 的 client 上。這一個需要兩台，而第二台的取得成本比想像中低。

假設你的登入頁提供「用 Google 登入」和「用公司 IdP 登入」兩個選項，後者是自助式的：企業客戶自行註冊 issuer、endpoint、metadata URL。攻擊者註冊成為一個企業客戶，就成了你的 client 信任的 issuer 之一。他不需要入侵任何系統，而這已經是這個攻擊的全部前置條件。

接下來看流程怎麼被接錯。

攻擊者先引導受害者對他的租戶發起登入，一條連結就能做到。你的 client 每一步都做對：產生 `state`、`nonce`、PKCE pair，記錄這次 flow 屬於攻擊者的 issuer，然後把瀏覽器重導向到攻擊者的 `/authorize`。

那個 endpoint 由攻擊者控制，所以他不回登入頁，而是回一個重導向，把瀏覽器轉送到 Google 真正的 `/authorize`，帶著你的 Google `client_id` 和你註冊的 `redirect_uri`。受害者的 Google session 還在，幾個月前也已經同意過你的 app，所以畫面上不會出現任何提示。Google 為受害者發出一張 code，把瀏覽器送到你的 callback。

你的 callback 現在拿到一張 Google 發的 code，但它沒有辦法知道這件事。callback 的參數只有 `code` 和 `state`，而 `state` 比對會通過，也應該通過，因為這確實是你的 app 在這個瀏覽器裡發起的 flow。前三節的防禦全部正常運作，只是沒有一個在回答「這張 code 是誰發的」。於是 client 查它唯一的記錄，記錄寫著這次 flow 屬於攻擊者的 issuer，Google 的 code 就被 POST 到攻擊者的 token endpoint。

攻擊者拿這張 code 自己到 Google 兌換，取得受害者的 token。你的 app 隨 code 一起送出的 client 憑證是註冊在攻擊者租戶的那一組，所以外洩它沒有額外損失。例外是你的 client 在多個 provider 之間共用同一組 secret，那就有損失了，建議趁這個機會檢查一次。

```mermaid
sequenceDiagram
  autonumber
  participant U as 使用者（瀏覽器）
  participant C as 你的 client<br/>（Google + 租戶 IdP）
  participant E as Evil-IdP<br/>（攻擊者的租戶）
  participant G as Google

  U->>C: 「使用 Evil-IdP 登入」
  Note over C: 記錄：這次 flow = Evil-IdP。<br/>state、nonce、PKCE 都已產生
  C->>E: 重導向到 Evil-IdP 的 /authorize
  E-->>U: 再重導向到 Google 的 /authorize<br/>（你的 client_id、你的 redirect_uri）
  U->>G: 已登入，也早已同意過
  G-->>C: callback：code + state<br/>（state 相符，是同一次 flow）
  Note over C: 這是誰的 code？<br/>callback 沒說。<br/>記錄說是 Evil-IdP
  C->>E: POST /token（Google 的 code）
  Note over E: 拿到 Google 兌換，<br/>取得受害者的 token
  Note over C: RFC 9207：Google 在 callback 附上 iss。<br/>CheckIssuer 拿它比對 Evil-IdP，在這裡停下
```

RFC 9207 補上缺少的資訊：Authorization Server 在 authorization response 上附一個 `iss` 參數。`oidcverify.CheckIssuer(want, gotFromCallback)` 拿它跟這次 flow 起點的 issuer 做常數時間比對，並在三種情況下回傳錯誤：預期的 issuer 沒有被設定、callback 沒有帶 `iss`、兩者不一致（錯誤訊息是 `iss mismatch: possible mix-up attack`）。

`Flow.Finish` 在 `state` 比對之後立刻呼叫它，所以接錯的 code 到不了 `Exchange`。

三種情況裡，中間那種（callback 沒帶 `iss`）需要另外說明，因為它有代價。還沒實作 RFC 9207 的 provider 不會送 `iss`，這個 client 遇到就直接停止，所以接新的 provider 時，問題會在整合階段就明確暴露。另一個選項是讓它安靜通過，代價是正式環境留下一個沒人會發現的洞，直到有人拿它發動攻擊。把「缺少安全參數」當成停止執行的理由，是這個檔案裡可以帶走的習慣。

`TestAttack_issMismatchRejected`（`internal/oauth/attack_test.go:46`）組出 mix-up 實際會產生的 callback：`state` 比對通過，`iss` 卻是 `https://evil.example`，然後斷言 `Finish` 拒絕它。另外兩種拒絕（issuer 沒設定、`iss` 缺席）由 `TestCheckIssuer` 涵蓋，在 `internal/oidcverify/oidcverify_test.go:24`。

---

## Footgun 5：id_token 偽造

這個攻擊需要的工具只有文字編輯器和 base64 編碼器。JWT 是三段 base64url 字串用點號連起來，中間那段是 JSON，讀取它不需要任何金鑰。

```go
parts := strings.Split(rawIDToken, ".")
payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
var claims struct{ Sub, Email string }
json.Unmarshal(payload, &claims)
return startSession(claims.Sub)
```

沒有人會刻意寫出這段程式碼，它是慢慢累積出來的：有人要在 log 裡印使用者的 email，覺得為此呼叫 userinfo endpoint 太重，就寫了一個 decode helper；六週後有人要建 session，claim 就在 helper 的回傳值裡，session 就從同一個 helper 建出來。整段程式碼裡沒有出現過 `Verify` 這個詞，所以 reviewer 找不到一個「漏掉的呼叫」可以指出來。

這個標題底下其實有三種失敗模式，一種比一種難發現。

第一種是完全不驗簽章。這種情況幾乎不用描述攻擊過程：攻擊者把 `sub` 改成你的管理員的 user ID，重新編碼那段 JSON，他就是管理員了。不需要金鑰、不需要抓時機、不涉及任何密碼學。

第二種是有驗簽章，但演算法從 token 的 header 讀出來。這等於讓攻擊者決定你要怎麼驗。`alg: none` 在一些正式發行過的函式庫裡曾經是合法值：header 寫 none、簽章那段留空，驗證就回傳成功。

同一類還有一個變形，攻擊者只要多寫一行就能做到。你手上有 provider 的 RSA 公鑰，它公開在 JWKS 上，本來就不是秘密。攻擊者把 `alg` 改成 `HS256`，用這把公鑰當 HMAC 金鑰簽 token。依 header 分派演算法的函式庫會拿你提供的公鑰去算 HMAC，算出來一致，然後告訴你 token 有效。

第三種是簽章驗得完全正確，但沒檢查 `aud`。這會回到第 1 章講過的攻擊者：一份由你信任的 issuer 正常簽發的 token，原本發給攻擊者自己的 app，被他轉送到你這裡。這種 token 通得過正確的密碼學驗證，簽章處理再嚴謹也擋不住它，必須靠 `aud` 這個欄位本身的檢查。

```mermaid
sequenceDiagram
  autonumber
  participant M as 攻擊者
  participant Y as 你的 client
  participant J as issuer 的 JWKS

  Note over M: 解出 payload，把 sub<br/>改成管理員，再編碼回去
  M->>Y: alg=none，簽章那段留空
  Note over Y: naive 版：header 說 none，<br/>就當作沒有東西要驗
  Y-->>M: 發出管理員的 session
  M->>Y: alg=HS256，HMAC 金鑰用的是<br/>issuer 公開的 RSA 公鑰
  Note over Y: naive 版：header 說 HS256，<br/>就用手上的金鑰算 HMAC
  Y-->>M: 發出管理員的 session
  Note over Y: 這個 repo：verifier 由 oidc.Config{ClientID} 建出來。<br/>演算法來自金鑰，不來自 header
  Y->>J: 依 kid 查詢金鑰
  J-->>Y: RS256 公鑰
  Y-->>M: 拒絕
```

對這一題，repo 的防禦方式是決定不自己寫這段程式碼。JWKS 快取、金鑰輪替、演算法 allowlist、`kid` 選取、常數時間的簽章比對，是五個修舊漏洞時很容易帶進新漏洞的位置。

`cmd/oauthclient/main.go` 用 `coreos/go-oidc` 建出 `provider.Verifier(&oidc.Config{ClientID: clientID})`，交給 `Flow.Finish`；`Finish` 呼叫 `verifier.Verify(ctx, rawID)`，錯誤原樣回傳。簽章、`iss`、`aud`、`exp` 任何一項失敗都走進同一個錯誤分支，後續程式碼不會執行。

verifier 建在呼叫端而不是 flow 引擎內部，是一個明確的取捨，`Finish` 的 doc comment 有寫：犧牲一點封裝，換取注入 verifier 的能力；沒有這個能力，下面兩支測試寫不出來。`internal/oidcverify` 的 package doc 劃的是同一條界線：token 本身有沒有效，由函式庫負責；token 屬不屬於這次請求，由呼叫端負責。這條分工就是 `oidcverify` 剛好只有兩個函式的原因。

`TestAttack_forgedSignatureRejected`（`internal/oauth/attack_test.go:66`）產生一把新的 RSA 金鑰，簽出一份 `id_token`：issuer 正確、audience 正確、連當下這次請求真正的 `nonce` 都正確，header 裡還放了 provider 真實存在的 `kid`（`mock-key-1`），讓 verifier 查得到一把存在的金鑰。

整份 token 只有簽章金鑰這一項是攻擊者拿不到的，而 `verifier.Verify` 拒絕了它。

`TestAttack_wrongAudienceRejected`（`internal/oauth/attack_test.go:95`）從反方向驗證：mock provider 用自己的金鑰簽一份完全有效的 token，但收件人寫成 `"a-different-client"`，audience 檢查會把它丟出去。兩支測試都跑在真正的 `coreos/go-oidc` verifier 上，setup 裡沒有任何 stub。

---

## Footgun 6：躺在磁碟上的 token

假設前面的檢查全部通過：flow 正常、`id_token` 驗證完成，你手上有一張 refresh token，隨時可以換出新的 access token。你用 `os.WriteFile(path, b, 0644)` 把它寫到磁碟，讓下次執行時讀回來。

這台機器上的每一個其他帳號都讀得到這個檔案。備份程式讀得到，log 收集器讀得到，那個會順手把整個工作目錄附進報告的 crash reporter 也讀得到。

`internal/tokenstore` 的 `Save` 多繞了幾步：先在同一個目錄建暫存檔，明確呼叫 `Chmod(0o600)` 以排除 umask 的影響，再用 rename 換到目標位置。這樣不管目標檔案是否已存在、原本權限多寬鬆，結果都是 `0600`；process 在存檔途中掛掉，留下的不是舊檔就是新檔，不會有寫到一半的狀態。`Load` 做反向檢查：只要 `perm&0o077 != 0` 就拒絕讀取，並回報實際看到的權限。

rename 買到的是原子性（atomicity），而原子性不是持久性（durability）。rename 本身可能已經寫進磁碟，它指向的檔案內容卻還留在 page cache 裡。這時斷電，留下的是一個目錄項目，指向一個內容從未落盤的檔案。你之後讀回來的不是寫到一半的 token 檔，而是一個空檔案，而且權限檢查不會擋空檔案。

補上這個缺口需要兩次 flush。`Save` 在 rename 之前先對暫存檔呼叫 `Sync`，讓檔案內容落盤；然後打開檔案所在的目錄，對目錄再呼叫一次 `Sync`，讓「公開這個檔案」的 rename 也落盤。常被漏掉的是第二次：寫檔案的 API 沒有任何地方提示你，裝著檔案的目錄也需要 fsync。

Windows 根本不支援對目錄 handle 做 flush，所以這個呼叫在設計上就是盡力而為。`TestSave_succeedsWhenDirectorySyncIsImpossible` 驗證這個設計：目錄連打開都做不到時，存檔不可以因此失敗。

`tokenstore` 自己的 doc comment 寫明了上限：正式環境更強的做法是用作業系統的 keychain；`0600` 檔案是一個記錄在文件裡的取捨，原因是這個 demo 要在三種作業系統上、不安裝任何東西就跑出相同行為。

`TestSave_overwritesPreexistingLoosePermsTo0600`（`internal/tokenstore/tokenstore_test.go:53`）先放一個 `0644` 的舊檔案，執行 `Save`，再驗證結果是 `0600`：證明 rename 路徑會修正已經暴露的檔案權限，而不是沿用它。`TestLoad_refusesInsecurePerms`（同檔案第 38 行）驗證另一邊：一個內容正常但被 chmod 成 `0644` 的檔案，`Load` 會回傳錯誤而不是讀進來。

---

## Footgun 7：Open redirect

這個 footgun 通常從 `strings.HasPrefix` 開始。

```go
if !strings.HasPrefix(uri, "https://app.example/callback") {
	return errBadRedirect
}
```

`https://app.example/callback.evil.com` 通得過這個檢查，`https://app.example/callback/../evil` 也通得過。改用子字串比對，`https://evil.com/?u=https://app.example/callback` 就通得過。每一種模糊比對規則都存在一個能滿足規則、但實際導向別處的 URL；找到這種 URL 的回報，是一張直接送到攻擊者手上的 authorization code。

`internal/redirect` 只做集合成員檢查。`Allowed(uri)` 只有在 `uri` 逐 byte 等於已註冊集合中某個成員時回傳 true；空字串一律 false；沒有前綴邏輯、沒有正規化、也沒有 URL 解析，所以不存在不同實作對解析結果的分歧。它的 doc comment 直接把前綴與子字串比對標成「bypassable and forbidden」（可繞過、禁止使用）。

> ⚠️ **誠實的限制。** 這個 allowlist 已經完成、也有 unit test，但還沒有接進 flow 引擎。`internal/oauth` 目前用固定的 loopback `redirect_uri`，依靠 provider 端註冊 redirect 的比對。`flow.go` 開頭的 package doc 明確寫了這件事，README 也把它列為已知限制。所以它是一個可以直接採用的元件，不是一道目前已經生效的防線。

`TestAllowlist_exactMatchOnly`（`internal/redirect/redirect_test.go:5`）註冊一個 URI，確認它被允許，然後丟六個接近但不相等的變體：`../evil` 路徑穿越、`callback.evil.com` 網域後綴、子字串包裝、多掛一個 `?next=evil`、scheme 從 `http` 換成 `https`，以及空字串。六個全部被拒絕。

---

## Footgun 8：把 M2M token 當成使用者登入

測試全綠、上線六個月、沒有任何事故回報。互動式登入走的是第 1 章那條正確的路：`state`、`nonce`、PKCE、驗證過的 `id_token` 都有，而且從上線那天就是對的。問題出在後來新增的第二條路，而加這條路的人當時做的不是登入功能。

一步一步看它怎麼出現。

你的 API 支援 service account：合作夥伴的後端拿一組 `client_id` 和 `client_secret`，對你的使用者登入用的同一台 Authorization Server 執行 Client Credentials grant。到這裡沒有任何錯誤。這種交換為什麼不會有 `id_token`，第 1 章結尾解釋過；這裡的重點是它仍然會拿到 access token，而同一個 issuer 簽發的 access token 彼此看起來沒有差別。

接著 mobile 團隊需要一個 session endpoint。做法是把 access token POST 到 `/session`，後端做 introspection，回應裡有 `sub`，handler 就用這個 `sub` 建 session。拿真實使用者一測就通過，於是上線。

合作夥伴那張 service token 是同一個 issuer 簽發的有效 access token，一樣可以 POST 到 `/session`。很多 provider 會把 client-credentials token 的 `sub` 填成 client 識別碼，所以 introspection 回覆的是 `svc-partner-batch` 這類值，handler 照樣為它建了一個 session。

session 層授與的每一項權限，現在都屬於一個被設定成「每晚批次讀取所有租戶資料」的主體。而且只要拿得到那組 client secret（一台 CI runner、一個設定 repo、一個包進 image 的環境變數），任何人隨時可以再換一張這種 token。整個過程沒有任何使用者同意過，session 層也分辨不出來。

`internal/clientcreds` 修不了那個 `/session` handler：它在別的服務裡，寫它的人也沒讀過這個 package。這個 package 能做的只有一件事：拒絕成為身分資訊的來源。`Result` 的長相第 1 章展示過；把型別做成那樣的理由，是它不留下任何可以被拿去當身分用的原料。相較之下，doc comment 裡的警告文字，正好是趕時間接 endpoint 的人最容易跳過的東西。

這個設計的代價落在正當需求上，抄這個型別之前要先知道。就算呼叫端有正當理由想知道是哪台機器在呼叫，`Result` 一樣不提供，只能改查 introspection 或直接讀 token 自己的 claim。讓有用的情境稍微麻煩一點，換到的是危險的情境完全做不到。

這條防線的本體是一個不存在的欄位。沒有程式碼在執行，也就沒有設定可以被弄錯；這個保證會一直成立，直到有人趕時間加上一個方便欄位為止。所以需要一支測試看守這個「不存在」。

斷言欄位不存在要用 reflection。`TestResult_hasNoUserIdentity`（`internal/clientcreds/attack_test.go:36`）走訪整個 struct，只要出現 `IDToken`、`Subject`、`IDTokenClaims` 或 `User` 任何一個欄位就判定失敗。針對型別形狀的測試，會在「加上那個欄位」的 pull request 上就失敗，比欄位造成的事故早了好幾個月。

同檔案第 13 行的 `TestAttack_wrongSecretRejected` 涵蓋這個 grant 的另一半：`client_secret` 錯誤時整個請求被拒絕，fail closed。

---

## Footgun 9：重用被輪替掉的 refresh token

bug 回報的內容是：使用者大約一小時後會被登出。refresh 第一次成功，之後每次都失敗，而且本機重現不了，因為本機用的 provider 不做輪替。

```go
res, err := flow.Refresh(ctx, saved.RefreshToken)
if err != nil {
	return err
}
saved.AccessToken = res.AccessToken // 其他什麼都沒存
```

單看意圖，這段程式碼沒有錯：要一張新的 access token，要到了，存起來。問題是回應裡同時帶了一張新的 refresh token，這段程式碼把它丟掉了。而 provider 有做輪替：每次 refresh 都簽發新的 refresh token，舊的那張立刻失效。所以第二次 refresh 送出去的，是一張已經失效的 token。

這是看得到的那一半問題，也是比較無害的那一半。輪替的目的是讓 provider 偵測 token 被偷：如果一張被偷的 refresh token 跟合法的那張都在使用，比較晚動作的那一方送出的就是已被輪替掉的 token，provider 會看到一次預期外的重放，常見的處理是撤銷該使用者的整個 token family。而一個一直重用原始 token 的 client，等於在每個使用者的每一次 refresh 上持續製造同樣的訊號。

後果有兩種。一種是 provider 的警報被你製造的大量誤報淹沒，被人調成忽略，於是真正的竊取發生時沒有人注意到。另一種是警報照設計運作，你的使用者被一個運作正常的防禦機制登出。表面上是登出 bug，底層是一個被弄壞的偵測機制。

`Flow.Refresh` 用你傳入的 token 建一個 `oauth2.TokenSource`，呼叫 `src.Token()`，回傳的 `RefreshResult` 帶著 provider 回覆的 `RefreshToken`。這個型別的 doc comment 用祈使語氣寫明義務：呼叫端 MUST 保存回傳的 token，並丟棄自己傳入的那張。過期或憑空捏造的 token 會在 `src.Token()` 失敗，錯誤原樣回傳，不會退回使用前一個值。

正式採用輪替也有自己的成本，會在你跑起第二個 replica 那天出現。兩個 replica 讀到同一張存好的 refresh token，都去 refresh，晚到的那個送出的是已被輪替掉的 token，在 provider 看來跟竊取沒有差別。所以要在一開始就決定哪個 process 負責 refresh；等第一次大規模撤銷發生後才補鎖，處境會更差。

`TestAttack_staleRefreshRejected`（`internal/oauth/refresh_attack_test.go:11`）跑完整個 flow，refresh 一次讓 mock provider 輪替掉原始 token，再拿同一張原始 token refresh 第二次，斷言被拒絕。這一組斷言同時證明兩件事：輪替確實發生、舊 token 確實失效。

`TestAttack_forgedRefreshRejected`（`internal/oauth/refresh_attack_test.go:44`）送出 `"totally-made-up-refresh-token"`，斷言被拒絕；`TestRefresh_rotatesAndReturnsNewTokens`（`internal/oauth/refresh_test.go:10`）則從正面驗證 happy path。

---

九個 footgun 看完了。上面每一道防禦都放在一個職責單一的小 package 裡；第 3 章會把這些 package 攤開並排，說明為什麼整個系統裡只有 flow 引擎被允許同時認識超過一個防禦 package。

**→ [第 3 章：架構](./03-architecture.md)**

---

<!-- nav -->
[English](../en/02-footguns.md) · **繁體中文**
[« 上一章：01-concepts](./01-concepts.md) · [index](../README.md) · [下一章：03-architecture »](./03-architecture.md)
