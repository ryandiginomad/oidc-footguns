<!-- nav -->
[English](../en/01-concepts.md) · **繁體中文**
[« 上一章：00-overview](./00-overview.md) · [index](../README.md) · [下一章：02-footguns »](./02-footguns.md)

# 第 1 章：OAuth 2.0 與 OIDC，從問題長出來的觀念

這一章假設的讀者是：會寫程式，但沒有實作過 OAuth 或 OIDC。每個觀念都從它當初要解決的麻煩講起，目標是讀完之後，你看這個專案其他原始碼的時候，知道每一行為什麼存在。名詞在第一次出現的地方就會解釋。

---

## 1. token 拿到了，這樣算登入嗎？

上週你把「用 Google 登入」串好了。使用者按下按鈕，被送去 Google，選帳號、按同意，瀏覽器回到你的 `/callback`，你的 handler 最後拿到一串字串，叫做 access token。整件事怎麼看都像一次成功的登入：使用者證明了自己是誰，Google 同意了，你也拿到東西了。

於是你做了最直覺的事：token 來了，表示有人登入了。你拿著 token 呼叫 Google，查出它屬於誰的帳號，然後幫那個人開一個 session。

接下來看這個寫法會帶來什麼。

假設有個攻擊者自己經營一個 app。這個 app 沒有任何造假的成分：它在 Google 註冊過，有自己的 `client_id`，請求的權限跟你的 app 一樣。一位叫 Alice 的使用者去那邊登入，而且是她自願的：Google 的同意畫面是她自己按過的。現在攻擊者的伺服器上，有一張完全合法、屬於 Alice 帳號的 access token。

他把這張 token 送到你的 app。

送進來的路徑不只一種。可能你的行動裝置 app 會把 token POST 給自己的後端來建立 session，這是常見的設計；也可能你的 callback URL 願意直接收 token。走哪條路不是重點，重點是一張有效的 token 進到了你的程式碼。

你的程式照常運作：呼叫 Google，Google 回答「這張 token 屬於 Alice」，你回了一張 session cookie。攻擊者現在就是 Alice。他沒有偷過她的密碼，也沒有破解任何簽章。他只是拿著一張合法發給自己的票，交給了一個從來不檢查「這張票發給誰」的系統。

你的程式沒有任何線索可以發現這件事。access token 是一種 **bearer** 憑證：誰持有，誰就能用。它的收件對象是那個要接受它的 API，不是你；而且它常常是 opaque 的，對你的 app 來說就是一串看起來像亂數的字串，讀不出內容。就算讀得出來，裡面的欄位也是資源伺服器在用的。沒有任何欄位寫著「發給這個 app、為了這次登入」。

把整條路徑攤開來看，每一步都是合法的：

```mermaid
sequenceDiagram
  autonumber
  participant A as Alice
  participant E as 攻擊者的 app<br/>（真的在 Google 註冊過）
  participant G as Google
  participant Y as 你的 app

  A->>E: 登入（走 Google 自己的同意畫面）
  E->>G: 拿 code 換 token
  G->>E: 發出 Alice 的 access token
  Note over E: token 本身是真的<br/>只是發出的對象是攻擊者
  E->>Y: 把這張 token 送進你的 app
  Y->>G: 這張 token 是誰的？
  G->>Y: 「Alice 的」
  Note over Y: 問題問對了，答案也對<br/>但關鍵的那一題沒人問：<br/>這張 token 當初發給誰？
  Y-->>E: 交出 Alice 的 session
```

上面的流程裡混進了兩個不同的問題，而那張 token 只能回答其中一個。

**驗證（authentication）** 回答「你是誰」。它建立的是身分。在海關出示護照，做的就是驗證。

**授權（authorization）** 回答「你可以做什麼」。它給出一項權限，而且可以完全不在乎你是誰。電影票就是授權：持票的人可以進晚上七點的三廳，收票員不會問你的名字，誰拿著票誰就進得去。

access token 就是那張電影票。OAuth 2.0 本身是一個授權協定：它負責發出存取資源用的票，從一開始就沒有被設計來告訴你持票的人是誰。把電影票當護照用，等於在一個不做任何身分保證的協定上，蓋出一套登入系統。攻擊者走進來的就是這道門，而這也是 OAuth 歷史上最老、傷害最大的錯誤之一。

你真正需要的是護照：一份寫著持有人是誰、註明發給哪個 app，而且可以由你自己查驗、不必單方面相信的文件。

補上這份文件的是 **OIDC（OpenID Connect）**。它是疊在 OAuth 2.0 上的一層薄薄的身分層，目的是用可驗證的方式回答「你是誰」。它在 access token 之外，另外交付一份獨立的東西：`id_token`。不過收到 `id_token` 本身不證明任何事，要通過驗證之後才算得上身分。第 6 節會逐個 claim 拆解它，包括那個能阻止「Alice 的 session 被交給陌生人」的欄位。

往下走之前，先把三個名詞定義清楚。OAuth 2.0 是一個開放標準（RFC 6749 加上後續的一系列規格），處理的是**委派授權**：讓一個 app 代表你做事，但從頭到尾拿不到你的密碼。OIDC 是疊在 OAuth 2.0 上的標準，補上的是**驗證**，也就是可驗證的身分。token 則是一串字串，可能讀不出內容、也可能有結構，由你信任的一方發出，代表一項被授予的權限，或一個關於身分的宣告。它是電影票還是證件，取決於你手上拿的是哪一種。

這樣還剩一個問題沒回答：如果 OAuth 2.0 不打算告訴你任何人是誰，它到底是為了什麼被設計出來的？

---

## 2. OAuth 2.0 到底解決了什麼問題？

想像 OAuth 出現之前的網路。有一個相片沖印網站，想讀取你 Google 帳號裡的照片來印。當時唯一可行的機制是：你把 Google 的帳號密碼輸入沖印網站，讓它用你的身分登入。

這一步會同時引爆四個獨立的災難，每一個都要講清楚。

1. **權限一次全開。** 沖印網站拿到密碼之後，可以讀你的信、刪你的檔案，還能改掉你日後救回帳號要用的復原設定。你原本只想讓它看照片。
2. **沒有期限，也無法只撤銷這一家。** 唯一的開關是改密碼，而改密碼會同時弄壞你給過密碼的其他每一個 app。
3. **你的祕密躺在別人的伺服器上。** 你信任過的每一個 app，都多了一個讓你的密碼外洩的地方。
4. **沒有人分得出是誰做的。** 沖印網站發出的流量，跟你自己發出的完全一樣。「你」跟「用你的名義行動的 app」之間，沒有任何區分方法。

OAuth 2.0 要解決的就是這件事：**讓第三方 app 取得有限的、可撤銷的存取權，而且從頭到尾看不到你的密碼。**

它的機制是用 token 來委派存取權。你的密碼不會經過沖印網站。你直接向本來就持有密碼的那一方（Google）驗證身分，然後由 Google 發一張 **token** 給沖印網站：一張範圍窄、有時效、可撤銷的票，內容是「持有者可以讀照片，其他不行，效期到星期二」。沖印網站永遠不會知道你的密碼。你撤銷這張票，你擁有的其他東西完全不受影響。它能碰到的範圍，就是你同意的那些，不會更多。

這裡的關鍵字是「委派」。你交出去的是一項明確、有限的權限，而不是靠共用帳密把整個身分借給對方。

數一下這個故事需要幾方：你、沖印網站、Google 那個核對密碼並發出票的櫃檯，以及最後收票放行的照片 API。一共四方。OAuth 裡的每一則訊息，都是這四方之中某兩方在對話，所以下一節先替它們一一命名。

---

## 3. 四個角色

試著把其中任何兩個角色合併，整件事就走不通。用沖印網站來示範。

它需要知道該抓誰的照片，假設身分這件事由它自己確認。那它就需要你的 Google 密碼，第 2 節的四個災難立刻全數回歸。要驗證一個人，驗證方必須是本來就保管那個人祕密的一方；對一個 Google 帳號來說，這樣的一方只有一個。

好，那它退出身分這一塊，交給 Google 查核。這時換照片 API 想加一層檢查，順便確認身分，理由聽起來合理：認得出人的門，總比只會讀卡的門安全。問題是它沒有東西可以認。抵達這個 API 的，是一個帶著票的 HTTPS 請求，由沖印網站的批次工作在凌晨三點送出，那時你早就關掉分頁了。使用者不在現場，沒有人可以驗。

所以是四份各自獨立的工作，OAuth 給每一份取了名字。用飯店來對照，比較容易記：

| 角色 | 是什麼 | 飯店對照 |
|---|---|---|
| **Resource Owner（資源擁有者）** | 擁有資料、有權授予存取的人。通常就是你。 | **房客**。這是你的住宿，誰能進你的房間由你決定。 |
| **Client（客戶端）** | 想代表擁有者取得存取權的第三方 app。 | 你授權替你辦事的**客房服務 app**。 |
| **Authorization Server（授權伺服器，AS）** | 受信任的一方：驗證擁有者的身分，並發出 token。 | **櫃檯**。先確認你是誰，再寫一張房卡給你。 |
| **Resource Server（資源伺服器，RS）** | 存放受保護資料的伺服器。收 token，交出資源。 | **門鎖**。它沒見過你，它只讀卡。 |

這張表裡有兩行，承載了協定大部分的設計重點。

Client 永遠不會被託付你的密碼。它跟櫃檯對話，身分驗證由櫃檯執行，Client 拿回來的是一張房卡。

Resource Server 不會重新驗證你是誰。門鎖對每一張有效的房卡都會開，不管拿卡的是誰。這解釋了兩件事：為什麼 access token 被偷是有價值的，以及為什麼 access token 沒辦法兼任身分證明。第 6 節會把後面這件事講完。

對應到這個專案：你正在讀的程式碼**就是 Client**，也就是要把整個流程正確走完的 relying party。`internal/mockidp` 扮演 Authorization Server，負責發 token。把同一個 Client 指向真實的 provider 時，改由 `internal/provider` 提供 Google 的 endpoint；它從環境變數讀取憑證，設定不完整就拒絕啟動。

```mermaid
flowchart LR
  RO["Resource Owner<br/>（你，使用者本人）"]
  C["Client<br/>（這個 app / relying party）"]
  AS["Authorization Server<br/>（櫃檯：驗證你是誰，<br/>發出 token）"]
  RS["Resource Server<br/>（門鎖：讀 token，<br/>交出資料）"]

  RO -->|"1 - 授予同意"| AS
  C -->|"2 - 向 AS 要 token<br/>（全程看不到密碼）"| AS
  AS -->|"3 - 發 token 給 Client"| C
  C -->|"4 - 帶著 token 呼叫"| RS
  RS -->|"5 - 回傳受保護的資料"| C
```

---

## 4. Authorization Code flow，一步一步走

OAuth 定義了好幾種 flow，也叫 grant type，每一種都是取得 token 的一套固定作法。這個專案實作的是 **Authorization Code flow**；只要你的 app 是代表一個登入中的人類做事，要用的就是它。整個流程有五個步驟，而且每一步看起來都有更省事的做法，所以照順序走，每一步都問一次：抄捷徑的代價是什麼。

**1. Client 把瀏覽器重導向到 AS。** 你的網站上不會出現密碼輸入框。你的程式把使用者的瀏覽器導向 AS 的 `/authorize` endpoint，帶著自己的 `client_id`、希望結果送回的 `redirect_uri`，以及請求的 `scope`，例如 `openid email`。在自己頁面上放表單可以少兩趟來回，為什麼還要把使用者送走？因為收 Google 密碼的頁面，必須由 Google 提供。任何其他做法都是第 2 節重演，只是換上登入表單的外皮。

**2. 使用者在 AS 自己的頁面上登入並同意。** 真正的身分驗證發生在這裡，你的 Client 全程看不到。這一步最誘人的捷徑是 iframe：把 Google 的登入頁嵌進自己的版面，使用者看起來就沒離開過你的網站。但這樣做等於把網址列藏起來，而網址列是瀏覽器視窗裡唯一一塊攻擊者偽造不了的區域。同時你也在訓練使用者：把 Google 密碼輸入一個看不出來源的框，是正常行為。

**3. AS 帶著 authorization code 重導向回來。** 瀏覽器回到你的 `redirect_uri`，帶著一個一次性、存活時間很短的值。它是一張兌換券，要拿去換 token，本身不是 token。

第 3 步是捷徑最誘人的地方。AS 已經驗證過使用者，也知道他同意了什麼，而且本來就要把瀏覽器導到你的 URL。直接把 access token 掛在那個 URL 上，一步完成，不行嗎？

不行，因為 URL 是整個 web 架構裡最容易外洩的地方。它會進瀏覽器的歷史紀錄，活得比分頁久，任何碰得到 profile 目錄的程式都讀得到。它會以明文進入每一台經手這個請求的伺服器與 proxy 的 access log，那些 log 保留多久，token 就躺多久。而當這個頁面向其他網站載入圖片或 script 時，瀏覽器可能把整串 URL 放進 `Referer` header，把你的 token 交給一個從頭到尾不在流程裡的第三方。

OAuth 早期真的有一種 grant type 這樣做，叫 implicit flow。它試著閃避一部分問題：把 token 放在 `#` 後面的 fragment 回傳，因為瀏覽器不會把 fragment 送給伺服器。但歷史紀錄照樣記下它，頁面上的每一支 script 也照樣讀得到。現行的建議是讓這個 flow 直接退場，不再修補。

所以現在穿過瀏覽器的，是一個單獨拿到也幾乎沒用的 code：只能用一次，效期一兩分鐘，從 log 裡撈到它的人也兌換不掉。

**4. Client 走 back channel 用 code 換 token。** 你的伺服器直接呼叫 AS 的 `/token` endpoint，送出 code，換回 access token；走 OIDC 的話，還會多一份 `id_token`。改讓瀏覽器發這個請求可以省一個來回，代價是放棄唯一一條攻擊者讀不到的通道：瀏覽器送出的東西，擴充功能看得到，devtools 看得到，任何混進頁面的 script 也看得到。

**5. Client 帶著 access token 呼叫 Resource Server**，拿到使用者同意分享的資料。

這五個步驟裡出現了六個詞，先定義清楚。**endpoint** 是伺服器上負責單一工作的 URL，像 `/authorize` 或 `/token`。**`redirect_uri`** 是 AS 把使用者送回去的那個 Client URL，code 就落在這裡；所以一個接受任意 `redirect_uri` 的 Client，等於誰來要 code 就發給誰。**`scope`** 是這次請求的權限集合。

另外三個詞描述訊息怎麼傳、能活多久。**front channel** 指經過瀏覽器的那段路：看得到、動得了手腳、由一連串重導向組成。**back channel** 是伺服器對伺服器的直接呼叫，瀏覽器完全接觸不到。敏感的步驟要走 back channel，這也是把第 3 步和第 4 步拆開的完整理由。

**refresh token** 會跟其他 token 一起回來，效期比較長，用途是換一張新的 access token，不必再把使用者拉回去重新登入。這個專案會輪替 refresh token：`internal/oauth` 的 `Refresh` 回傳 provider 送回來的 refresh token，它的 doc comment 要求呼叫端存下這張新的、丟掉自己傳進去的那張。

順著 `redirect_uri` 補一個現況說明。這個 repo 在 `internal/redirect` 提供了一份精確比對的 allowlist，但 `internal/oauth/flow.go` 開頭的 package doc 明確寫著：這份 allowlist 還沒有接進 flow 引擎。這留下什麼缺口，第 2 章會談。

到這裡，code 對竊取者來說幾乎沒有價值。「幾乎」兩個字是這句話的重點，下一節就在處理剩下的那一點距離。

---

## 5. 三道防線，外加一道

第 4 節的流程是完整的 OAuth，同時也是可以被完整攻破的 OAuth。它有三個洞，各自有一個參數剛好堵住；另外還有第四道防線，對付的是原始規格當年沒預想到的情境。以下每一項都從會壞在哪裡講起。

### `state`

第 0 章整個範例講的就是這件事，從它的結尾接下去。攻擊者用自己的帳號取得一張真的 authorization code，想辦法讓你的瀏覽器把它送進你的 callback，結果你拿到的 session 綁在他的帳號上。

`state` 補上的是一個只有你的 app 才有條件知道的事實：哪個瀏覽器啟動了哪一次 flow。Authorization Server 不會檢查這個值。它在第 1 步收到一串不透明的字串，原封不動帶著，第 3 步再原樣還給你。最後那個比對只能由你來做，你不做也不會有任何錯誤、警告，或紅掉的測試。

這個比對有兩個實作細節可以參考。`internal/state` 產生 32 個隨機 byte，偽造的人要猜的是 256 bit。`ConstantTimeEqual` 包裝 `crypto/subtle`，錯誤的值不論前面對中幾個 byte，失敗花的時間都一樣，攻擊者沒辦法逐 byte 試出正確值。這個函式的 doc comment 誠實寫出限制：長度不同會提前返回，所以長度本身不是祕密。`Flow.Finish` 在碰那張 code 之前就先做這個檢查，不符就回傳 `state mismatch: possible CSRF`。

### PKCE

把同一個 flow 搬到手機上。

手機 app 保不住 client secret。任何被編進 binary 的東西，下載這個 app 的人都取得出來，所以它是一個 **public client**：向 token endpoint 表明身分時，手上只有一個從來就不是祕密的 `client_id`。callback 走的是自訂 URL scheme，例如 `yourapp://callback`，而在舊一點的行動平台上，沒有機制阻止另一個 app 註冊同一個 scheme。

於是同一台裝置上的惡意 app 拿到了你的 authorization code，而它需要的就只有這個。它用這張 code 加上你公開的 `client_id` 呼叫 `/token`，兩樣它都有，AS 就把使用者帳號的整組 token 發給它。使用者這邊只看到登入失敗，再試一次；畫面上沒有任何說明。

同樣的問題不只出現在手機上。放在 query string 裡的 code，可能從 `Referer` header 漏出去，可能經過共用的 proxy，也可能流進某條沒人當成攻擊面的 log 收集管線。不管從哪裡漏，單靠 code 就足夠了，因為 token endpoint 分不出「啟動 flow 的 app」和「偷走結果的 app」。

**PKCE（Proof Key for Code Exchange，RFC 7636，唸作 "pixy"）** 讓 token endpoint 有辦法分辨。重導向之前，Client 先產生一個隨機祕密，叫 **code_verifier**，只放在記憶體裡，絕不進瀏覽器。第 1 步送出去的只有它的雜湊值：`BASE64URL(SHA256(code_verifier))`，稱為 **code_challenge**，並標註方法名 **S256**。到第 4 步兌換 code 時，才送出原始的 verifier。AS 對收到的 verifier 重新計算雜湊，和先前存下的 challenge 比對。

竊取者手上有 code，也有 challenge，因為 challenge 同樣經過瀏覽器。但 SHA-256 無法反推，他生不出對應的 verifier，兌換就會失敗。

剩下唯一會輸的方式，是 `plain`。RFC 7636 另外定義了這個方法：challenge 直接等於 verifier，不做雜湊，當年是為了算不動 SHA-256 的裝置而加的。只要系統任何一處接受 `plain`，看過 challenge 的人就等於拿到 verifier，也就是拿到全部的祕密。有能力改寫 authorization request 的攻擊者可以主動觸發：把 `code_challenge_method` 改成 `plain`，challenge 換成他自己選的值，防線就消失了，而 flow 表面上照常成功。結論很單純：只提供 S256。

`internal/pkce` 把這個結論做進結構。`New()` 回傳的 `Pair`，`Method` 欄位是字面值 `"S256"`，而且整個 package 裡沒有任何參數、選項或建構子能做出 `plain` 的 pair。降級不是被勸阻，是根本做不到。`TestChallengeMatchesRFC7636Vector` 用 RFC 附錄 B 的官方測試向量驗證推導過程，確認雜湊算得正確，而不只是有算。在 flow 引擎裡，`Flow.Start` 用 `oauth2.S256ChallengeOption` 附上 challenge，`Flow.Finish` 用 `oauth2.VerifierOption` 送回 verifier。

```mermaid
sequenceDiagram
  autonumber
  participant Y as 你的 app
  participant AS as Authorization Server
  participant M as 竊取者<br/>（拿著偷來的 code）

  Note over Y: Start()：產生 code_verifier，<br/>只放在記憶體裡
  Y->>AS: /authorize（client_id、<br/>code_challenge = S256(verifier)）
  Note over AS: 把 challenge 跟即將發出的 code<br/>存在一起
  AS-->>Y: 帶著 code 重導向回來
  Note over M: 在這裡攔走 code
  M->>AS: POST /token（code、client_id）
  AS-->>M: 拒絕：沒有 verifier，<br/>SHA-256 也無法反推
  Y->>AS: POST /token（code、code_verifier）
  Note over AS: SHA256(verifier) == 存下的 challenge？
  AS->>Y: access_token + id_token
```

### `nonce`

一份合法簽發的 `id_token`，有什麼機制防止它被使用第二次？

token 本身沒有這種機制。它的設計就是自足的：由 AS 簽章，任何拿到對應公鑰的人都能驗，而且在過期之前隨時驗得過。簽章驗證的任何一個環節，都不會問「這是不是第一次有人出示它」。

假設攻擊者截到了一份。可能來自某份記下 request body 的 log、一台共用的電腦，或一個權限開太大的瀏覽器擴充功能。他拿這份 token，對你的 Client 發起一次全新的登入。簽章驗證通過，因為 AS 真的簽過它。issuer 相符，因為發行者確實是你信任的那一家。audience 相符，因為這份 token 一開始就是發給你的 app 的。它也還沒過期。你做的每一項檢查都通過，而這份 token 正在被重放使用。

`nonce` 補洞的方式，是把每份 token 綁定到單獨一次登入嘗試。你的 Client 為每個請求產生一個猜不出來的值，在第 1 步送出；AS 把它複製進 `id_token`，成為一個 claim；你驗完 token 之後，拿這個 claim 和你為**這一次**登入產生的值比對。被重放的 token 帶的是舊的 nonce，比對會失敗。

這裡的順序有意義。nonce 要在簽章驗證**之後**才檢查，因為簽章還沒確認之前，claim 只是攻擊者可以自由填寫的文字。`Flow.Start` 用產生 `state` 的同一個 `state.NewRandomString` 產生 nonce，再透過 `oidc.Nonce` 帶進請求。`Flow.Finish` 等 `verifier.Verify` 回來之後才呼叫 `oidcverify.CheckNonce`，而 `CheckNonce` 對任一邊的空值都直接判失敗，不把「缺席」當成「相符」。nonce 不存在，代表重放防護從未生效，這跟檢查通過是兩回事。

這一小節有個結構性的原因，需要多停一下。JWT 函式庫確認的是 token 是真的；把 token 綁到**你的**這次請求，則完全留給呼叫端。這種縫隙，就是這個 repo 要補的那一類。

### callback 上的 `iss` 檢查

如果你的 app 永遠只跟一台 Authorization Server 往來，這一小節的攻擊對你不成立。接上第二台，就成立了。

假設你的 Client 支援兩家 provider。攻擊者控制其中一家，或已經入侵它。他在那一家啟動一次 flow，回應送到的 callback URL，和你另一家 provider 用的是同一個。如果你的 Client 沒有記住這次 flow 是從哪台 AS 開始的，它就會把 code 送到錯誤的 token endpoint，而且連同它為那個 endpoint 保管的 client 憑證一起送出。攻擊者的伺服器就這樣拿到了你在誠實那家 provider 的憑證。

反方向也一樣：從誠實 provider 拿到的 code，被送去攻擊者的 token endpoint。兩個方向都是 **mix-up 攻擊**，根本原因相同：傳統的 callback 只帶 `code` 和 `state`，完全沒有標明這個回應是誰送的。

RFC 9207 補上這個標記。AS 在 callback 裡多帶一個 `iss` 參數，Client 在對 code 做任何事之前，先比對它和這次 flow 啟動時的 issuer 是否一致。

這個比對由 `oidcverify.CheckIssuer` 執行，用常數時間，而且在兩種該擋的情況下都 fail closed（有疑慮就停下）。你這端沒設定 issuer，算錯誤，不會變成被默默跳過的檢查；callback 裡缺了 `iss`，flow 直接停止，不會被當成沒事放行。`Flow.Finish` 在 `state` 比對之後立刻呼叫它，所以配錯對象的 code 到不了兌換那一步。「安全參數不見時，把它當成停下來的理由，而不是不設防繼續走的理由」，這個原則可以直接搬去自己的專案。

四道防線都就位之後，這個專案實際執行的流程如下，和 `internal/oauth/flow.go` 可以逐行對照：

```mermaid
sequenceDiagram
  autonumber
  participant U as 使用者（瀏覽器）
  participant C as Client（這個 app）
  participant AS as Authorization Server

  Note over C: Start()：產生 state、nonce，<br/>加上一組 PKCE verifier/challenge（S256）
  C->>U: 重導向到 /authorize<br/>（client_id、redirect_uri、scope、<br/>state、nonce、code_challenge）
  U->>AS: 跟隨重導向
  AS->>U: 登入 + 同意頁面
  U->>AS: 完成身分驗證並同意
  AS->>U: 重導向到 redirect_uri<br/>（code、state、iss）
  U->>C: 送達 callback 參數
  Note over C: Finish()：state 不符就拒絕（CSRF）<br/>iss 不符就拒絕（mix-up，RFC 9207）
  C->>AS: POST /token（code + PKCE code_verifier）
  AS->>C: access_token + id_token（+ refresh_token）
  Note over C: 用 go-oidc 驗證 id_token 的簽章/aud/iss/exp<br/>再比對 nonce（防重放）
  C->>C: 儲存 token（0600 檔案）；Subject = id_token.sub
```

---

## 6. OIDC 補上的那一塊：`id_token`

第 5 節的每一道防線，保證的都是同一件事：在你的 callback 收尾的這次 flow，就是你的 app 啟動的那次。至於使用者是誰，它們一個字也沒說。第 1 節已經示範過，只保證前者是不夠的。

回頭看第 1 節的攻擊者實際做了什麼。他根本沒碰你的 flow。他自己那次 flow 從頭到尾誠實走完，成品再從另一個入口交給你的 app，一路上沒有 callback 需要 `state` 保護、沒有換 token 的動作讓 PKCE 綁定，也沒有 `iss` 參數可以比對。你的 app 拿到的是一張已經完成流程的票，然後被要求從它推導出結論。

要下這個結論，你需要一份自己讀得懂、也驗得了的文件。

`id_token` 就是那份文件。它是一個 **JWT（JSON Web Token）**：一份 JSON payload，用 AS 的私鑰簽章；任何持有對應公鑰的人，都能確認兩件事：這份 token 是那個 AS 發的，以及發出之後沒有任何一個 byte 被改過。AS 把這些公鑰做成 JWKS，發布在一個 well-known URL 上。和 access token 不同，`id_token` 就是設計給 Client 讀的，它的任務是說明剛剛通過驗證的人是誰。

從收到 `id_token` 到把它當成身分，中間隔著五項檢查。跳過任何一項，都會打開一個真實的攻擊：

| 檢查 | 它確立什麼 | 跳過會放行什麼 |
|---|---|---|
| **簽章** | 這份 token 由 AS 發出，內容事後沒有被改過。 | 任何人都能自己寫一份宣稱是 Alice 的 JSON 交給你。 |
| **`iss`** | 它來自你信任的 issuer。 | 來自你根本沒打算接受的 provider 的 token，被當成可信的通過。 |
| **`aud`** | 它是發給**你**的，欄位裡是你的 `client_id`。 | 發給別的 app 的 token，被你當成自己的接受。 |
| **`exp`** | 它還在效期內。 | 被截走的 token 永久有效，帳號都易主了它還能用。 |
| **`nonce`** | 它屬於**這一次**登入嘗試。 | 第 5 節講的重放。 |

表中 `aud` 那一列，就是把第 1 節收尾的檢查。

第 1 節那個攻擊者的 `id_token`，如果他轉交過來，`aud` 欄位寫的是他自己的 `client_id`，因為 AS 就是發給他的 app 的。你的檢查讀到這個欄位，單憑它就能拒絕這份 token。他改不了這個欄位，因為簽章涵蓋整份 payload；他也沒辦法讓 AS 發一份 `aud` 是你的 token，因為那需要用你的 `client_id` 完成一次他從未啟動的 flow。第 1 節你的程式漏問的那個問題，這張票發給誰，其實有明確的欄位名、有值，寫成檢查也只有一行。

簽章驗證不要自己刻，手刻是密碼學實作最容易出致命錯誤的地方，所以這個專案不刻。`cmd/oauthclient/main.go` 用 `provider.Verifier(&oidc.Config{ClientID: clientID})` 建立 verifier，由 `coreos/go-oidc` 抓取 JWKS，處理簽章、`iss`、`aud`、`exp`。

函式庫留給呼叫端的是綁定的部分，這就是 `internal/oidcverify` 存在的理由。這個 package 剛好只有兩個函式：`CheckNonce` 和 `CheckIssuer`。全部檢查通過之後，`Flow.Finish` 才會把 `idt.Subject` 讀進 `Result.Subject`。這個值就是 `sub` claim，是「你是誰」最穩定的答案；它來自 `id_token`，不是 access token 裡的任何欄位。

這個 repo 還有一處把同一課寫進了型別。`go run ./cmd/oauthclient -mode m2m` 執行的是 Client Credentials grant：app 用自己的身分驗證，整個交換過程沒有任何人類參與。不會開瀏覽器，也不會拿到 `id_token`，因為沒有人可以被描述。

`internal/clientcreds` 讓這個「沒有」成為永久的事實。它的 `Result` 只有 `AccessToken`、`TokenType`、`Expiry`，沒有 `Subject`，也沒有可以被誤讀成登入的 `IDToken` 欄位，而 `TestResult_hasNoUserIdentity` 用測試保證這一點不會改變。沒有發生過身分驗證的地方，程式碼就不提供任何長得像身分的東西。

整套模型到這裡完整了，每一個零件都是從它要解決的麻煩開始建起來的。第 2 章把同樣的零件拆開來檢查。

九個 footgun，一次講一個。每一個都從你很可能就會寫出來的那個版本開場，接著走一遍能打穿它的攻擊，最後把修正方式和 repo 裡的一支測試放在一起看：那支測試對出貨版的程式碼發動同一個攻擊，並要求它拒絕。其中好幾個 footgun，是知名函式庫允許你無聲跳過的檢查；第一個就是你剛讀完的 `id_token` 驗證。

**→ [第 2 章：各種 footgun，以及它們是怎麼被防住的](./02-footguns.md)**

---

<!-- nav -->
[English](../en/01-concepts.md) · **繁體中文**
[« 上一章：00-overview](./00-overview.md) · [index](../README.md) · [下一章：02-footguns »](./02-footguns.md)
