<!-- nav -->
[English](../en/01-concepts.md) · **繁體中文** · [简体中文](../zh-Hans/01-concepts.md)
[« 00-overview](./00-overview.md) · [index](../README.md) · [下一章：02-footguns »](./02-footguns.md)

# 第 1 章：OAuth 2.0 與 OIDC，從問題長出來的觀念

這一章假設你會寫程式，但沒實作過 OAuth 或 OIDC。每個觀念都從「它當初是為了修什麼」開始講，讀完之後，這個專案其餘的原始碼你都能看懂每一行為什麼要寫在那裡。名詞第一次出現時會就地解釋。

---

## 1. token 拿到了，這樣算登入嗎？

你上週把「使用 Google 登入」接起來了。使用者按下按鈕、跳到 Google、選好帳號、按下同意，瀏覽器再跳回你的 `/callback`。程式跑完，你手上多了一串字，叫 access token。

看起來一切都對。使用者真的證明過自己是誰，Google 也真的說了好，你也真的拿到了東西。

於是你很自然地往下寫：token 到手，就代表有人登入了。你拿它去問 Google 這是誰的帳號，再幫那個人開一個 session。

我們來看看這樣會發生什麼事。

假設有個攻擊者，他自己也寫了一個 app。這個 app 沒有一處是假的：在 Google 註冊過，有自己的 `client_id`，要的權限跟你要的一模一樣。使用者 Alice 到他那邊登入，是她自己按的，同意畫面也是 Google 自己跳出來的。他的伺服器因此收到一張貨真價實、屬於 Alice 的 access token。

接著他把這張 token 送進你的 app。

送法不只一種。你的手機端可能會把 token 貼回自己的後端來換 session，這是很常見的設計；也可能你在 callback 上就直接收 token。走哪條路不是重點，重點是一張有效的 token 進到了你的程式裡。

你的程式照平常的邏輯走。拿 token 去問 Google，Google 回答「這是 Alice 的」，你就發了一張 session cookie 出去。攻擊者現在就是 Alice。他沒有偷密碼。他沒有破解任何簽章。他只是把一張合法發給他的票，投進了一個從來不看收件人的投遞口。

你的程式沒辦法察覺。access token 是**持有即有效**的憑證，誰拿著誰就能用；它要交給的對象是那個會收下它的 API，不是你。很多時候它就是一串看不出結構的亂碼，你根本讀不動；就算讀得動，裡面寫什麼也是資源伺服器的事。上面沒有任何一個欄位在說：這是發給**你這個 app**、為了**這一次登入**用的。

把剛才那條路整個攤開來看，會發現每一步都合法：

```mermaid
sequenceDiagram
  autonumber
  participant A as Alice
  participant E as 攻擊者的 app<br/>（真的有在 Google 註冊）
  participant G as Google
  participant Y as 你的 app

  A->>E: 登入（同意畫面是 Google 自己跳的）
  E->>G: 拿 code 換 token
  G->>E: 發出屬於 Alice 的 access token
  Note over E: 這張票完全合法<br/>只是它是發給攻擊者的
  E->>Y: 把這張 token 送進你的 app
  Y->>G: 這張 token 是誰的？
  G->>Y: 「是 Alice 的」
  Note over Y: 問題問對了，也答對了<br/>但沒有人在問：<br/>這張票原本是發給誰的？
  Y-->>E: 發出 Alice 的 session
```

這裡有兩個問題被攪在一起了，而那張 token 只回答得了其中一個。

**認證（authentication）** 回答的是*「你是誰」*。它要建立的是身分。出入境時查驗護照，就是在做這件事。

**授權（authorization）** 回答的是*「你可以做什麼」*。它給的是一項權限，而且完全不必知道你是誰。悠遊卡就是這種東西：卡片不記名，誰拿著誰就能刷過閘門，閘門也不會抬頭問你叫什麼名字。

access token 就是那張悠遊卡。OAuth 2.0 本身是授權協定，它發的是通行用的票，一開始就沒打算告訴你持票的人是誰。把票當成證件用，就是上面那個攻擊者走進來的那道門。你會在一個對身分不做任何保證的協定上面，蓋出一套登入系統。這是 OAuth 世界裡最老、也最痛的錯誤之一。

你真正需要的是那張證件。上面要寫著這個人是誰，要註明它是發給哪一個 app 的，而且要能讓你自己驗，而不是只能選擇相信。

補上這張證件的，就是 **OIDC（OpenID Connect）**。它是疊在 OAuth 2.0 上面的一層薄薄的身分層，專門用可驗證的方式回答「你是誰」。做法是在存取用的票之外，另外發一份獨立的文件：`id_token`。但收到不等於驗過。`id_token` 要先驗過才算得上身分證明；第 6 節會把它拆到欄位層級，包括那個能擋下「Alice 的 session 被交給陌生人」的欄位。

三個名詞先釘住。OAuth 2.0 是一份開放標準（RFC 6749 以及後續一系列規格），處理的是**委派授權**：讓一個程式代替你行事，但拿不到你的密碼。OIDC 疊在它上面，補的是**認證**，也就是可驗證的身分。至於 token，它就是一串字，可能是亂碼、也可能有結構，由一個你信任的一方發出來，代表「某項權限被授予了」，或是「某個人是誰」。是票還是證件，看你手上拿的是哪一張。

那就還剩一個問題沒回答：如果 OAuth 2.0 不打算告訴你任何人是誰，它當初到底是為了什麼而生？

---

## 2. OAuth 2.0 到底解決了什麼問題？

回到還沒有 OAuth 的年代。有個線上沖印網站，想把你 Google 帳號裡的照片抓過去印。當時能用的辦法只有一個：你把 Google 的帳號密碼打進沖印網站，讓它用你的身分登入。

這一步會同時炸開四件事，每一件都值得講清楚。

1. **一交出去就是全開。** 拿到密碼，沖印網站就能讀你的信、刪你的檔案，還能改掉你日後想拿回帳號時要用的救援設定。你本來只想讓它看照片。
2. **沒有到期，也沒辦法只收回這一個。** 想切斷只有一招：改密碼。你一改，其他給過同一組密碼的服務會一起壞掉。
3. **你的祕密現在放在別人的機器上。** 你信任過的每一個服務，都變成你的密碼可能外洩的一個地方。
4. **出事查不出是誰做的。** 沖印網站發出來的流量，跟你本人發的長得一模一樣。沒有人分得出「你」和「一個代替你行動的程式」。

OAuth 2.0 就是為了拆掉這四顆炸彈而存在的：**讓第三方程式拿到有限、可撤銷的存取權，而且從頭到尾看不到你的密碼。**

它的做法是用 token 委派存取權。密碼不再交給沖印網站，你改成直接去跟本來就保管密碼的那一方（Google）證明自己，再由 Google 發一張 **token** 給沖印網站：範圍很窄、有時效、隨時可以收回，上面寫的是「持有者可以讀照片，只能讀照片，到星期二為止」。網站從頭到尾學不到你的密碼。你把這張票撤掉，其他東西一樣都不會壞。它碰得到的範圍，就是你點頭答應的那一塊。

真正吃重的是「委派」這兩個字。你交出去的是一項講清楚範圍的權限，不是把自己的身分借給它用。

回頭數一下這個故事裡站了幾個角色：你、沖印網站、Google 那個核對密碼並開票的櫃檯，還有最後收票放行的照片 API。四個。OAuth 裡的每一則訊息，都是這四個之中的某一個在跟另一個講話，所以下一節會停下來，先給他們名字。

---

## 3. 四個角色

把其中任何兩個併起來，故事就走不下去了。看沖印網站自己試一次。

它得知道要抓誰的照片，所以假設這件事由它自己認定。那它就需要你的 Google 密碼，第 2 節那四顆炸彈原封不動全部回來。誰來核對一個人類，誰就得是本來就保管那個人祕密的一方，而一個 Google 帳號，這樣的一方只有一個。

好，那它不碰身分這塊，交給 Google 去核對。現在換照片 API 想多做一手，順便也確認一下身分，理由聽起來很順：一扇認得臉的門，總比一扇只讀卡的門強。可是它沒有臉可認。抵達那個 API 的，是一個帶著票的 HTTPS 請求，由沖印網站的排程任務在凌晨三點發出，那時你早就把分頁關了。人不在現場。

四份各自獨立的工作，OAuth 給了它們各自的名字。換成住飯店的版本比較好記：

| 角色 | 是什麼 | 飯店 |
|---|---|---|
| **Resource Owner（資源擁有者）** | 擁有資料、能授予存取權的那個人。通常就是你。 | **房客**。住的是你的，誰能進你的房間也由你決定。 |
| **Client（客戶端）** | 想代表擁有者取得存取權的第三方應用程式。 | 你放行去替你辦事的**客房服務 app**。 |
| **Authorization Server（授權伺服器，AS）** | 對擁有者做認證、並發出 token 的受信任一方。 | **櫃檯**。先確認你是誰，再幫你寫一張房卡。 |
| **Resource Server（資源伺服器，RS）** | 存放受保護資料的伺服器。它收票，然後把資源給出去。 | **門鎖**。它沒見過你。它只讀卡。 |

這張表裡有兩行，扛著協定大半的重量。

Client 從頭到尾不會被託付你的密碼。它跟櫃檯講話，櫃檯做身分核對，回到 Client 手上的是一張房卡。

Resource Server 不會重新確認你是誰。門鎖對任何一張有效的房卡都會開，不管當下拿著它的是誰。這就是為什麼一張被偷走的 access token 值得偷，也是為什麼 access token 兼不了身分證明。第 6 節會把這個念頭講完。

換成這個專案的說法：你正在讀的程式碼**就是 Client**，那個得把整趟 flow 正確驅動完的 relying party。`internal/mockidp` 扮演 Authorization Server，token 由它發。把同一個 Client 指向線上的 provider，就換成 `internal/provider` 給出 Google 的 endpoint，它從環境變數讀憑證，設定沒配齊就拒絕啟動。

```mermaid
flowchart LR
  RO["Resource Owner<br/>（你，這個人類）"]
  C["Client<br/>（這個應用程式 / relying party）"]
  AS["Authorization Server<br/>（櫃檯：確認你是誰，<br/>發出 token）"]
  RS["Resource Server<br/>（門鎖：讀 token，<br/>把資料給出去）"]

  RO -->|"1 - 授予同意"| AS
  C -->|"2 - 向 AS 索取 token<br/>（永遠看不到密碼）"| AS
  AS -->|"3 - 發出 token 給 Client"| C
  C -->|"4 - 帶著 token 呼叫"| RS
  RS -->|"5 - 回傳受保護的資料"| C
```

---

## 4. Authorization Code flow，一步一步走

OAuth 定了好幾種 flow，也叫 grant type，就是取得 token 的各種配方。這個專案實作的那一種，也是只要你的 app 要代表一個已登入的人類行事就該拿來用的那一種，是 **Authorization Code flow**。它有五步。每一步看起來都像還能再省一點，所以照順序走，每走一步就問：抄那條近路要付什麼代價。

**1. Client 把瀏覽器重導向到 AS。** 你的網站上不會冒出密碼欄位。你的程式把使用者的瀏覽器送去 AS 的 `/authorize`，帶上自己的 `client_id`、希望答案送回哪裡的 `redirect_uri`，還有要請求的 `scope`，例如 `openid email`。既然在自己頁面上放個表單可以少兩趟來回，何必把使用者送走？因為收 Google 密碼的那一頁，必須由 Google 自己送出來。其他做法都是第 2 節重演一次，只是這回打扮成登入表單。

**2. 使用者在 AS 自己的頁面上登入並同意。** 真正的認證發生在這裡，而你的 Client 一點都看不到。這裡最誘人的省事做法是 iframe：把 Google 的登入畫面塞進你自己的版面，使用者看起來就沒離開過。這麼做等於把網址列藏起來，而網址列剛好是瀏覽器視窗裡攻擊者畫不出來的那一塊。你同時也教會了你的使用者：把 Google 密碼打進一個來歷不明的框框，是正常的。

**3. AS 帶著一張 authorization code 導回來。** 瀏覽器落在你的 `redirect_uri` 上，網址裡帶著一個一次性、短命的值：一張你拿去兌換 token 的兌換券，它本身不是 token。

第 3 步是最想抄近路的地方。AS 已經認證過使用者，也知道他核准了什麼，而且它本來就要把瀏覽器送去你的網址。那把 access token 直接掛在那個網址上收工，不行嗎？

因為網址是整個 web stack 裡最會漏的一個面。它會進瀏覽器歷史紀錄，活得比分頁久，任何摸得到 profile 目錄的東西都讀得到。它會進每一台處理過這個請求的伺服器和代理伺服器的存取日誌，明文的，那個團隊的日誌留多久它就躺多久。而當它載入的那一頁去別處抓一張圖或一支 script 時，瀏覽器可能把整串網址塞進 `Referer` 標頭，把你的 token 交給一個從來不在這趟 flow 裡的對象。

OAuth 以前真的有一種 grant type 這樣做，叫 implicit flow。它想閃掉一部分問題，把 token 放在 `#` 後面的 fragment 裡回傳，那一段瀏覽器不會送給伺服器。歷史紀錄照樣留下它，頁面上每一支 script 照樣讀得到。現行的指引直接讓這個 flow 退場，沒有再繼續補它。

現在穿過瀏覽器的，是一張自己幾乎一文不值的 code：只能用一次，活個一兩分鐘，而且從日誌裡把它撈出來的人兌不掉它。

**4. Client 走 back channel 拿 code 換 token。** 你的伺服器直接呼叫 AS 的 `/token`，把 code 送過去，換回一張 access token，走 OIDC 的話還有一份 `id_token`。改讓瀏覽器去打這一通可以省一趟，代價是賠掉唯一一條攻擊者讀不到的通道。瀏覽器送出去的東西，擴充套件看得到，devtools 看得到，任何混進那一頁的 script 也看得到。

**5. Client 帶著 access token 去呼叫 Resource Server**，總算拿到使用者答應分享的那份資料。

從這五步裡挑六個詞釘住。**endpoint（端點）** 是伺服器上做單一件事的一個網址，像 `/authorize` 或 `/token`。**`redirect_uri`** 是 AS 把使用者送回去的那個 Client 網址，code 就落在這裡，所以一個什麼值都收的 Client，等於誰來要就把 code 給誰。**`scope`** 是正在請求的那組權限。

另外三個講的是訊息怎麼走、能活多久。**front channel（前端通道）** 就是瀏覽器：看得見、動得了手腳、由一串重導向串起來。**back channel（後端通道）** 是伺服器對伺服器的直接呼叫，瀏覽器完全看不到。敏感步驟走後者。把第 3 步和第 4 步拆開的全部理由就在這裡。**refresh token** 跟其他 token 一起回來，效期較長，用來換一張新的 access token，不必再把使用者拖去重登一次。這個專案會做輪替：`internal/oauth` 的 `Refresh` 會把 provider 送回來的那張 refresh token 原樣回傳，而它的 doc comment 要求呼叫端存下這一張、丟掉自己傳進去的那張。

趁 `redirect_uri` 還在眼前，補一個但書。這個 repo 在 `internal/redirect` 附了一份精確比對的 allowlist，而 `internal/oauth/flow.go` 開頭的 package doc 白紙黑字寫著：這份 allowlist 還沒接進 flow 引擎。這留下什麼缺口，第 2 章會講。

所以這張 code 對小偷來說幾乎沒用。「幾乎」這兩個字在那句話裡是真的有在做事的，而下一節就是它掙來的地方。

---

## 5. 三道防線，外加一道

第 4 節那副骨架是完整的 OAuth，也是完全打得穿的 OAuth。它有三個洞。每個洞各有一個參數剛好補上，另外還有第四道防禦，補的是原始規格當年沒料到的狀況。下面每一項都從「壞掉的地方」開始講。

### `state`

第 0 章整個例子講的就是這個，所以從那裡收尾的地方接下去。攻擊者用自己的帳號弄到一張貨真價實的 authorization code，讓你的瀏覽器把它送進你的 callback，你的 session 回來時就掛在他的帳號上。

`state` 提供的，是一件只有你的 app 有位置知道的事實：哪個瀏覽器啟動了哪一趟 flow。Authorization Server 從不檢查這個值的內容。它在第 1 步收下一串不透明的字串，一路帶著，第 3 步再把同一串原樣還你。另一端那個比對，做或不做都只有你說了算，而不做它不會有錯誤、不會有警告，也不會有測試變紅。

這個比對有兩個細節值得抄走。`internal/state` 抽 32 個隨機 byte，所以偽造的人要猜 256 bit。而 `ConstantTimeEqual` 包了 `crypto/subtle`，錯的值不管前面對上幾個 byte 都花一樣久才失敗，攻擊者也就沒機會一個 byte 一個 byte 把它試出來。那個函式的 doc comment 老實標出了限制：長度不同時會提前短路，所以長度本身沒有被藏起來。`Flow.Finish` 在完全還沒碰到那張 code 之前就先跑這個檢查，不合就回 `state mismatch: possible CSRF`。

### PKCE

把同一趟 flow 搬到手機上。

手機 app 藏不住 client secret。你編進 binary 的任何東西，任何下載得到它的人都挖得出來，這讓它成為一個 **public client**：向 token endpoint 表明身分時，手上只有一個本來就不算祕密的 `client_id`。callback 是透過自訂 URL scheme 回來的，`yourapp://callback`，而在比較舊的行動平台上，沒有任何東西攔得住第二個 app 去註冊同一個 scheme。

現在，同一台裝置上的惡意 app 握著你的 authorization code。它要的就只有這個。它拿這張 code 和你那個公開的 `client_id` 去打 `/token`，兩樣它本來就有，AS 就把那個使用者帳號的整套 token 交給它。使用者看到登入失敗，重試一次。畫面上沒有任何一句話說明剛剛發生了什麼。

同樣的形狀在手機以外也會出現。躺在 query string 裡的 code 會從 `Referer` 標頭漏出去，會從共用的代理伺服器漏出去，也會從某條沒人把它當成攻擊面的日誌收集管線漏出去。不管從哪漏，光有 code 就夠了，因為 token endpoint 沒有辦法分辨「啟動這趟 flow 的 app」和「偷走它答案的 app」。

**PKCE（Proof Key for Code Exchange，RFC 7636，唸作 "pixy"）** 給了它辦法。重導向之前，Client 先生一個隨機祕密叫 **code_verifier**，留在記憶體裡，絕不讓它靠近瀏覽器。第 1 步送出去的只有 `BASE64URL(SHA256(code_verifier))`，也就是 **code_challenge**，並標上方法名 **S256**。等到第 4 步兌換 code，才把原始的 verifier 送出去。AS 對收到的值重算雜湊，跟它先前存下的 challenge 比對。

小偷手上有 code，也有 challenge，因為那個一樣穿過了瀏覽器。SHA-256 倒推不回去，他生不出 verifier，兌換就失敗。

只剩一種輸法。RFC 7636 另外定義了一個 `plain` 方法，challenge 直接等於 verifier，不做雜湊，當初是為了那些算不動 SHA-256 的裝置而加的。只要有任何一端接受 `plain`，看得到 challenge 的人就等於拿到了 verifier，而那就是全部的祕密。有能力改寫 authorization request 的攻擊者可以硬把它壓下去：把 `code_challenge_method` 改成 `plain`，challenge 換成他挑的值，防禦就這樣蒸發，而 flow 照樣會成功。只提供 S256。

`internal/pkce` 把這件事做進了結構裡。`New()` 回傳的 `Pair`，`Method` 是字面值 `"S256"`，而整個 package 裡沒有任何參數、選項或建構函式生得出一個 `plain` 的 pair。降級這條路是走不通，不是不建議走。`TestChallengeMatchesRFC7636Vector` 拿 RFC 附錄 B 的官方測試向量去驗那個推導，所以雜湊是確認算對，不只是有算。在 flow 引擎裡，`Flow.Start` 用 `oauth2.S256ChallengeOption` 把 challenge 掛上去，`Flow.Finish` 用 `oauth2.VerifierOption` 把 verifier 送回去。

```mermaid
sequenceDiagram
  autonumber
  participant Y as 你的 app
  participant AS as Authorization Server
  participant M as 小偷<br/>（握著偷來的 code）

  Note over Y: Start()：產生 code_verifier，<br/>只留在記憶體裡
  Y->>AS: /authorize（client_id、<br/>code_challenge = S256(verifier)）
  Note over AS: 把 challenge 跟它<br/>即將發出的 code 存在一起
  AS-->>Y: 帶著 code 導回來
  Note over M: 在這裡把 code 攔走
  M->>AS: POST /token（code、client_id）
  AS-->>M: 拒絕：沒有 verifier，<br/>而 SHA-256 倒推不回去
  Y->>AS: POST /token（code、code_verifier）
  Note over AS: SHA256(verifier) 等於存下的 challenge 嗎？
  AS->>Y: access_token + id_token
```

### `nonce`

一份貨真價實的 `id_token`，是什麼在攔它被用第二次？

token 本身沒有任何東西在攔。它天生就是自足的：由 AS 簽名，任何持有對應公鑰的人都驗得過，而且一路驗得過到它過期為止。驗簽章的過程裡，沒有哪一段在問「這是不是第一次有人拿出它」。

所以想像一個攻擊者撈到了一份。從某份把 request body 記下來的日誌，從一台共用的機器，從一個權限伸太長的瀏覽器擴充套件。他在一次全新的登入嘗試裡，把它交給你的 Client。簽章驗得過，因為 AS 真的簽了它。issuer 對得上，因為那真的是你信任的 AS。audience 也對得上，因為這份 token 本來就是為你的 app 鑄出來的。它還沒過期。你做的每一項檢查都通過，而這份 token 正在被重複使用。

`nonce` 把每一份 token 綁到單獨一次登入嘗試，缺口就補起來了。你的 Client 每次請求各生一個猜不到的值，在第 1 步送出去，AS 把它當成一個 claim 抄進 `id_token`，等你驗完 token，再拿那個 claim 跟你為**這一次**產生的值比對。重放的 token 帶著舊的那個 nonce，過不了。

順序在這裡有差。nonce 要在簽章驗證**之後**才檢查，因為簽章確認之前，那個 claim 就只是攻擊者塞進來的文字。`Flow.Start` 用跟 `state` 同一支 `state.NewRandomString` 生出它，再透過 `oidc.Nonce` 串進請求。`Flow.Finish` 要等 `verifier.Verify` 回來之後才呼叫 `oidcverify.CheckNonce`，而 `CheckNonce` 對兩邊任何一邊的空值都判失敗，不把「沒有」當成「一致」。nonce 不見了，代表防重放從頭到尾沒生效過，那跟通過是兩回事。

JWT 函式庫保證的是這份 token 是真的；把它綁到**你的**那一次請求，整件事留給呼叫端。這個 repo 存在的理由，就是補這一類缺口。

### callback 上的 `iss` 檢查

如果你的 app 從頭到尾只跟一台 Authorization Server 講話，這一小節裡的事不會落到你頭上。接上第二台就會。

假設你的 Client 支援兩家 provider。攻擊者控制了其中一家，或把它打下來了，他在那邊啟動一趟 flow，而回應送到的是你另一家 provider 在用的同一個 callback 網址。如果你的 Client 已經搞不清楚這一趟 flow 當初是從哪台 AS 開始的，它就會把 code 送去錯的 token endpoint，連同它為那個 endpoint 保管的 client 憑證一起送過去。攻擊者的伺服器現在握有你在那家老實 provider 的憑證。

反過來跑也一樣：從老實 provider 拿到的 code，被送去攻擊者的 token endpoint。兩個方向都叫 **mix-up 攻擊**，根因一模一樣：經典的 callback 帶著 `code` 和 `state`，關於「這是誰送來的」則什麼都沒帶。

RFC 9207 把那個資訊補上了。AS 在 callback 裡附一個 `iss` 參數，Client 在對那張 code 做任何事之前，先拿它跟自己當初啟動的 issuer 比對。

比對由 `oidcverify.CheckIssuer` 做，常數時間，而且在兩個值得 fail closed 的方向上都 fail closed。沒有設定 issuer 會直接算錯誤，不會變成一個被默默跳過的檢查；callback 裡少了 `iss` 會讓 flow 停住，不會被聳聳肩放過。`Flow.Finish` 在 `state` 比對完之後立刻呼叫它，所以一張接錯線的 code 根本走不到兌換那一步。安全參數不見了就當成停下來的理由，而不是當成沒防護也繼續走的理由，這一手值得抄。

四道都到位之後，這個專案實際跑的 flow 長這樣，跟 `internal/oauth/flow.go` 逐行對得上：

```mermaid
sequenceDiagram
  autonumber
  participant U as 使用者（瀏覽器）
  participant C as Client（這個 app）
  participant AS as Authorization Server

  Note over C: Start()：產生 state、nonce，<br/>以及一組 PKCE verifier/challenge（S256）
  C->>U: 重導向到 /authorize<br/>（client_id、redirect_uri、scope、<br/>state、nonce、code_challenge）
  U->>AS: 跟隨重導向
  AS->>U: 登入 + 同意頁面
  U->>AS: 認證並核准
  AS->>U: 重導向到 redirect_uri<br/>（code、state、iss）
  U->>C: 送出 callback 參數
  Note over C: Finish()：state 不符就拒絕（CSRF）<br/>iss 不符就拒絕（mix-up，RFC 9207）
  C->>AS: POST /token（code + PKCE code_verifier）
  AS->>C: access_token + id_token（+ refresh_token）
  Note over C: 驗證 id_token 的簽章/aud/iss/exp（go-oidc）<br/>接著檢查 nonce 是否相符（防重放）
  C->>C: 儲存 token（0600 檔案）；Subject = id_token.sub
```

---

## 6. OIDC 補上的那一塊：`id_token`

第 5 節裡的每一道防禦，保證的都是同一件事：在你的 callback 收尾的那趟 flow，就是你的 app 啟動的那趟。至於使用者是誰，它們一個字都沒說，而第 1 節已經示範過，那樣不夠。

回頭看那個攻擊者實際做了什麼。他根本沒碰你的 flow。他老老實實跑完自己的一趟，然後把結果從側門送進你的 app。那裡沒有 callback 讓 `state` 去保護，沒有兌換讓 PKCE 去綁定，也沒有 `iss` 參數可以比對。你的 app 收到的是一張已經刷過的悠遊卡，然後被要求從它推出一個結論。

要推出那個結論，你需要一份自己讀得懂、自己驗得了的文件。

`id_token` 就是那份文件。它是一個 **JWT（JSON Web Token）**：一份用 AS 的私鑰簽過的 JSON payload，所以任何持有對應公鑰的人，都能確認這份東西確實出自那個 AS，而且從簽下去到現在一個 byte 都沒變過。AS 會把那些金鑰做成 JWKS，放在一個 well-known 網址上公開。跟 access token 不一樣，這一份就是要給 Client 讀的，它存在的目的，就是說明剛剛完成認證的人是誰。

收到它跟把它當成身分之間，隔著五項檢查，任何一項跳過都會打開一個真的攻擊：

| 檢查 | 它確立了什麼 | 跳過它等於放行什麼 |
|---|---|---|
| **簽章** | 這份 token 是 AS 鑄的，而且事後沒被動過。 | 任何人都能寫一份自稱是 Alice 的 JSON 交給你。 |
| **`iss`** | 它來自你信任的那個 issuer。 | 一份來自你從沒打算接受的 provider 的 token，被當成你接受的那家。 |
| **`aud`** | 它是**發給你**的，上面寫著你的 `client_id`。 | 一份為別的 app 鑄的 token，被你當成自己的來認。 |
| **`exp`** | 它還在有效期內。 | 被撈走的 token 永遠有效，帳號早就換人了它還在用。 |
| **`nonce`** | 它屬於**這一次**登入嘗試。 | 第 5 節那個重放。 |

第三列就是第 1 節的收尾。

那個攻擊者的 `id_token`，如果他把它轉送過來，`aud` 上寫的是他自己的 `client_id`，因為 AS 當初就是發給他那個 app 的。你的檢查讀到那個欄位，光憑它就把 token 退掉。他改不了這個欄位，簽章蓋住了整份 payload。他也沒辦法說服 AS 鑄一份收件人是你的出來，因為那意味著他得用你的 `client_id` 走完一趟他從沒啟動過的 flow。第 1 節裡你的程式忘了問的那個問題，這張票原本是發給誰的，原來它有名字、有值，也有一行程式碼。

手刻簽章驗證是密碼學送命的地方，所以這個專案不刻。`cmd/oauthclient/main.go` 用 `provider.Verifier(&oidc.Config{ClientID: clientID})` 造出 verifier，由 `coreos/go-oidc` 去抓 JWKS，處理簽章、`iss`、`aud`、`exp`。函式庫留給呼叫端的是綁定那部分的工，所以才有 `internal/oidcverify` 這個 package，裡面剛好兩個函式：`CheckNonce` 和 `CheckIssuer`。全部通過之後，`Flow.Finish` 才會把 `idt.Subject` 讀進 `Result.Subject`。那個值就是 `sub` claim，是你對「你是誰」這個問題最穩定的答案，而它來自 `id_token`，不來自 access token 裡的任何東西。

這個 repo 還有一個地方，把這一課寫成了 type 簽名。`go run ./cmd/oauthclient -mode m2m` 跑的是 Client Credentials grant：一個 app 用自己的身分認證，整場交換裡沒有人類。瀏覽器不會開，也不會有 `id_token` 回來，因為根本沒有人可以讓它去描述。`internal/clientcreds` 把這個「沒有」變成永久的。它的 `Result` 帶著 `AccessToken`、`TokenType`、`Expiry`，沒有 `Subject`，也沒有 `IDToken` 欄位可以讓誰誤讀成一次登入，而 `TestResult_hasNoUserIdentity` 斷言它會一直是這樣。沒有發生過認證的地方，程式碼不會給你任何長得像身分的東西。

整套模型就是這樣，每一塊都從它當初要修的那個麻煩裡長出來。第 2 章把同樣這些零件拆開來看。

九個 footgun，一次一個。每一個都從你八成會寫出來的那一版開場，走一遍打得穿它的攻擊，再把修法擺在這個 repo 裡的一支測試旁邊，那支測試拿同一個攻擊去打出貨版的程式碼，並要求它拒絕。其中好幾個，是有名的函式庫會默默讓你跳過的檢查，而第一個就是你剛剛讀完的 `id_token` 驗證。

**→ [第 2 章：各種 footgun，以及它們是怎麼被防住的](./02-footguns.md)**

---

<!-- nav -->
[English](../en/01-concepts.md) · **繁體中文** · [简体中文](../zh-Hans/01-concepts.md)
[« 00-overview](./00-overview.md) · [index](../README.md) · [下一章：02-footguns »](./02-footguns.md)
