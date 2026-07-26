<!-- nav -->
[English](../en/glossary.md) · **繁體中文** · [简体中文](../zh-Hans/glossary.md)
[« 上一章：03-architecture](./03-architecture.md) · [index](../README.md) · 下一章：—

# 詞彙表

這幾章用到的每個名詞，照這個專案用它的意思解釋。每一條先給白話的意思，再給你會在意它的理由，而那個理由多半是[第 1 章](./01-concepts.md)裡的某項檢查，或[第 2 章](./02-footguns.md)裡的某個 footgun。

---

**Access token（存取權杖）**：client 拿去給 API 看、API 就把資料交出來的那串字，像一張不記名的入場票。它帶的是權限，沒有身分，而第 1 章的開場就是有人想從這裡讀出一次登入。

**Authentication（認證）**：證明一個人是誰，出入境查驗護照做的就是這件事。OAuth 自己從來不回答這個問題，OIDC 每一塊零件的存在，都是因為總得有東西來回答。

**Authorization（授權）**：批准一件明確的事，過程中完全不必弄清楚提出要求的是誰。悠遊卡就是這樣運作的，access token 也是，所以兩者都頂不了一次登入。

**Authorization code（授權碼）**：使用者按下同意之後，Authorization Server 丟到你 callback 網址上的一個短命、只能用一次的值。你拿它走一次伺服器對伺服器的直接呼叫去換 token，所以 token 從不經過瀏覽器歷史紀錄或 `Referer` 標頭。

**Authorization Code flow（授權碼流程）**：一個 app 代表已登入的人類行事時，OAuth 給的那份五步配方，也是這個 repo 實作的那一種。重導向、登入、code 回來、兌換、呼叫 API，第 1 章每一道防禦各補這串順序裡的一個洞。

**Authorization Server（授權伺服器，AS）**：本來就保管著使用者密碼、負責核對、也負責發 token 的那一方。`internal/mockidp` 在本機扮演它，`internal/provider` 把同一個 client 指向 Google，密碼從頭到尾不會抵達這份程式碼。

**Back channel（後端通道）**：伺服器對伺服器的直接請求，瀏覽器看不到。兌換 code 就發生在這裡，而這是 flow 的第 3 步和第 4 步當初沒有被併成一步的全部理由。

**Bearer（持有即有效）**：形容一種憑證，誰握著它就對誰有效，沒有人會追問它是怎麼到你手上的。access token 就是這種憑證，所以一張被偷走的立刻就能用，而 Resource Server 沒有辦法察覺。

**Client（客戶端）**：OAuth 對「代表使用者請求存取權的那個 app」的稱呼，也就是這個 repo 裡的程式碼。它從不碰使用者的密碼，所以它可能出的每一個錯，都是某項檢查跑了或沒跑。

**Client Credentials grant**：機器對機器的 OAuth，app 以自己的身分認證，沒有使用者、沒有瀏覽器、沒有同意畫面。沒有人被認證過，所以不會有 `id_token` 回來，而 `clientcreds.Result` 上也沒有 `Subject` 欄位可以讓誰誤認成一個。

**Confidential client（機密客戶端）**：跑在使用者檢視不到的地方，所以握得住 `client_secret`，也拿得出它來證明自己。`go run ./cmd/oauthclient -mode m2m` 就是這種 client，你出貨到使用者裝置上的 app 則不是。

**Footgun**：讀起來合理、編得過、跑起來不出錯，然後就是不安全的程式碼。OAuth 這種地方多到不尋常，因為規格把太多檢查留給呼叫端，而漏掉一個，在有人動手之前不花你一毛錢。

**Front channel（前端通道）**：所有經過使用者瀏覽器的東西，也就是重導向和網址。有擴充套件、有代理伺服器、或摸得到歷史紀錄檔的人都讀得到它，有時候還改得動，而 footgun 3 那個降級要的就只有這些。

**id_token**：一份簽過名的文件，寫明剛剛完成認證的是誰，也是 OIDC 加在 OAuth 上唯一的那樣東西。簽章、`iss`、`aud`、`exp`、`nonce` 全部檢查完才可以讀它，跳過 `aud` 等於收下一份鑄給別的 app 的 token。

**JWKS（JSON Web Key Set）**：公開發布、透過 HTTP 取得的一組公鑰，讓任何人都驗得了 Authorization Server 做出來的簽章。mock provider 在 `/jwks` 提供自己的那一份，所以這些測試裡被退掉的偽造，是被真的密碼學退掉的。

**JWT（JSON Web Token）**：簽過名的 JSON，手上有簽發者公鑰的人就看得出它是誰發的、以及簽完之後沒有人動過它。`id_token` 是一份 JWT，access token 也可能是，而讀得動跟信得過是兩件事。

**Mix-up attack（mix-up 攻擊）**：把從一台 Authorization Server 拿到的 code，送去另一台的 token endpoint，前提是攻擊者先把你信任的兩家 provider 之間的線接錯了。RFC 9207 讓 AS 在 callback 上蓋一個 `iss`，`CheckIssuer` 負責比對它。

**nonce**：你的 client 為單獨一次登入嘗試發明、並且預期會出現在驗過的 `id_token` 裡的一個猜不到的值。重放的 token 帶的是比較舊的那一個，過不了關，而 `CheckNonce` 把任一邊的空值都判成失敗。

**OAuth 2.0**：RFC 6749 以及它周邊那一系列規格，講的是怎麼讓一個 app 代替你行事，而且從頭到尾看不到你的密碼。它發的是權限，對身分一個字都不保證，那個空缺就是 OIDC 被寫出來要填的。

**OIDC（OpenID Connect）**：疊在 OAuth 2.0 上面的身分層，用 `id_token` 交出一個「剛剛完成認證的是誰」的可查證答案。別把那個答案跟 access token 搞混，這整個專案講的就是這件事。

**PKCE（Proof Key for Code Exchange，RFC 7636）**：code 兌換會被綁到一個祕密上，而那個祕密只有啟動這趟 flow 的 app 知道。一張被偷走的 code 因此單獨拿在手上沒有用，而 `internal/pkce` 沒有任何建構函式生得出比較弱的 `plain` pair。

**Public client（公開客戶端）**：藏不住祕密的那一種，因為任何人都能反編譯 binary 或讀 JavaScript。它拿一個本來就不算祕密的 `client_id` 認證，於是把兌換綁到它身上的就只剩 PKCE。

**redirect_uri（重導向網址）**：你的 client 自己那個、向 provider 註冊過的網址，瀏覽器帶著 code 回到這裡。把這個 callback 導去別處就等於在收集 code，`internal/redirect` 守的是這件事，只是目前還沒有非測試檔 import 它。

**refresh token（更新權杖）**：舊的 access token 過期之後，你拿去換一張新的東西，過程中不必再把使用者拖去登入一次。`RefreshResult` 的 doc comment 告訴呼叫端：MUST 存下回傳的那張，並且丟掉自己送出去的那張。

**Relying party（依賴方）**：Client 的另一個名字，話題落在身分而非存取權的時候用它。它依賴 Authorization Server 的 `id_token` 來知道使用者是誰，自己不去核對密碼。

**Resource Owner（資源擁有者）**：幾乎每一趟 flow 裡都是你，那個擁有資料、決定誰碰得到的人類。Client Credentials grant 裡根本沒有 Resource Owner，這正好是它不回傳 `id_token` 的原因。

**Resource Server（資源伺服器）**：存著受保護資料的 API，收下一張 token，然後把這張 token 允許的東西給出去。它從不重新確認拿著那張 token 的是誰，一張被偷走的 access token 值得偷的原因就在這裡。

**S256**：PKCE 的雜湊方法，challenge 是 `BASE64URL(SHA256(code_verifier))`。RFC 9700 說 client SHOULD 用它，server MUST 拿收到的 verifier 去對記錄下來的 challenge 與 method 比對，而它沒有禁掉 `plain`。

**scope（授權範圍）**：這是 client 正在請求的存取權範圍，在重導向裡寫成一份清單送出，例如 `openid email`。它讓委派出去的存取權有邊界，換掉了把密碼交給別人之後那種全有或全無。

**state**：重導向之前由你的 client 生出來的一串隨機 byte，等 callback 抵達時逐 byte 比對。把一次 callback 綁回啟動這趟 flow 的那個瀏覽器，靠的只有它，而 `x/oauth2` 會替你帶上一個，卻從不比對。

**Token rotation（權杖輪替）**：每次 refresh 都發一張新的 refresh token，並且把舊的殺掉。這裡的 mock provider 做的正是這件事，所以一個抱著原始 token 不放的 client，在 provider 眼裡就像小偷在重放一張偷來的。

---

<!-- nav -->
[English](../en/glossary.md) · **繁體中文** · [简体中文](../zh-Hans/glossary.md)
[« 上一章：03-architecture](./03-architecture.md) · [index](../README.md) · 下一章：—
