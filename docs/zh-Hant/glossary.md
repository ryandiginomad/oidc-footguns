<!-- nav -->
[English](../en/glossary.md) · **繁體中文** · [简体中文](../zh-Hans/glossary.md)
[« 03-architecture](./03-architecture.md) · [index](../README.md) · next: —

# 詞彙表

本專案文件中出現的每個術語，都用一句話、教學語氣做定義。如果某個詞單獨看會覺得語意不完整，代表它在
[第 1 章](./01-concepts.md) 或 [第 2 章](./02-footguns.md)
有更深入的說明（包含它防禦的攻擊手法，若相關的話）——這頁只是快速查閱表，不能取代真正讀那兩章。

---

**Access token（存取權杖）** — Client 用來呼叫 Resource Server 的憑證。它回答的問題是「持有者能不能存取資源 X？」，
從來不是「持有者是誰？」——它是一種**bearer**（持有者）憑證（誰拿著它誰就能進去，就像電影票一樣），
對 Client 來說通常是不透明的內容，而且即使剛好可讀，也*不能*當作身分證明。

**Authorization code（授權碼）** — 使用者登入並同意授權後，Authorization Server 回傳給 Client 的 `redirect_uri`
的短效、一次性數值。它本身不是權杖——而是一張兌換券，Client 拿它到 `/token` 端點透過後端通道（back channel）
兌換成真正的權杖，這樣有價值的權杖就永遠不會經過較不安全的前端通道（瀏覽器網址列、瀏覽紀錄、`Referer` 標頭）。

**Authorization Server（授權伺服器，AS）** — 負責認證 Resource Owner 並核發權杖的可信任第三方。用飯店比喻的話，
它就是櫃檯：檢查你的身分證、並幫你的房卡寫入權限。本專案的 `internal/mockidp` 套件在本機測試時扮演這個角色；
`internal/provider` 則可以讓同一個 Client 改指向真正的 AS（Google）。

**Client（客戶端）** — 代表 Resource Owner 去請求存取權的第三方應用程式。它永遠看不到使用者的密碼——它從
Authorization Server 收到的只有權杖。本 repository 裡的程式碼*本身就是*這個 Client（當談到它在 OIDC/身分驗證中的
角色時，也叫做「relying party」）。

**Confidential vs. public client（機密客戶端 vs. 公開客戶端）** — **機密客戶端（confidential client）**能夠安全地
保管一個祕密（`client_secret`），因為它跑在使用者無法檢視的伺服器上——本專案裡的 Client Credentials grant
（`internal/clientcreds`）就是用這種祕密做認證的機密客戶端。**公開客戶端（public client）**沒辦法保管祕密
（例如行動 App 或 SPA，任何人都能反編譯執行檔或讀取 JS 原始碼），所以必須靠 PKCE 而不是 client secret 來保護
code exchange。

**Client Credentials grant** — 給機器對機器呼叫用的 OAuth grant：沒有使用者、沒有瀏覽器、沒有同意畫面。
Client 直接用自己的憑證做認證，拿到的是屬於它自己的 access token。因為整個流程裡沒有使用者，所以也就沒有
`id_token`——本專案的 `internal/clientcreds.Result` 型別在結構上根本沒有 `Subject` 或 `IDToken` 欄位，
所以不會有人不小心把它誤讀成一次登入。

**id_token** — OIDC 在 OAuth 之上加的那個 JWT，專門用來回答「剛剛登入的人是誰？」的問題。跟 access token 不同，
它是設計給 Client 讀取的；在驗證過簽章與各項 claims（`iss`、`aud`、`exp`、`nonce`）之後，Client 就可以信任其中
的 `sub` claim 是使用者的身分。這正是 OIDC 存在的全部理由。

**JWKS（JSON Web Key Set）** — Authorization Server 公開發布的一組公鑰（本專案的 mock AS 會在 `/jwks` 提供），
讓任何持有 `id_token` 的人都能取得對應的公鑰來驗證簽章。本專案把 JWKS 取得與簽章驗證都交給 `coreos/go-oidc`
處理，而不是自己手刻。

**JWT（JSON Web Token）** — 一段經過密碼學簽章的 JSON 內容，任何擁有簽發者公鑰的人都能驗證是誰簽發的、
內容有沒有被竄改。`id_token` 就是一個 JWT；access token *也可能*是 JWT，但 Client 絕對不該因此就把它的內容
當成像已驗證過的 `id_token` 那樣可信。

**Mix-up attack（混淆攻擊）** — 當一個 Client 同時跟不只一個 Authorization Server 通訊時，可能被騙把從
AS-A 拿到的 code 送去 AS-B 的 token 端點（或反過來），把它信任的兩個 provider 之間的線路接錯。防禦方式是依照
RFC 9207，在對 code 做任何動作之前，先檢查 callback 裡的 `iss`（issuer）參數。

**nonce** — Client 在每次登入嘗試時產生的一個隨機、不可猜測的值，會在最初的 redirect 中送出，之後應該會在
經過驗證的 `id_token` 裡被原樣帶回來。它唯一的工作就是阻擋重播攻擊：一個被擷取、確實有效但來自*之前*那次登入
的 `id_token`，帶的是*舊的* nonce，所以把它重播進新的一次流程時就會驗證失敗。

**OIDC（OpenID Connect）** — 建立在 OAuth 2.0 之上的一層薄薄的身分層。OAuth 只授予存取權，OIDC 則透過
`id_token` 額外加上一個可驗證的「你是誰？」答案。本專案最核心的一課，就是不要把這兩者搞混。

**OAuth 2.0** — **委任式授權（delegated authorization）**的標準：讓一個 App 能取得對你資源的有限、可撤銷存取權，
而完全不需要看到你的密碼。它本身不對身分做任何保證——那是 OIDC 補上的部分。

**PKCE（Proof Key for Code Exchange，RFC 7636，唸作 "pixy"）** — 一種把 code exchange 綁定到只有發起該次流程的
Client 才知道的祕密上的防禦機制，這樣一來被偷走的 authorization code 單獨拿到手也沒用。**S256** 是規範要求的
雜湊方法（`code_challenge = BASE64URL(SHA256(code_verifier))`）；RFC 裡的 `plain` 方法（challenge 直接等於
未經雜湊的 verifier）等於是一種降級，會讓整個防禦失去意義，本專案的 `internal/pkce` 甚至不把它暴露成一個可選項。

**redirect_uri（重導向網址）** — Authorization Server 把使用者瀏覽器連同 authorization code 送回去的那個
Client 網址。它是安全關鍵的，因為 code 就是落在這裡；只要攻擊者能把這個 callback 導去別的地方，就能偷走 code。
本專案在 `internal/redirect` 裡實作了一份精確比對（exact-match）的白名單——README 裡誠實標註了它已實作、
已寫單元測試，但*尚未接進*流程引擎裡。

**refresh token（刷新權杖）** — 一種效期較長的權杖，用來在不用讓使用者重新走一次登入流程的情況下取得新的
access token。本專案在每次 refresh 時都會做**token rotation（權杖輪替，見下）**，而不是無限期重複使用
同一個 refresh token。

**Relying party（依賴方）** — Client 在 OIDC 情境下的專用名稱，用在強調它在*身分驗證*這件事上的角色時：
它「依賴」Authorization Server 的 `id_token` 來得知使用者是誰，而不是自己去驗證使用者身分。

**Resource Owner（資源擁有者）** — 擁有受保護資料、能夠授予存取權的那個人。用飯店比喻的話，就是房客。
通常就是「你」——通常，但不總是：Client Credentials grant 裡完全沒有 Resource Owner，這也正是為什麼它沒有
`id_token`。

**Resource Server（資源伺服器）** — 存放受保護資料、接受權杖並提供資源的伺服器。用飯店比喻的話，就是房門鎖：
它會檢查房卡，但不會重新確認拿房卡的人是誰，這正是為什麼一旦 access token 被偷走就很危險。

**scope（授權範圍）** — Client 請求的一組具體權限（例如 `openid email`），在最初的 redirect 中送給
Authorization Server。這正是 OAuth 能做到*有限*存取、而不是像分享密碼那樣全有或全無的關鍵機制。

**state** — Client 在 redirect 之前產生的一個不可猜測的隨機值，在流程第一步送出，並在 callback 回來時檢查是否
精確相符。它用來阻擋 callback 上的 CSRF：沒有它的話，攻擊者可以誘騙你的瀏覽器，在*你的* Client session 裡
完成*他自己*的登入流程。

**Token rotation（權杖輪替）** — 每次使用 refresh token 時，Authorization Server 都會核發一個*新的*
refresh token，舊的則直接作廢——絕不重複使用。本專案的 mock AS 與 `internal/oauth.Refresh` 就是照這個方式
實作的，所以一個過期、曾經被用過的 refresh token 之後如果被重播，會被拒絕。

---

[English](../en/glossary.md) · **繁體中文** · [简体中文](../zh-Hans/glossary.md)
[« 03-architecture](./03-architecture.md) · [index](../README.md) · next: —
