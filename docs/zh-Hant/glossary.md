<!-- nav -->
[English](../en/glossary.md) · **繁體中文**
[« 上一章：03-architecture](./03-architecture.md) · [index](../README.md) · 下一章：—

# 詞彙表

這裡收錄各章用到的名詞，解釋以這個專案實際使用的意思為準。每一條先講白話的定義，再講你需要在意它的理由；那個理由通常是[第 1 章](./01-concepts.md)的某項檢查，或[第 2 章](./02-footguns.md)的某個 footgun。

---

**Access token**：client 拿給 API 的一串字串，API 認這串字串就交出資料。它代表權限，不代表身分：誰持有，API 就為誰服務。第 1 章就從這裡講起：有人想從 access token 裡讀出「使用者已經登入」。

**Authentication**：確認一個人是誰，一般講的身分驗證就是這件事，護照在海關扮演的就是這個角色。OAuth 本身從不回答這個問題；而這個問題必須有答案，OIDC 的每一個部分都是為了給出這個答案而存在。

**Authorization**：允許某一件特定的事發生，但不確認提出請求的人是誰，這就是授權。電影票是這種機制，access token 也是；也因為不含身分，兩者都代替不了登入。

**Authorization code**：使用者同意授權後，Authorization Server 附在你的 callback URL 上的一個值，效期短、只能用一次。client 後續透過 server 對 server 的直接呼叫，用這個 code 換 token，因此 token 不會出現在瀏覽器歷史紀錄或 `Referer` 標頭裡。

**Authorization Code flow**：OAuth 為「app 代表已登入的使用者做事」定義的流程，共五個步驟，也是這個 repo 實作的那一種：redirect、登入、code 回傳、兌換 token、呼叫 API。第 1 章講的防禦措施，每一項各對應這五個步驟裡的一個漏洞。

**Authorization Server（AS）**：使用者的密碼存在誰那裡、由誰核對、token 由誰簽發，那一方就是 Authorization Server。本機環境由 `internal/mockidp` 扮演這個角色；`internal/provider` 則讓同一個 client 改連 Google。兩種情況下，密碼都不會進到這個專案的程式碼。

**Back channel**：server 對 server 的直接請求，瀏覽器全程看不到。用 code 換 token 就走這裡；flow 的第 3 步和第 4 步之所以沒有併成一步，完整的理由就是要讓兌換留在 back channel 上。

**Bearer**：描述憑證的一種性質：拿到的人就能用，來路沒有人查。access token 是 bearer 憑證，所以被偷的那一刻起它就能被使用，而 Resource Server 沒有任何辦法發現。

**Client**：OAuth 把「代表使用者請求存取權的 app」叫做 client，這個 repo 裡的程式碼就是一個。client 從頭到尾不經手使用者的密碼，所以它可能犯的錯全是同一類：某項該做的檢查，跑了還是跳過了。

**Client Credentials grant**：機器對機器的 OAuth：app 拿自己的身分向 AS 驗證，過程沒有使用者、沒有瀏覽器、也沒有同意畫面。由於沒有任何人完成身分驗證，回應裡不會有 `id_token`；`clientcreds.Result` 也沒有 `Subject` 欄位，因此不存在可以被誤認成使用者身分的東西。

**Confidential client**：跑在使用者無法檢查的環境裡的 client，因此它保得住 `client_secret`，也能用這個 secret 證明自己。`go run ./cmd/oauthclient -mode m2m` 是 confidential client；裝在使用者裝置上的 app 則不是。

**Footgun**：讀起來合理、編譯通過、執行不報錯，但實際上不安全的程式碼。OAuth 的 footgun 數量特別多，因為規格把大量檢查留給呼叫端自己做，而少做一項檢查，在被攻擊之前不會付出任何代價。

**Front channel**：所有經過使用者瀏覽器的東西，具體來說就是 redirect 和 URL。裝了擴充套件、架了 proxy、或拿得到瀏覽器歷史紀錄檔的人都讀得到這些內容，某些情況下還改得了。footgun 3 的降級攻擊需要的條件就只有這樣。

**id_token**：一份帶簽章的文件，指名剛完成身分驗證的使用者是誰；OIDC 在 OAuth 之上只加了這一樣東西。簽章、`iss`、`aud`、`exp`、`nonce` 全部驗完才能讀它；跳過 `aud`，等於接受一份簽發給別的 app 的 token。

**JWKS（JSON Web Key Set）**：Authorization Server 公開發布的一組 public key，用 HTTP 就抓得到，任何人都能拿來驗它做出的簽章。mock provider 也把自己的 key set 掛在 `/jwks` 上，所以測試裡被退回的偽造 token，是被真正的密碼學驗證退回的。

**JWT（JSON Web Token）**：簽過章的 JSON。手上有簽發者 public key 的人，可以確認這份 JSON 由誰簽發、以及簽發之後內容沒有被改過。`id_token` 是 JWT，access token 也可能是；不過「讀得懂內容」和「內容可以信任」是兩回事。

**Mix-up attack**：client 把從某一個 Authorization Server 拿到的 code，送到另一個 Authorization Server 的 token endpoint 去兌換。前提是你同時信任兩個 provider，而攻擊者先讓 client 弄混了自己在跟哪一個對話。RFC 9207 的對策是讓 AS 在 callback 上附上 `iss`，`CheckIssuer` 負責比對這個值。

**nonce**：client 每啟動一次登入就產生一個新的隨機值，別人猜不到，而且 client 預期同一個值會出現在驗證通過的 `id_token` 裡。被重放的 token 帶的是舊值，比對不會通過；`CheckNonce` 把任一邊缺 nonce 的情況一律判為失敗。

**OAuth 2.0**：RFC 6749 加上圍繞它的一系列規格，定義的是「app 可以代表你做事，但從頭到尾看不到你的密碼」這套標準。OAuth 2.0 發出去的是權限，對身分不做任何承諾；OIDC 就是為了補這個缺口才被寫出來。

**OIDC（OpenID Connect）**：OIDC 是加在 OAuth 2.0 之上的身分層，它給「剛剛完成身分驗證的是誰」這個問題一個可以驗證的答案，形式就是 `id_token`。整個專案只講一件事：不要把這個答案跟 access token 搞混。

**PKCE（Proof Key for Code Exchange，RFC 7636）**：讓 code 兌換多綁一個 secret；這個 secret 不會離開最初啟動 flow 的那個 app。有了這層綁定，光偷到 code 沒有用。`internal/pkce` 沒有任何建構函式能產生較弱的 `plain` 版 code verifier 與 code challenge。

**Public client**：保管不了 secret 的 client：binary 拿得到的人就能反編譯，JavaScript 直接攤在瀏覽器裡。它用來表明身分的 `client_id` 從來就不是祕密，所以能把 code 兌換綁回這個 client 的機制只剩 PKCE。

**redirect_uri**：client 自己的 URL，事先向 provider 註冊好；flow 的最後，瀏覽器帶著 code 回到這個位置。只要有辦法把這個 callback 導到別的地方，就能收集 code。`internal/redirect` 防的就是這件事，不過目前還沒有任何非測試檔 import 它。

**refresh token**：access token 過期後，client 拿 refresh token 去換一個新的 access token，使用者不必再登入一次。`RefreshResult` 的 doc comment 對呼叫端的要求是 MUST：存下回傳的新 token，丟掉剛送出去的舊 token。

**Relying party**：client 的另一個名字，談論的主題是身分（而不是存取權）時用這個稱呼。它不自己核對密碼，而是依賴 Authorization Server 簽發的 `id_token` 得知使用者是誰。

**Resource Owner**：在幾乎每一種 flow 裡指的都是你：擁有資料、並且決定誰可以存取的那個人。Client Credentials grant 完全沒有 Resource Owner，它不回傳 `id_token` 的原因就在這裡。

**Resource Server**：存放受保護資料的 API。它收到 token 就交出 token 權限範圍內的資料，不會重新確認持有 token 的是誰。access token 值得偷，就是因為這一點。

**S256**：PKCE 的雜湊版 method，challenge 的算法是 `BASE64URL(SHA256(code_verifier))`。RFC 9700 規定 client SHOULD 使用 S256，server MUST 把收到的 verifier 對照先前記下的 challenge 和 method 驗證；但 RFC 9700 沒有禁止 `plain`。

**scope**：client 這次請求的存取範圍，在 redirect 時以清單形式送出，例如 `openid email`。委派存取權能被限縮在一個範圍內，靠的就是 scope；把密碼直接交給別人則沒有範圍可談，對方一次拿到全部。

**state**：client 在 redirect 前產生的一段隨機 bytes；callback 回來時，client 要逐 byte 比對它。整個 flow 裡，唯一能把 callback 和啟動它的那個瀏覽器連起來的就是 state。`x/oauth2` 會幫你附上 state，但它從頭到尾不做比對。

**Token rotation**：每次 refresh 都簽發新的 refresh token，同時讓舊的失效。這個 repo 的 mock provider 就是這樣做的；因此一個一直沿用原始 refresh token 的 client，在 provider 看來，跟重放偷來 token 的小偷沒有差別。

---

<!-- nav -->
[English](../en/glossary.md) · **繁體中文**
[« 上一章：03-architecture](./03-architecture.md) · [index](../README.md) · 下一章：—
