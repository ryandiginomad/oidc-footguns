<!-- nav -->
[English](../en/00-overview.md) · **繁體中文**
上一章：— · [index](../README.md) · [下一章：01-concepts »](./01-concepts.md)

# 第 0 章：先把它跑起來

OAuth 用讀的很難學會。訊息要在四個角色之間傳遞，其中一半藏在瀏覽器的 redirect 裡，你完全看不到；而真正要命的那些錯誤，又不會產生任何錯誤訊息。所以先不急著讀說明，直接在自己的機器上跑一次完整的流程：

```bash
go run ./cmd/oauthclient
```

前置作業到此為止。不需要註冊帳號，不需要到雲端主控台申請 client ID，不需要向任何人登記 redirect URI，也沒有任何設定要調。identity provider 直接放在這個 repo 裡（`internal/mockidp`），跟 client 跑在同一個 process。它啟動時會產生一個新的 RSA key 來簽 token，也像真正的 provider 一樣公開 JWKS，所以待會你看到的驗證，是對真實簽章做的真實驗證。

這個指令在那幾秒內做的事情如下。它先啟動 provider，在一個隨機的 loopback port 上開好 callback listener，產生 flow 需要的各個值，然後把你的瀏覽器導向 provider 的 `/authorize`。provider 會立刻 redirect 回來，所以你唯一看到的瀏覽器分頁，只是一個提示你可以關掉它的頁面。接著 client 拿 authorization code 換 token，驗證回傳的 `id_token`，再把結果寫進磁碟。每一步執行時都會即時印出來，敏感的值只顯示前四碼和後四碼：

```text
→ mock OIDC provider at http://127.0.0.1:53178
→ generated state=kZ9x…4Qw2 nonce=7fTb…u1Kd pkce_verifier=Mn3p…zR7a (S256)
→ opening browser to authorize…
→ callback received: code=code…9bQ1 state=kZ9x…4Qw2 iss=http://127.0.0.1:53178
→ flow OK. subject=user-123 access_token=acce…Xm2v
→ tokens saved 0600 to demo.tokens.json
```

這六行輸出，就是一趟完整的 Authorization Code flow 加上 PKCE，從頭到尾對著一台真實運作（只是 mock）的 authorization server 跑完。其中最後一行做的事比表面上多。`demo.tokens.json` 是以 `0600` 權限原子性寫入的，而且負責寫入的 package 會拒絕讀取任何權限比 `0600` 更寬鬆的 token 檔。所以跑一次 demo，不會在你的工作目錄留下一份任何人都能讀的 secret，也不會不加檢查就信任目錄裡既有的 token 檔。

不過這不等於安全。`0600` 的檔案仍然是一份放在磁碟上的明文 secret，`internal/tokenstore` 自己的 doc comment 也直接這樣寫：正式環境應該改用作業系統的 keychain，而這件事目前還在 roadmap 上，尚未完成。這個 repo 裡凡是防禦機制已經做出來、但還沒接進實際 flow 的，文件都會明講，不會把它算成已有的保護。

如果你按過幾千次「使用 Google 登入」，但從來沒做過那顆按鈕背後的另一端，這份指南就是為你寫的。用 OAuth 自己的術語來說，你剛剛跑的程式是 **client**，也稱為 relying party：想讓使用者登入、或代表使用者操作的那個應用程式。它不是瀏覽器，也不是 identity provider。這個 repo 沒有任何部分是設計來讓你當套件 import 的。它是一份完整、預設就正確（correct-by-default）的 Go client，小到可以逐行讀完，而這份文件存在的目的，就是解釋每一行為什麼在那裡。

需要解釋的原因是：跑一次 demo 只能讓你看到協定的流程長什麼樣子，看不出哪些程式碼少了會出事。拿其中一行當例子。

在 `internal/oauth` 裡，client 會在 redirect 之前產生一個隨機的 `state`，等 callback 回來時，再拿它跟 callback 帶回來的值比對。假設你把這個比對刪掉，重跑一次 demo：它仍然正常運作。瀏覽器照樣打開，code 照樣送達，session 照樣建立，沒有任何紅字。

攻擊者可以這樣利用這個缺口。他先用自己的帳號，對你的應用程式發起一次真正的登入，走到手上握有一張有效的 authorization code 為止，然後停下來，不去兌換。接著他想辦法讓你的瀏覽器帶著他那張 code 去請求你的 callback URL；在你造訪的任何網頁裡放一個 `<img>` 標籤，就足以做到這件事。

你的 client 收到一個格式完全正確的 callback，拿 code 去兌換，然後給你一個綁在攻擊者帳號上的 session。你等於用他的身分登入了。從這一刻起，你儲存的每一組卡號、每一個檔案、每一則私人筆記，都會存進一個他隨時可以登入查看的帳號。整個登入流程是成功的，沒有任何環節報錯，所以這種攻擊特別難被發現。

擋下這個攻擊的，就是被你刪掉的那個比對。那個 `state` 是 256 bit 的隨機值，只為你這個瀏覽器的這趟 flow 產生，而且從未離開過這趟 flow，攻擊者猜不到；因此他偽造的 callback 帶的是錯誤的 `state`，`Flow.Finish` 會在處理那張 code 之前，就以 `state mismatch: possible CSRF` 拒絕整個請求。這個比對用的是常數時間比較，攻擊者也無法逐 byte 試探出正確的值。

第三個部分，是讓上面這個說法有憑有據的測試。`internal/oauth/attack_test.go` 裡完全沒有 happy path，正常流程由另一支端到端測試負責；這個檔案的用途就是發動攻擊。它會發出一次真正的 authorization request，把回傳的 `state` 改寫成 `"tampered-state"`，然後斷言兌換必須失敗。同一個檔案用同樣的寫法，還測了 mix-up 的 issuer、偽造的簽章、重放的 `nonce`、錯誤的 audience、錯誤的 PKCE verifier，一次測一種，每一種都斷言會被拒絕。

整套流程分成三個步驟：先看一個你很可能自己也會寫出來的版本，再看一個打得穿它的攻擊，最後用測試把同一個攻擊打在實際出貨的程式碼上，並要求它必須拒絕。

```mermaid
flowchart LR
  A["naive 版<br/>（省略檢查）"] -->|"攻擊者輸入"| B["攻擊成功<br/>（只示範，不出貨）"]
  C["修正版<br/>（本 repo 的程式碼）"] -->|"同樣的攻擊者輸入"| D["attack_test.go 斷言：<br/>REJECTED"]
```

像「少了 `state` 檢查」這種洞，在這個 repo 裡有一個統一的名字。**footgun** 指的是協定把犯錯的機會直接交到你手上的那些地方：程式碼讀起來合理、編譯得過、執行不報錯、你想得到的測試全部通過，但它依然不安全。OAuth 和 OIDC 的 footgun 特別多，因為規格把大量檢查留給呼叫端自行實作，而少做一個檢查，在真的有人攻擊之前，不會付出任何可見的代價。第 2 章會逐一走過九個 footgun，每一個都附上 naive 版程式碼、修正方式和對應的測試。

demo 還有第二種模式。`go run ./cmd/oauthclient -mode m2m` 會對同一台 mock provider 執行 Client Credentials grant，這次的設定是一個持有 secret 的 confidential client。過程中不會開瀏覽器，也不會拿到 `id_token`，因為這種交換從頭到尾沒有使用者參與，回傳的結果型別上也沒有任何欄位可以讀出 subject。在這裡不回傳身分，為什麼是一種防禦而不是功能缺漏，第 2 章會說明。

前面這些內容，都假設你已經掌握這套詞彙。如果 `state`、PKCE、`nonce`、`id_token` 這些詞你只是看過，從來沒有實際處理過它們各自要防的問題，那就往前一章開始讀。第 1 章會從每個機制當初要解決的麻煩講起，把它們一個一個建立起來；開場的例子是一張完全真實、正確簽發、簽章無誤的 access token，而它對「持有者是誰」這個問題完全給不出答案。第 3 章和詞彙表排在這兩章後面，分別處理實際接線和名詞定義，需要的時候再查就好。

**→ [第 1 章：OAuth 2.0 與 OIDC，從問題開始建起](./01-concepts.md)**

---

<!-- nav -->
[English](../en/00-overview.md) · **繁體中文**
上一章：— · [index](../README.md) · [下一章：01-concepts »](./01-concepts.md)
