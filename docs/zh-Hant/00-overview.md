<!-- nav -->
[English](../en/00-overview.md) · **繁體中文** · [简体中文](../zh-Hans/00-overview.md)
上一章：— · [index](../README.md) · [下一章：01-concepts »](./01-concepts.md)

# 第 0 章：先把它跑起來

OAuth 很難用讀的學會。訊息在四個角色之間來回傳，其中有一半躲在你根本看不到的瀏覽器重導向裡，而真正會出事的那些錯誤，一行錯誤訊息都不會給你。所以先別讀，在自己的機器上看一次：

```bash
go run ./cmd/oauthclient
```

前置作業就這些，沒了。不用開帳號，不用去哪個雲端主控台申請 client ID，不用把 redirect URI 登記給誰，也沒有設定要調。身分提供者就裝在這個 repo 裡（`internal/mockidp`），跟 client 跑在同一個行程。它每次啟動都生一把新的 RSA 金鑰來簽 token，也照真 provider 的做法把 JWKS 公開出來，所以你接下來看到的驗證，是拿真簽章做的真驗證。

那幾秒鐘裡，這個指令做了這些事。它先把 provider 起起來，在一個隨機的 loopback port 上開好 callback 監聽，把 flow 需要的值都生出來，然後把你的瀏覽器送去 provider 的 `/authorize`。provider 收到就直接導回來，所以你唯一會看到的那個分頁，內容是叫你把它關掉。接著 client 拿 authorization code 去換 token，驗證換回來的 `id_token`，再把結果寫進磁碟。每一步都邊跑邊印，祕密只留頭四碼跟末四碼：

```text
→ mock OIDC provider at http://127.0.0.1:53178
→ generated state=kZ9x…4Qw2 nonce=7fTb…u1Kd pkce_verifier=Mn3p…zR7a (S256)
→ opening browser to authorize…
→ callback received: code=code…9bQ1 state=kZ9x…4Qw2 iss=http://127.0.0.1:53178
→ flow OK. subject=user-123 access_token=acce…Xm2v
→ tokens saved 0600 to demo.tokens.json
```

六行。這就是一趟完整的 Authorization Code flow 加 PKCE，從頭到尾對著一台真的（雖然是 mock 的）authorization server 跑完。最後那一行做的事比它印出來的多。`demo.tokens.json` 是用 `0600` 權限原子性寫進去的，而寫它的那個 package 拒絕**讀取**任何權限比這更鬆的 token 檔。跑一次 demo，不會在你的工作目錄留下一份全世界都讀得到的祕密，也不會默默相信它在那裡撿到的一份。

這跟安全還不是同一件事。`0600` 的檔案終究是躺在磁碟上的明文祕密，`internal/tokenstore` 自己的 doc comment 就寫了：正式環境該放進作業系統的 keychain，而那目前還在 roadmap 上。這個 repo 裡凡是防禦已經寫好、但還沒接進實際 flow 的，這份文件都會直說，不拿來充數。

如果你按過上千次「使用 Google 登入」，卻從來沒動手做過那顆按鈕的另一端，這份指南就是寫給你的。用 OAuth 自己的詞彙講，你剛剛跑起來的東西叫 **client**，也叫 relying party：想讓使用者登入、或代表使用者行事的那個應用程式。它不是瀏覽器，也不是身分提供者。這裡沒有任何東西是要給你當套件 import 的。它就是一份完整、預設即正確的 Go client，小到可以一行一行讀完，而這份文件存在的理由，是講清楚每一行為什麼在那裡。

跑一次只會讓你看到協定長什麼形狀，不會告訴你哪幾行是承重的。挑一行來看。

`internal/oauth` 裡某個地方，client 在重導向之前生了一個隨機的 `state`，等 callback 回來時再拿它跟收到的值比對。把那個比對刪掉。重跑一次 demo。它照樣會動。瀏覽器打開，code 收到，session 開好，紅字一個都沒有。

現在看攻擊者怎麼用這件事。他拿自己的帳號，對你的 app 發起一次貨真價實的登入，一路走到手上握著一張有效的 authorization code，然後停住，不去兌換。他改成讓你的瀏覽器去打你的 callback 網址，並且帶著他那張 code。你隨手逛到的任何一頁裡塞一個 `<img>` 標籤，就足夠辦到。

你的 client 看到一個格式完好的 callback，把 code 換掉，發給你一個綁著他帳號的 session。你現在的身分是他。從這一刻起，你存進去的每一組卡號、每一個檔案、每一則私人筆記，都落在一個他登得進去、可以慢慢翻的地方。登入是成功的。難就難在這裡。

擋住他的，就是你剛剛刪掉的那個比對。那 256 bit 的亂數是為你這個瀏覽器的這趟 flow 生的，而且從來沒離開過它，他猜不到；所以他偽造的 callback 帶著錯的 `state` 進來，`Flow.Finish` 在還沒碰到那張 code 之前，就用 `state mismatch: possible CSRF` 把它擋掉。這個比對跑的是常數時間，他也沒辦法一個 byte 一個 byte 慢慢試出來。

第三拍，讓上面那句話站得住的那一拍。`internal/oauth/attack_test.go` 裡一條 happy path 都沒有，正常路徑由另一支端到端測試負責。這個檔案存在的目的就是攻擊。它發出一次真正的 authorization request，把回來的 `state` 覆寫成 `"tampered-state"`，然後斷言兌換會失敗。同一個檔案、同一個形狀，還有 mix-up 的 issuer、偽造的簽章、重放的 `nonce`、錯的 audience、錯的 PKCE verifier，一次一種，每一種都斷言被拒絕。

三拍是這樣：你八成會寫出來的那一版、打得穿它的那個攻擊，還有一支拿同一個攻擊去打出貨版程式碼、並要求它拒絕的測試。

```mermaid
flowchart LR
  A["天真版<br/>（省略檢查）"] -->|"攻擊者輸入"| B["攻擊成功<br/>（只展示，不出貨）"]
  C["修好的版本<br/>（本 repo 的程式碼）"] -->|"同樣的攻擊者輸入"| D["attack_test.go 斷言：<br/>REJECTED"]
```

少掉那個 `state` 檢查所留下的洞，在這個 repo 裡有個名字。**footgun** 指的是協定客客氣氣把槍遞到你手上的那些地方：程式碼讀起來很合理，編得過，跑起來不出錯，你想得到要寫的測試它全部通過，然後它就是不安全。OAuth 和 OIDC 這種地方多到不尋常，因為規格把太多檢查留給呼叫端自己做，而漏掉一個，在有人真的動手之前不會讓你付出任何代價。第 2 章會走過九個，每一個都配上天真版程式碼、修法，以及測試。

demo 還有第二個模式。`go run ./cmd/oauthclient -mode m2m` 對著同一台 mock provider 跑 Client Credentials grant，這回的身分設成一個握有 secret 的 confidential client。瀏覽器不會開。也不會有 `id_token` 回來，因為那整場交換裡從頭到尾沒有使用者出現，回傳的 type 上根本沒有欄位讓你讀出一個 subject。這裡不給你身分為什麼是防禦而不是缺漏，第 2 章會講。

上面這些都預設那套詞彙已經是你的了。`state`、PKCE、`nonce`、`id_token` 這些字，如果你只是眼熟，從來沒有被迫替其中任何一個辯護過，那就往前一章開始讀。第 1 章把每個零件從它當初要修的那個麻煩裡長出來，開場是一張完全真實、正確簽發、簽章也對的 access token，而它完全沒告訴你持有它的人是誰。第 3 章和詞彙表排在這兩章後面，接線細節和名詞解釋，你想查的時候再去。

**→ [第 1 章：OAuth 2.0 與 OIDC，從問題長出來的觀念](./01-concepts.md)**

---

<!-- nav -->
[English](../en/00-overview.md) · **繁體中文** · [简体中文](../zh-Hans/00-overview.md)
上一章：— · [index](../README.md) · [下一章：01-concepts »](./01-concepts.md)
