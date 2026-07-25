<!-- nav -->
[English](../en/00-overview.md) · **繁體中文** · [简体中文](../zh-Hans/00-overview.md)
— · [index](../README.md) · [next: 01-concepts »](./01-concepts.md)

# 第 0 章 — 總覽

## 1. 這是什麼

`oidc-footguns` 是一個用 Go 寫的 **預設即正確（correct-by-default）的 OAuth 2.0 / OIDC 客戶端**（在 OAuth 術語裡稱為「relying party」）。這裡的「客戶端（client）」指的是想讓使用者登入、或代表使用者行動的那個應用程式——不是瀏覽器，也不是身分提供者（identity provider）。具體來說，它會完整跑一遍 **帶 PKCE 的 Authorization Code flow**，對象是一個 **內建的 mock provider**（`internal/mockidp`），兩者跑在同一個行程裡。這一點對你怎麼用這個 repo 很重要：不需要去外部身分提供者註冊，不需要拿 client ID，也不需要在任何地方設定 redirect URI。把 repo clone 下來、跑一個指令,你就能親眼看到一次真實的 authorization-code 交換,對象是一個真實(雖然是 mock)的 authorization server,而且全程都在你自己的機器上發生。

```bash
go run ./cmd/oauthclient
```

這單一指令會啟動 mock provider、跑完整個 flow、驗證拿回來的身分權杖(identity token),並把最終的權杖存到 `demo.tokens.json`,檔案權限鎖在 `0600`——同時把每一步印到終端機,敏感資訊會被遮罩。另外還有一個 Client Credentials(機器對機器,machine-to-machine)模式;這個模式為什麼刻意不回傳任何使用者身分,細節在第 2 章說明。

這個 repo 的重點不是「這是一個函式庫,自己去整合」,而是「一個 *正確* 的 OAuth/OIDC 客戶端長什麼樣子,逐行呈現,包括它刻意避開的那些錯誤。」

## 2. 這份指南是給誰看的

你會寫程式,但從來沒有親手實作過 OAuth 或 OIDC 的 flow——你可能已經按過上千次「用 Google 登入」,但從來沒有從客戶端角度把那顆按鈕背後的東西做出來過。`state`、PKCE、`nonce`、`id_token` 這些名詞你大概都見過,但沒辦法解釋它們各自解決什麼問題。

**如果上面任何一個詞你覺得陌生,不要從這裡開始——先讀 [第 1 章 — 核心概念](./01-concepts.md)。** 那一章會從每個機制要解決的問題出發,把 OAuth 和 OIDC 一步步建立起來,不假設你有任何先備知識。這份總覽假設你在進入 footgun 本身之前,已經讀過那一章(或已經熟悉其內容)。

## 3. Footgun 教學法

「Footgun」指的是 API 或協定 *允許* 你自己射穿自己腳的一種寫法——程式碼看起來合理、跑起來不會報錯,但悄悄地不安全。OAuth 和 OIDC 在這方面特別多,因為這個協定有好幾個地方,只要漏掉一個檢查,做出來的客戶端在每一次手動測試裡都能完美運作,只有在真的被攻擊時才會出事。

這個專案用同一套三拍結構來教每一個 footgun,下表列出的每一項防禦都會重複這個結構:

1. **天真版會被打穿。** 我們會展示一版你如果沒看過這個 repo,大概率會寫出來的程式碼——省略掉那個檢查的版本——並具體描述攻擊者要怎麼利用這個缺口。
2. **修法。** 我們會展示這個 repo 實際採用的防禦寫法,以及它為什麼恰好補上那個洞,而不多不少。
3. **有測試證明。** 我們會指出攻擊修好之後的程式碼、並斷言攻擊被拒絕的那個對抗性測試(adversarial test)——這樣「這裡有防禦」這句話就不是 README 裡的一句註解,而是一個你自己就能跑的、會通過的測試。

證明放在 `internal/oauth/attack_test.go`。它測的不是正常路徑(happy path)——那是另一個端到端測試的工作——它存在的唯一目的就是攻擊:它會對這個 flow 餵入被竄改的 `state`、一個 mix-up 的 issuer、一個偽造的權杖簽章、一個重放(replay)的 `nonce`、一個錯誤的 audience,一次一種,並斷言每一種都會被 **拒絕**。第 2 章會逐一走過這些 footgun,指出確切的天真版程式碼、確切的修法、以及確切能證明它的測試。

```mermaid
flowchart LR
  A["天真版<br/>(省略檢查)"] -->|"攻擊者輸入"| B["攻擊成功<br/>(只展示,不出貨)"]
  C["修好的版本<br/>(本 repo 的程式碼)"] -->|"同樣的攻擊者輸入"| D["attack_test.go 斷言:<br/>REJECTED"]
```

## 4. 怎麼讀

各章節依序建立在前一章之上:

1. **[01 — 概念](./01-concepts.md)** — 從第一原理講 OAuth 和 OIDC:四個角色、Authorization Code flow,以及 `state`、PKCE、`nonce` 為什麼存在。如果上面任何一個詞對你來說是新的,先讀這一章。
2. **02 — Footguns**(下一章) — 上面表格裡的每一項防禦,用天真版被打穿 / 修法 / 有測試證明的方式教學。
3. **03** 和 **詞彙表(glossary)** — 更深入的機制與術語,會在前面章節需要時被引用。

光讀就足以理解概念,但這個 repo 是設計來給你 *跑* 的:

```bash
go run ./cmd/oauthclient
```

在讀第 2 章之前或同時,先跑一次——親眼看到真實的 flow 把每一步印出來(state 生成、redirect 發出、code 交換、權杖驗證),會讓一個一個 footgun 的講解變得具體,而不是抽象。

**→ [第 1 章 — 核心概念:從第一原理理解 OAuth 2.0 與 OIDC](./01-concepts.md)**

---

<!-- nav -->
[English](../en/00-overview.md) · **繁體中文** · [简体中文](../zh-Hans/00-overview.md)
— · [index](../README.md) · [next: 01-concepts »](./01-concepts.md)
