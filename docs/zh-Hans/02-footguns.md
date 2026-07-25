<!-- nav -->
[English](../en/02-footguns.md) · **简体中文** · [繁體中文](../zh-Hant/02-footguns.md)
[« 01-concepts](./01-concepts.md) · [index](../README.md) · [03-architecture »](./03-architecture.md)

# 第 2 章 — 那些 footgun，以及它们是怎么被防住的

第 1 章搭好了心智模型：OAuth 授予的是*访问权限*，OIDC 证明的是*身份*，而带 PKCE 的 Authorization Code flow（授权码流程）就是客户端安全拿到 token 的方式。这一章是真正的payoff——把一个朴素的 OAuth/OIDC 客户端会被攻破的每一种具体方式（也就是所谓的 *footgun*，字面意思是"朝自己脚开枪"，指那些协议或 API 本身就允许你搬起石头砸自己脚的设计）一一拆开：错误长什么样、它能撑起什么攻击、这个仓库交付了什么防御、以及哪个测试能证明这个防御真的有效。

下面每一小节都遵循**同一套四段式结构**，所以你可以按任意顺序阅读：

1. **这个 footgun 是什么** —— 直白地陈述这个错误。
2. **朴素版本为什么会被攻破** —— 一个具体的攻击场景，不是空谈。
3. **正确版本怎么防御** —— 这个仓库实际做了什么，附上真实的代码路径。
4. **测试怎么证明这一点** —— 如果这个防御被回归破坏就会失败的对抗性测试或单元测试，附上文件和函数的链接。

在开始之前先说一句诚实话。这个项目在"库来做"和"我们手写"之间划了一条硬线：签名和标准 claim（声明）校验，交给维护良好的 `coreos/go-oidc` 库去做——手写 JWT 加密逻辑*本身*就是一个 footgun（见 footgun 5）。这个仓库手写的防御，是库留给调用方去做的那部分"请求绑定"检查。而对于那些已经写好、但**还没接入实际流程**的防御，这一章会把话说透（见 footgun 7）。roadmap（路线图）上的东西绝不会被包装成"已完成"。

全文引用的对抗性测试都在 `internal/oauth/attack_test.go` 和 `internal/oauth/refresh_attack_test.go` 里；每项防御对应的单元测试放在各自的包旁边。

---

## Footgun 1 — 回调（callback）上的 CSRF

**这个 footgun 是什么。** 你的客户端的回调 URL（`/callback`）会接受任何一个打到它上面的授权码，却没有任何办法判断"发起这次流程的是不是眼前这个浏览器"。这个回调是一个普通的 GET 请求；任何人都能构造一个指向它的链接。

**朴素版本为什么会被攻破。** 这就是所谓的*登录 CSRF*（login CSRF，也叫账户固定攻击，account fixation）。攻击者用**自己的**账户发起一次真实的 OAuth 流程，一路走到拿到一个合法的授权码，但**不去兑换它**。相反，攻击者诱导你已经登录的浏览器去访问你的客户端的回调 URL，但携带的是*攻击者自己*的授权码（可以用一个图片标签、一个链接、一次重定向来做到）。你的客户端看到的是一个格式完全正确的回调，于是兑换了这个 code，悄无声息地把*你的*会话绑定到了*攻击者的*账户上。从那以后，你保存的一切——支付方式、上传的文件、笔记——都流进了一个攻击者能控制、之后能登录进去的账户。你完全不会察觉，因为登录"成功了"。

**正确版本怎么防御。** 在发起重定向之前，客户端生成一个不可预测的 `state` 值并记住它。授权服务器会在回调时把这个 `state` 原样带回来。客户端只有在返回的 `state` 与自己存的一致时，才会接受这次回调——而且比对时用的是*常量时间比较*（constant-time compare），这样比较过程本身也没法被人用计时攻击试探出来。因为攻击者猜不到绑定在你的浏览器这次流程上的 `state`，他伪造的回调只能带着错误的 `state`，于是被拒绝。

- 生成：`internal/state` → `NewRandomString()` 产生 256 位熵（用 `crypto/rand` 生成 32 个随机字节，再做 base64url 编码，得到 43 个字符）。
- 比较：`internal/state` → `ConstantTimeEqual()` 包装了 `crypto/subtle.ConstantTimeCompare`。
- 强制执行：`internal/oauth` → `Flow.Finish()` 在对这个 code 做任何进一步处理之前，先用 `state mismatch: possible CSRF` 拒绝请求（`flow.go` 里的 `ConstantTimeEqual(req.State, cb.State)` 这道守卫）。

**测试怎么证明这一点。** `TestAttack_stateMismatchRejected`（`internal/oauth/attack_test.go`）先跑一次真实的授权请求，然后把返回的 `state` 篡改成 `"tampered-state"`——这正是一次伪造回调该有的样子——并断言 `Finish` 会返回错误。在单元测试层面，`TestConstantTimeEqual`（`internal/state/state_test.go`）钉死了这个比较器的行为，包括长度不同的输入一定不相等这一点。

---

## Footgun 2 — id_token 重放（replay）

**这个 footgun 是什么。** 你验证了一个 `id_token` 确实是由授权服务器签发的，然后就把它当成一次新鲜的登录。但一个签名只能证明这个 token *在某个时刻被 AS 签发过*——不能证明它属于*正在发生的这一次*登录尝试。

**朴素版本为什么会被攻破。** 一个已签名的 `id_token` 是一份自包含、可携带的身份证明。如果攻击者截获了一个合法的 token——从服务器日志、共享设备、泄露的备份、被攻破的代理里——他就能把这个签名完全正确的 token 拿出来，在一次*全新*的登录尝试里提交给你的客户端。每一项签名检查都会通过，因为这个 token 真的是正版的；它只是被*重放*了而已。如果没有按每次请求做绑定，你的客户端就没法分辨"用户刚刚认证过"和"有人重新提交了上周的 token"这两种情况。

**正确版本怎么防御。** 客户端为每次请求生成一个全新的、不可预测的 `nonce`，在 `/authorize` 时把它带上。AS 会把这个 `nonce` 作为一个 claim 嵌进 `id_token` 里。**在**库已经验证过这个 token 是正版的**之后**，客户端再检查这个 `nonce` claim 是否等于自己为*这次*流程生成的那个值。一个被重放的 token 携带的是旧的 `nonce`，对不上，于是被拒绝。这项检查特意放在调用方一侧：JWT 库负责确认 token 是真的，但把它绑定到*你这次请求*上，是留给调用方去做的——这正是这个项目要补上的那道缺口。空的 `nonce` 会被当成校验失败，而不是直接放行，这样重放防护就没法被悄悄跳过。

- 检查：`internal/oidcverify` → `CheckNonce(want, gotFromToken)` —— 对空值*或*不匹配的值都会拒绝，使用的是常量时间比较器。
- 顺序：`internal/oauth` → `Flow.Finish()` 先调用 `verifier.Verify(...)`，*然后*才调用 `CheckNonce(req.Nonce, idt.Nonce)`——`nonce` 检查只会发生在一个已经通过验证的 token 上。

**测试怎么证明这一点。** `TestAttack_replayedNonceRejected`（`internal/oauth/attack_test.go`）先走完一次真实的授权步骤，然后把流程里记住的 `nonce` 换成 `"a-different-nonce-than-the-token-carries"`——模拟一个绑定在*另一次*请求上的 `id_token` 出现在这次回调里——并断言 `Finish` 会拒绝它。

---

## Footgun 3 — PKCE 降级攻击

**这个 footgun 是什么。** PKCE（Proof Key for Code Exchange，代码交换验证密钥）把 code 的兑换和一个只有原始客户端知道的秘密绑定在一起。RFC 7636 定义了*两种*方式：`S256`，客户端发送 `BASE64URL(SHA256(verifier))`；以及 `plain`，challenge 就直接*等于* verifier，不做任何哈希。一个提供或接受 `plain` 的客户端——哪怕只是当作"降级兜底"——就存在降级 footgun。

**朴素版本为什么会被攻破。** PKCE 的整个意义就在于，即使攻击者截获了前端信道上的 `code_challenge`，也依然没法完成兑换，因为他还需要那个没被哈希过的 `code_verifier`，而这个 `code_verifier` 从来不会经过前端信道。用了 `plain` 之后，challenge 本身*就是* verifier——于是截获 challenge 的攻击者直接就拿到了 verifier，自己就能兑换一个被偷走的授权码。哪怕只是在 `S256` 之外*同时*提供 `plain` 也已经足够危险：中间人可以把请求硬降级成 `plain`，从而瓦解整个保护。

**正确版本怎么防御。** `internal/pkce` 包只生成 **S256 一种**配对，并且*根本没有暴露任何 `plain` 选项*——这个降级不是一个默认关闭的开关，而是压根就在 API 里够不着。这个包把哈希计算委托给了官方的 `golang.org/x/oauth2` 辅助函数（`GenerateVerifier`、`S256ChallengeFromVerifier`），`Pair.Method` 永远是字符串 `"S256"`。流程引擎在 `/authorize` 时用 `oauth2.S256ChallengeOption` 接入这个包，在 token 交换时用 `oauth2.VerifierOption`（都在 `internal/oauth`，`Flow.Start` / `Flow.Finish` 里）。

**测试怎么证明这一点。** `internal/pkce/pkce_test.go` 里的三个测试把这一点钉死了：`TestNewPair_challengeIsS256OfVerifier` 断言 method 是 `"S256"`，而且——关键的一点——challenge **不等于** verifier（这正是 `plain` 会产生的结果）；`TestChallengeMatchesRFC7636Vector` 把输出结果和 RFC 7636 附录 B 的官方测试向量对齐，任何对哈希逻辑的意外改动都会被抓出来；在流程这一层，`TestAttack_wrongPKCEVerifierRejected`（`internal/oauth/attack_test.go`）确认了 token 端点会拒绝一次 verifier 和之前发送的 challenge 对不上的兑换请求。

---

## Footgun 4 — 混淆攻击（mix-up attack）

**这个 footgun 是什么。** 当一个客户端要对接**多个**授权服务器时（比如同时有"用 Google 登录"*和*"用企业 IdP 登录"），它必须知道某次回调*到底来自哪个* AS。如果它只是想当然地假设，一个能控制或影响其中一个 AS 的攻击者，就可以把两边的线路搅在一起。

**朴素版本为什么会被攻破。** 这就是经典的*混淆攻击*，用一张图讲会更清楚。受害者本来想通过正规的 AS（**AS-A**）登录，但攻击者运营着客户端同样信任的第二台服务器（**AS-Evil**）。攻击者操纵受害者，让授权*请求*实际发往了 AS-A，但客户端却被诱导，误以为响应来自 AS-Evil——于是它把这个 code（或者用于兑换的凭证）发到了*错误*的 token 端点。如果客户端把一个 AS-A 签发的 code 拿去 AS-Evil 的端点兑换，攻击者就能收割到这个 code；反过来，如果它把一个攻击者提供的 code 拿到 AS-A 去兑换，却误以为对方是 AS-Evil，那线路就是反方向搅乱的。不管哪种方向，"我到底在跟谁对话？"这份混乱本身，就是漏洞所在。

```mermaid
sequenceDiagram
  autonumber
  participant U as User (browser)
  participant C as Client (multi-AS)
  participant A as AS-A (honest)
  participant E as AS-Evil (attacker)

  Note over C: 客户端同时信任 AS-A 和 AS-Evil
  U->>C: 发起登录（攻击者引导流程走向 AS-Evil）
  C->>U: 重定向到 AS-A 的 /authorize
  U->>A: 在 AS-A 上完成认证
  A->>U: 带着合法的 AS-A code 重定向回来
  U->>C: 回调 —— 但这次到底是哪个 AS 发的？
  Note over C: 朴素客户端直接假设是 AS-Evil →<br/>把 AS-A 的 code 发到了 AS-Evil 的 token 端点
  C->>E: POST /token（携带 AS-A 的 code）
  E-->>C: 攻击者现在拿到了一个合法的 AS-A code
  Note over C: RFC 9207 修复：AS-A 在回调上盖上 iss=AS-A；<br/>客户端因 iss 与预期不符而拒绝
```

**正确版本怎么防御。** RFC 9207 在授权*响应*（也就是回调）里加了一个 `iss`（issuer，发行方）参数。客户端会记录自己是拿哪个 issuer 发起这次流程的，等回调到来时，先确认返回的 `iss` 和这个预期的 issuer 一致，*然后*才去动这个 code。一次被搅乱了线路的响应会携带错误的 `iss`，于是被拒绝。

- 检查：`internal/oidcverify` → `CheckIssuer(want, gotFromCallback)` —— 如果预期的 issuer 没设置、回调里没带 `iss`、或者两者不匹配（用常量时间比较），就会拒绝，报错信息是 `iss mismatch: possible mix-up attack`。
- 强制执行：`internal/oauth` → `Flow.Finish()` 会在 `state` 检查之后、code 兑换之前，紧接着调用 `CheckIssuer(f.Issuer, cb.Iss)`。

**测试怎么证明这一点。** `TestAttack_issMismatchRejected`（`internal/oauth/attack_test.go`）走完一次真实的授权步骤，把回调里的 `iss` 篡改成 `"https://evil.example"`，并断言 `Finish` 会拒绝它。

---

## Footgun 5 — id_token 伪造

**这个 footgun 是什么。** 一个 `id_token` 只有在你*验证*过它之后才算得上是身份证明——它的签名（证明是 AS 签发的、没被篡改过）、它的 `aud`（受众，证明这个 token 是为*你的* `client_id` 铸造的）、它的 `iss`（可信的发行方）、以及它的 `exp`（没有过期）。跳过其中任何一项——或者更糟，直接解码 JWT、不检查签名就相信里面的 claim——都会把 `id_token` 变成一份攻击者随手可编辑的文本文件。

**朴素版本为什么会被攻破。** JWT 说到底就是 base64url 编码的 JSON，后面挂了个签名。如果你不验证签名就去读 `sub`，攻击者只要把 `sub` 改成任意用户，就能以那个人的身份登录。如果你验证了签名却跳过了 `aud`，攻击者就能拿一个为*另一个应用*铸造的 `id_token`，重放到你这边。如果你跳过了 `exp`，一个过期已久的身份声明就会被永远当真。

**正确版本怎么防御——以及为什么它被委托了出去。** 这是这个仓库刻意**不**手写的一个 footgun，因为**手写 JWT 加密逻辑本身就是一个 footgun**：JWKS 密钥轮换、算法混淆攻击（比如 `alg: none`、RS256 和 HS256 混淆）、以及常量时间的签名校验——恰恰是自己写的代码最容易引入新漏洞的地方。所以签名、`aud`、`iss`、`exp` 的校验，都委托给了维护良好的 `coreos/go-oidc` 库。**调用方**从 provider 构造一个 `*oidc.IDTokenVerifier`（配置好期望的 `client_id` 作为 audience），把它传进 `Flow.Finish`，由后者在 `internal/oauth` 里调用 `verifier.Verify(ctx, rawID)`；任何签名/`aud`/`iss`/`exp` 校验失败都会返回错误，流程随之失败关闭（fail closed）。之所以特意把 verifier 的构造放在调用方一侧（真实流程里在 `cmd/oauthclient`，对抗性测试里则在各自测试的 setup 里）,是刻意的设计——这样测试才能注入 mock provider 自己的 verifier。`internal/oidcverify` 的包文档把这个分工写得很明确：库负责 token 本身的合法性，调用方负责请求绑定（`nonce`、回调 `iss`）。

**测试怎么证明这一点。** `internal/oauth/attack_test.go` 里的两个对抗性测试直接对着这个被委托出去的 verifier 下手：`TestAttack_forgedSignatureRejected` 用一把*不在* provider JWKS 列表里的、不同的 RSA 私钥签发一个 `id_token`（甚至复用了真实的 `kid` 头字段），并断言 `verifier.Verify` 会拒绝它；`TestAttack_wrongAudienceRejected` 签发一个*签名完全正确*、但 audience 是 `"a-different-client"` 的 token，并断言 audience 检查会拒绝它。这两个测试用的都是真正的 `coreos/go-oidc` verifier，而不是一个桩（stub）。

---

## Footgun 6 — 静态存储的 token（token at rest）

**这个 footgun 是什么。** token（access token、refresh token、`id_token`）必须在两次运行之间被持久化到某个地方。如果它们落进了一个机器上其他用户也能读的文件里，那么即使协议的每一步都做对了，这些 token 也照样是被泄露的。

**朴素版本为什么会被攻破。** refresh token 是一份长期有效的持有者凭证（bearer credential）——谁拿到它，谁就能铸造新的 access token。把 token 写进一个全局可读或同组可读的文件（`0644`）里，意味着这台机器上的任何其他本地用户、任何备份任务、任何日志转发代理，都能把它捞走。还有一种更隐蔽的变体：*非原子*地写文件，可能会在写入的这段窗口期里，留下一个写了一半、或者短暂全局可读的文件；一旦中途崩溃，还会留下一个被截断的文件。

**正确版本怎么防御。** `internal/tokenstore` 做了三件事：（1）`Save` 先在*同一个目录*下创建一个 `0600` 权限的临时文件，显式地对它 `Chmod` 成 `0600`（防范 umask 带来的各种意外），再用 `os.Rename` 把它换到最终位置——这样写入就是**原子的**，而且结果永远是 `0600`，就算目标文件之前是以更松的权限存在的也一样；（2）`Load` 会**拒绝**读取任何权限比 `0600` 还松的文件（`perm&0o077 != 0`），失败关闭并给出一条可操作的错误信息，而不是悄悄信任一份已经暴露出去的文件。这个包的文档也很坦白地说，生产环境更好的选择是操作系统自带的钥匙串（keychain）——这里用 `0600` 文件，是为了做一个自包含、跨平台的演示而刻意接受的一个权衡（README 的 roadmap 里也提到了这一点）。

**测试怎么证明这一点。** 在 `internal/tokenstore/tokenstore_test.go` 里：`TestSave_writes0600` 断言一个刚保存出来的文件权限恰好是 `0600`；`TestLoad_refusesInsecurePerms` 把一个文件 chmod 成 `0644`，断言 `Load` 会报错；`TestSave_overwritesPreexistingLoosePermsTo0600` 预先创建一个 `0644` 的文件，断言 `Save` 会把它强制改回 `0600`——证明这条原子重命名的路径能修复一个已经暴露的文件，而不是继承它原本松散的权限。

---

## Footgun 7 — 开放重定向（open redirect）

**这个 footgun 是什么。** `redirect_uri` 是授权码被送达的地方。如果客户端（或 AS）按*前缀*、*子串*或任何模糊匹配的方式来接受重定向目标，攻击者就能构造出一个能通过检查、却指向他自己控制的地方的 URL——于是这个 code 就落进了攻击者手里。

**朴素版本为什么会被攻破。** 模糊匹配永远都有办法绕过去。`startswith("https://app.example/callback")` 会被 `https://app.example/callback.evil.com` 或者 `https://app.example/callback/../evil` 绕过；子串匹配会被 `https://evil.com/https://app.example/callback` 绕过；像 `...?next=evil` 这样在查询字符串上加一段尾巴，也能滑过朴素的比较。这些当中任何一种如果被检查放行，就会变成一个能泄露 code 的开放重定向。

**正确版本怎么防御。** `internal/redirect` 实现了一份**精确匹配的允许列表（allowlist）**：说到底就是一次集合成员检查，仅此而已。`Allowed(uri)` 只有在 `uri` 与注册集合里的某一项逐字节完全相同时才返回 true（空字符串永远会被拒绝）。没有前缀逻辑，没有归一化，也没有子串匹配——包文档里直接写明，前缀/子串匹配是"可被绕过、明令禁止"的。

> ⚠️ **诚实的局限性。** 这份允许列表已经实现并且有单元测试覆盖，但它**还没有被接入到流程引擎里。**`internal/oauth` 目前用的是一个固定的 loopback `redirect_uri`，依赖 provider 自己那边注册好的重定向匹配；`flow.go` 里的包文档对此直言不讳，README 也把"把这份允许列表接进流程"列为一项已知局限 / roadmap 事项。所以这项防御是存在的，而且是*独立*被证明有效的——但目前还没有在端到端流程里被强制执行。请把它当成一个"随时可以接入、但目前还没接入"的组件，而不是一道正在生效的流程守卫。

**测试怎么证明这一点。** `TestAllowlist_exactMatchOnly`（`internal/redirect/redirect_test.go`）注册一个精确的 URI，断言它会被放行，然后依次喂入一整批"看起来很像但其实不对"的输入——`.../callback/../evil`、`callback.evil.com`、子串嵌入攻击、`?next=evil` 尾巴、协议切换（`https` 换成 `http`）、以及空字符串——并断言**每一个**都会被拒绝。

---

## Footgun 8 — 把 M2M token 当成用户登录

**这个 footgun 是什么。** Client Credentials 授权类型（grant）是给机器对机器（machine-to-machine，M2M）认证用的：一个服务以*自己*的身份认证，全程没有人、也没有浏览器参与。所以它**不会签发 `id_token`**，也**不携带任何用户身份**。这个 footgun 就是把它返回的 access token，当成了"有个用户登录了"。

**朴素版本为什么会被攻破。** 如果你的登录代码路径把"我拿到了一个 access token"直接等同于"一个用户完成了认证"，那么一个代表*机器*而非*人*的 M2M token，就能被喂进这条路径里。这里面根本没有 `sub` 可以拿来识别一个用户，往好里说，你登录的是一个不存在的幽灵用户；往坏里说，如果你从这些机器范围的 claim 里硬凑出一个"身份"，你就把一个服务账户和一次人类会话混为一谈了。这正是第 1 章里"授权 vs. 认证"这个混淆，落到最具体的一次现场。

**正确版本怎么防御。** `internal/clientcreds` 让这个错误变得*结构性地不可能*，而不是仅仅停留在"不建议这么做"。它的 `Result` 类型只有 `AccessToken`、`TokenType`、`Expiry` 三个字段——**没有 `Subject`、没有 `IDToken`、也没有任何 claims 字段**。返回值里字面意义上没有任何东西可以被误认成用户身份。这个授权流程通过官方的 `golang.org/x/oauth2/clientcredentials` 辅助库来完成。正如第 1 章说的那样：如果压根就没发生过认证，代码就不会递给你任何看起来像身份的东西。

**测试怎么证明这一点。** `TestResult_hasNoUserIdentity`（`internal/clientcreds/attack_test.go`）用反射（reflection）断言 `Result` 结构体上不存在 `IDToken`、`Subject`、`IDTokenClaims`、`User` 中的任何一个字段——所以只要有人加上这样一个字段，这个测试就会立刻失败，把这份保证钉死在类型层面。另外，`TestAttack_wrongSecretRejected` 确认了当 client secret 错误时，这个授权流程会失败关闭。

---

## Footgun 9 — 重放已失效的 refresh token

**这个 footgun 是什么。** 支持 *refresh token 轮换（rotation）*的 provider，每次你刷新时都会发回一个**新的** refresh token，同时让旧的那个失效。如果你的客户端在轮换之后还继续用最初那个 refresh token，它会失败——更重要的是，重放一个已经被轮换掉的 refresh token，本身就是 token 被盗用的一个公认信号（意味着一个被偷走的 token 正在和合法的那个并行使用）。

**朴素版本为什么会被攻破。** 假设你的客户端做了一次刷新，却忽略了响应里的新 refresh token，继续保留最初那一个。到下一次刷新时，这个 token 已经过期失效——provider 会拒绝它，你的会话就此中断。轮换机制存在更深层的原因：如果攻击者偷走了一个 refresh token 并使用了它，轮换机制会导致攻击者或合法客户端中的一方，下一次提交的会是一个已经失效的 token，从而让 provider 能够*侦测到*这次盗用。一个死抱着旧 token 不放的客户端，既会把自己搞坏，也会破坏这套侦测机制。

**正确版本怎么防御。** `internal/oauth` → `Flow.Refresh()` 使用 `x/oauth2` 的 `TokenSource`，它会发送 `grant_type=refresh_token`，并返回一个 `RefreshResult`，其 `RefreshToken` 字段携带的是**provider 实际返回的那个——也就是被轮换过的那个**。文档注释里明确写着，调用方**必须**持久化这个返回的 `RefreshToken`，并丢弃自己传进去的那一个。一个已经被轮换掉的、或者其他形式失效的 token，会在 `src.Token()` 这一步失败，整个方法随之失败关闭。

**测试怎么证明这一点。** 在 `internal/oauth/refresh_attack_test.go` 里：`TestAttack_staleRefreshRejected` 跑完一次完整的流程，先做一次刷新（这会把 token 轮换掉），然后用那个已经失效的原始 token 尝试*第二次*刷新，并断言它会被拒绝——这同时证明了轮换确实发生了、而且旧 token 确实已经失效。`TestAttack_forgedRefreshRejected` 断言一个凭空编造的 refresh token 会被直接拒绝。

---

## 小结

| # | Footgun | 防御 | 由谁证明 |
|---|---|---|---|
| 1 | 回调上的 CSRF | 不可预测的 `state` + 常量时间比较 | `TestAttack_stateMismatchRejected`、`TestConstantTimeEqual` |
| 2 | id_token 重放 | 每请求一个的 `nonce`，在验证之后由调用方检查 | `TestAttack_replayedNonceRejected` |
| 3 | PKCE 降级 | 只有 S256；API 里没有 `plain` | `TestChallengeMatchesRFC7636Vector`、`TestNewPair_challengeIsS256OfVerifier` |
| 4 | 混淆攻击 | 回调 `iss` 检查（RFC 9207） | `TestAttack_issMismatchRejected` |
| 5 | id_token 伪造 | 签名/aud/iss/exp 通过 `coreos/go-oidc` 的 JWKS（委托出去） | `TestAttack_forgedSignatureRejected`、`TestAttack_wrongAudienceRejected` |
| 6 | 静态存储的 token | 原子写入 `0600`，拒绝不安全的权限 | `TestSave_writes0600`、`TestLoad_refusesInsecurePerms` |
| 7 | 开放重定向 | 精确匹配的允许列表 —— ⚠️ **已实现并测试，尚未接入流程** | `TestAllowlist_exactMatchOnly` |
| 8 | 把 M2M token 当成用户登录 | Client Credentials 的 `Result` 没有身份字段 | `TestResult_hasNoUserIdentity` |
| 9 | 重放已失效的 refresh token | 轮换：采用新 token，拒绝旧 token | `TestAttack_staleRefreshRejected`、`TestAttack_forgedRefreshRejected` |

用 `go test ./...` 把它们全部跑一遍。第 3 章会把视角拉远,看整体*架构*——这些包是怎么组合起来的、流程引擎坐落在哪里、以及代码为什么要这样拆分。

**→ [第 3 章 — 架构](./03-architecture.md)**

---

<!-- nav -->
[English](../en/02-footguns.md) · **简体中文** · [繁體中文](../zh-Hant/02-footguns.md)
[« 01-concepts](./01-concepts.md) · [index](../README.md) · [03-architecture »](./03-architecture.md)
