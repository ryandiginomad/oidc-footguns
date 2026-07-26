<!-- nav -->
[English](../en/02-footguns.md) · **简体中文** · [繁體中文](../zh-Hant/02-footguns.md)
[« 上一章：01-concepts](./01-concepts.md) · [index](../README.md) · [下一章：03-architecture »](./03-architecture.md)

# 第 2 章：各种 footgun，以及它们是怎么被防住的

九个，一个接一个。每一个都是那种编得过、跑得动、review 也挑不出毛病的代码，而它已经坏了。

底下每一个都有一支测试回答它：拿真的攻击去打出货版代码，然后要求它拒绝。这批 adversarial 测试分在三个文件里。`internal/oauth/attack_test.go` 收了七支，全部瞄准 flow 引擎；剩下的在 `internal/oauth/refresh_attack_test.go` 和 `internal/clientcreds/attack_test.go`。unit test 就摆在它负责的那个 package 旁边。`go test ./...` 把全部跑一次，对手是 `internal/mockidp` 这台 mock provider，它用一把真的 RSA 密钥签 token。下面说某个伪造「被拒绝了」的时候，动手拒绝它的是一次货真价实的签章验证，密钥现查自一份活的 JWKS。

| Footgun | 证明它的测试 |
|---|---|
| [1. Callback 上的 CSRF](#footgun-1callback-上的-csrf) | `TestAttack_stateMismatchRejected` |
| [2. id_token 重放](#footgun-2id_token-重放) | `TestAttack_replayedNonceRejected` |
| [3. PKCE 降级](#footgun-3pkce-降级) | `TestAttack_wrongPKCEVerifierRejected` |
| [4. Mix-up 攻击](#footgun-4mix-up-攻击) | `TestAttack_issMismatchRejected` |
| [5. id_token 伪造](#footgun-5id_token-伪造) | `TestAttack_forgedSignatureRejected` |
| [6. 躺在磁盘上的 token](#footgun-6躺在磁盘上的-token) | `TestSave_overwritesPreexistingLoosePermsTo0600` |
| [7. Open redirect](#footgun-7open-redirect) | `TestAllowlist_exactMatchOnly` |
| [8. 把 M2M token 当成用户登录](#footgun-8把-m2m-token-当成用户登录) | `TestResult_hasNoUserIdentity` |
| [9. 重用被轮替掉的 refresh token](#footgun-9重用被轮替掉的-refresh-token) | `TestAttack_staleRefreshRejected` |

---

## Footgun 1：Callback 上的 CSRF

先看你第一次会写出来的那个 callback handler。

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

第 0 章已经带攻击者走过这个 handler，他手上那张 code 来自他自己的账号，所以这里从后面一步接下去。你现在登录的是他的账号。这件事很难在脑袋里摆稳，因为你什么都没被拿走。从这一秒起，你产出的每一样东西都归档到一个他想登录就登录得进去的地方，而把你送到那里的那次登录，一路顺利。

这个 handler 少了什么，那个少掉的东西本来又该从哪来？`golang.org/x/oauth2` 的 `conf.AuthCodeURL(state)` 收一个 `state` 参数，所以很多 client 确实生了，也确实送出去了。函数库把它挂上重导向网址，接着就当这个值从来没有存在过。`Exchange` 没有 `state` 参数，没有哪个变体收得下它，也没有任何管道知道曾经有过一次 callback。你生出来的那个值要不要拿去比对，是你自己得写的一行，不然就是根本不存在的一行。

产生方式、常数时间比对、doc comment 里那条长度的但书，`internal/state` 的这几件事第 1 章都拆过了。没讲的是这个比对站在哪一格。`Flow.Finish` 把它排在第二顺位，前面只有「把 authorization error 摊开来」这一步，后面才轮到 `CheckIssuer` 和 `Exchange`。轮到它的时候，那张 code 一次都还没被碰过。伪造的 callback 就死在那里，手上握着一张没兑换的 code。

`TestAttack_stateMismatchRejected`（`internal/oauth/attack_test.go:37`）驱动一次真的 `/authorize`，接住回来的 callback，把 `cb.State` 盖成 `"tampered-state"`，然后要求 `Finish` 交出一个错误。它下面垫着 `TestConstantTimeEqual`（`internal/state/state_test.go:25`），把比较器钉在「其中一边刚好是另一边的前缀」那种输入上。

---

## Footgun 2：id_token 重放

签章讲的是过去。它说：这份 payload 是 Authorization Server 铸出来的，而且从那之后没有人动过一个 byte。这句话它会一直讲下去，句句属实，直到这份 token 的效期走完。

底下这段代码把它当成在讲现在：

```go
idt, err := verifier.Verify(ctx, rawIDToken)
if err != nil {
	return err
}
return startSession(idt.Subject) // 验过了，所以就是登录了
```

两行验证，一个 session。网络上找得到的 OIDC 范例大半是这个形状，而它少了一行。

发一份合法的 `id_token` 给攻击者。来源不缺：一份把 request body 记下来的访问日志、客服工程师随手附在工单上的 `.har`、一份 crash dump、一个权限伸得比谁稽核过的都远的浏览器扩展。他把它当成一次全新的登录，送进你的 client。签章验得过，因为服务器真的签了它。`iss` 对得上你信任的那个 issuer。`aud` 上写的正是你的 `client_id`，毕竟这份 token 本来就是为你铸的。只要他在一小时内动手，`exp` 也还开着。你做的每一项检查都回报成功，而这份 token 是重放的。

这样一份 token 能从哪里送进来？任何一个会收下「不是你自己的 back channel 抓回来的」`id_token` 的入口。手机端把一份 `id_token` 贴给你的后端来开 session；hybrid flow 让 `id_token` 走浏览器回来；SSO bridge 收合作伙伴递过来的 token。单走 authorization code 会把暴露面收窄，因为 token 走的是攻击者写不进去的那条通道。义务则没有跟着消失：既然你送了 `nonce`，你就得检查它。

`Flow.Start` 生这个 nonce，用的是跟 `state` 同一个 256 bit 来源，再通过 `oidc.Nonce` 串进请求。`Flow.Finish` 调用 `oidcverify.CheckNonce(req.Nonce, idt.Nonce)` 的时机一定在 `verifier.Verify` 回来之后，绝不更早，因为签章确认以前，那个 claim 只是攻击者挑的一串字。`CheckNonce` 对任一边的空值都拒绝，理由写成 `nonce missing: cannot confirm replay protection`。缺席在这里判失败，没有被算成一致。

一份货真价实、刚刚铸出来、签章正确、收件人也确实写着你的 token，只要它的 nonce 属于另一次请求，照样会被退。这件事有一支测试按着：`internal/oauth/attack_test.go:84` 的 `TestAttack_replayedNonceRejected` 把 flow 跑到 callback，再把 `req.Nonce` 换成 `"a-different-nonce-than-the-token-carries"`。光是绑错对象，flow 就停了。空值那一半归 `TestCheckNonce` 管，在 `internal/oidcverify/oidcverify_test.go:5`。

---

## Footgun 3：PKCE 降级

RFC 7636 给了两种算 PKCE challenge 的方法，其中一种根本算不上 challenge。`S256` 送的是 `BASE64URL(SHA256(verifier))`。`plain` 送的是 verifier 本身，不做哈希，只是换了个字段名。它当年写进规格，是为了 2015 年那些算不动 SHA-256 的设备。

把它请回来的那段代码很少是谁在鲁莽行事。多半是一块兼容性补丁：

```go
// 让 2019 年那批 mobile build 还能动
method := "S256"
if !clientSupportsS256(userAgent) {
	method = "plain"
}
u := authURL(clientID, redirectURI, challengeFor(verifier, method), method)
```

攻击者不必等这个分支被触发。方法他自己挑就行，前提是他改得到那个正在送出去的 authorization request，而前端通道能站的位置不少：同一台设备上抢注册了你自订 URL scheme 的另一个 app、别人编出来的 in-app 浏览器、公司 IT 要用户装上去的代理服务器。

于是他改两个字段。`code_challenge_method` 变成 `plain`，`code_challenge` 换成他自己挑的值，叫它 `X`。用户接着在真的 provider 上真的登录、真的按下同意。服务器把 `X` 跟它即将发出的那张 code 存在一起，因为送到它面前的 challenge 就是它会留下的那一个。code 从他本来就在读的那条通道回来，他收下。

现在他拿这张 code、你那个公开的 `client_id`，加上 `code_verifier=X`，往 token endpoint 送。`plain` 的规则是拿收到的 verifier 去比存下来那个 challenge，服务器看到 `X` 等于 `X`，token 就交出去了。你的 app 晚一步拿同一张 code 去兑换，得到的回复是这张已经用掉了。用户那边看到的，是一次没有理由的登录失败。

```mermaid
sequenceDiagram
  autonumber
  participant Y as 你的 app
  participant M as 攻击者<br/>（站在前端通道上）
  participant AS as Authorization Server

  Y->>M: /authorize（method=S256，<br/>code_challenge=S256(v)）
  Note over M: 两个字段都改掉：<br/>method=plain、code_challenge=X
  M->>AS: /authorize（method=plain、code_challenge=X）
  AS-->>M: 带着 code 导回来
  Note over M: 把 code 留下。<br/>X 是他挑的，verifier 等于在他手上
  M->>AS: POST /token（code、client_id、<br/>code_verifier=X）
  Note over AS: plain：verifier 等于存下的 challenge 吗？<br/>X == X，是的
  AS-->>M: access_token + id_token
  Y->>AS: POST /token（code、code_verifier=v）
  AS-->>Y: 拒绝：这张 code 已经用掉了
```

`internal/pkce` 把它构得到的那一段处理掉了。`New()` 回传的 `Pair`，`Method` 是字面值 `"S256"`，而整个 package 里没有任何参数、选项或第二个构造函数生得出别的东西。哈希本身交给 `oauth2.GenerateVerifier` 和 `oauth2.S256ChallengeFromVerifier`。`Flow.Start` 用 `oauth2.S256ChallengeOption(p.Verifier)` 挂上 challenge，`Flow.Finish` 用 `oauth2.VerifierOption(req.Verifier)` 把原始 verifier 送回去。

这样买到了什么，得讲清楚，因为上面那张图拿去打一个只做 S256 的 client，一样打得穿。强制执行这件事发生在 Authorization Server 那一端，而通往降级的路有两条。规格替你关掉的是其中一条。

OAuth 2.0 的 security best current practice，也就是 RFC 9700，把两边的义务分得很开。Client **SHOULD** 用 S256，那份文件说它是唯一不会暴露 verifier 的方法。Server **MUST** 支持 PKCE，而且 **MUST** 拿收到的 verifier 去对它发 code 当下记下的 challenge 与 method。第二条要求杀掉的是比较便宜的那个攻击：某人手上有你的 code 和你的 S256 challenge，跑去 token endpoint 宣称自己用的是 `plain`，再把 challenge 原样当成 verifier 交回去。上面那张图它管不到，因为在那条路上，被记下来的 method 真的就是 `plain`，请求在抵达之前就被改写过了。

RFC 9700 和 OAuth 2.1 的草案都没有直接禁掉 `plain`；草案里那些算不动 SHA-256 的 client 仍然可以用，由 server 自己选择是否开放。所以把它从你这一侧删掉，删掉的是你真正管得到的两样东西：一个不必攻击者出手就把降级递给他的分支，还有某人凌晨三点为了让一个坏掉的 client 重新能动而扳下去的那个设置开关。

method 字符串只是第一关。`TestNewPair_challengeIsS256OfVerifier`（`internal/pkce/pkce_test.go:8`）看完它，再去看真正分辨这两种方法的那件事：断言 challenge 不等于 verifier。拿 RFC 7636 附录 B 的官方向量把推导钉死，好让一个有算、但悄悄算错的哈希也躲不掉，这件事交给 `TestChallengeMatchesRFC7636Vector`（`internal/pkce/pkce_test.go:38`）。到了 flow 这一层，一趟已经走到正当 callback 的 flow，只要 `req.Verifier` 换成对不上先前那个 challenge 的字符串，兑换就失败（`TestAttack_wrongPKCEVerifierRejected`，`internal/oauth/attack_test.go:117`）。

---

## Footgun 4：Mix-up 攻击

前面每一个 footgun，落点都是一个只跟一台 Authorization Server 讲话的 client。这一个要两台，而第二台比听起来好弄。

你的登录页面上有「使用 Google 登录」，也有「使用贵公司的 IdP 登录」，而后面那个选项是自助的：企业客户自己注册 issuer、自己的 endpoint、自己的 metadata 网址。攻击者以客户身分申请一个。他现在是你的 client 信任的 issuer 之一，什么都没攻破，而这就是全部的前置条件。

接下来看线是怎么接错的。

先让受害者对着他的租户启动一次登录，一条链接就够。你的 client 每一步都做对了。它生 `state`、生 `nonce`、生一组 PKCE，记下这趟 flow 属于他的 issuer，再把浏览器导去他的 `/authorize`。那个 endpoint 归他管，所以他没有给登录页面，而是回了一个自己的重导向，把浏览器送往 Google 真正的 `/authorize`，带着你的 Google `client_id` 和你注册过的 `redirect_uri`。受害者的 Google session 还活着，几个月前也同意过你的 app，所以画面上什么都不会出现。Google 为受害者发了一张 code，把浏览器送去你的 callback。

callback 这下握着一张来自 Google 的 code，而它无从得知。参数就 `code` 和 `state` 两个，`state` 对得上，本来就该对得上，因为这确实是你的 app 在这个浏览器里启动的那趟 flow。前面三节的防御全部完好，只是没有一个在回答这个问题。于是你的 client 去查它唯一有的那笔记录，记录说这趟 flow 属于他的 issuer，Google 的 code 就这样 POST 去了他的 token endpoint。

他自己拿去 Google 兑换，受害者的 token 落在他手上。你的 app 连同 code 一起送过去的 client 凭证，本来就是注册在他那里的，所以那部分不痛不痒，除非你的 client 在多家 provider 之间共用同一组 secret，而那是你顺手该去翻一下的近路。

```mermaid
sequenceDiagram
  autonumber
  participant U as 用户（浏览器）
  participant C as 你的 client<br/>（Google + 租户 IdP）
  participant E as Evil-IdP<br/>（攻击者的租户）
  participant G as Google

  U->>C: 「使用 Evil-IdP 登录」
  Note over C: 记下：这趟 flow = Evil-IdP。<br/>state、nonce、PKCE 全都生好了
  C->>E: 导向 Evil-IdP 的 /authorize
  E-->>U: 再导往 Google 的 /authorize<br/>（你的 client_id、你的 redirect_uri）
  U->>G: 已登录，也早就同意过
  G-->>C: callback：code + state<br/>（state 相符，同一趟 flow）
  Note over C: 这是谁的 code？<br/>callback 没说。<br/>记录说是 Evil-IdP
  C->>E: POST /token（Google 的 code）
  Note over E: 拿去 Google 兑换，<br/>收下受害者的 token
  Note over C: RFC 9207：Google 会在 callback 上盖 iss。<br/>CheckIssuer 拿它对 Evil-IdP，停在这里
```

那格空白由 RFC 9207 填起来：Authorization Server 会在 authorization 回应上放一个 `iss`。`oidcverify.CheckIssuer(want, gotFromCallback)` 拿它跟这趟 flow 开始时的 issuer 比对，常数时间，并且在三个方向上拒绝：预期的 issuer 从来没被设置、callback 根本没带 `iss`、以及两者不符（回报 `iss mismatch: possible mix-up attack`）。`Flow.Finish` 在 `state` 比对之后立刻调用它，接错线的 code 走不到 `Exchange`。

中间那个拒绝最有意思，也附了一张帐单。没有实作 RFC 9207 的 provider 不会送 `iss`，这个 client 就直接停住，所以新接一家 provider 时它会大声坏给你看。另一种选择，是一个安安静静留在正式环境的洞，没有人会遇到它，直到有人动手攻击。少了安全参数就当成停下来的理由，这个习惯可以从这个文件抄走。

造出一个 mix-up 真正会留下的那种 callback：`state` 仍然相符，`iss` 却写着 `https://evil.example`，然后看 `Finish` 拒收它。这支测试叫 `TestAttack_issMismatchRejected`，在 `internal/oauth/attack_test.go:46`。另外两种拒绝，issuer 没设置和 `iss` 缺席，由 `internal/oidcverify/oidcverify_test.go:24` 的 `TestCheckIssuer` 收下。

---

## Footgun 5：id_token 伪造

一个文本编辑器，一个 base64 编码器，他要的就这些。JWT 是三段 base64url 用点串起来，中间那段是 JSON，读它一把密钥都不用。

```go
parts := strings.Split(rawIDToken, ".")
payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
var claims struct{ Sub, Email string }
json.Unmarshal(payload, &claims)
return startSession(claims.Sub)
```

没有人会坐下来决定要写这种东西。它是意外长出来的：有人要在 log 里塞一行用户 email，觉得去打 userinfo endpoint 太重，就抓了一个 decode helper；六周后，session 也从同一个 helper 盖出来，因为 claim 反正就摆在那里。整段代码里 `Verify` 这个字从头到尾没出现过，所以 reviewer 没有一个「漏掉的调用」可以抓。

这个标题下面藏了三种坏法，一种比一种难抓。

最直接的那种连攻击都没得演：完全不验签章。他把 `sub` 改成你们管理员的 user ID，把那一段重新编码回去，他就是管理员。没有密钥，没有时间差，没有密码学。

第二种，你验了签章，但算法是从 header 读来的，于是「该怎么验」这个决定权，你亲手交给了他。`alg: none` 曾经是出货函数库接受的值：header 说 none，签章那段是空的，验证回报成功。另一个版本只要他多写一行。provider 的 RSA 公钥在你手上，它挂在 JWKS 上，本来就不是秘密；他把 `alg` 设成 `HS256`，拿那把公钥当 HMAC 密钥。照 header 分派的函数库用你给的密钥算 HMAC，算出来对上了，然后告诉你这份 token 有效。

第三种撑得过正确的密码学。签章验得滴水不漏，`aud` 没看，你就回到第 1 章那个攻击者面前：一份由你信任的 issuer 老实签出来的 token，铸给他自己的 app，转送到你这里。你在签章处理上再小心也碰不到它。它需要一个属于自己的字段。

```mermaid
sequenceDiagram
  autonumber
  participant M as 攻击者
  participant Y as 你的 client
  participant J as issuer 的 JWKS

  Note over M: 解出 payload，把 sub<br/>改成管理员，再编码回去
  M->>Y: alg=none，签章那段留空
  Note over Y: 天真版：header 说 none，<br/>那就没东西要检查
  Y-->>M: 发出管理员的 session
  M->>Y: alg=HS256，HMAC 的密钥用的是<br/>issuer 公开的那把 RSA 公钥
  Note over Y: 天真版：header 说 HS256，<br/>那就用手上这把密钥验
  Y-->>M: 发出管理员的 session
  Note over Y: 这个 repo：verifier 由 oidc.Config{ClientID} 建出来。<br/>算法来自密钥，不来自 header
  Y->>J: 依 kid 取这把密钥
  J-->>Y: RS256 公钥
  Y-->>M: 拒绝
```

这一题，这个 repo 的防御是决定不写那段代码。JWKS 缓存、密钥轮替、算法 allowlist、`kid` 挑选、常数时间的签章比对，这五个地方全都能让你在修掉一个旧漏洞的同时引进一个新的。`cmd/oauthclient/main.go` 用 `coreos/go-oidc` 造出 `provider.Verifier(&oidc.Config{ClientID: clientID})`，交给 `Flow.Finish`，后者调用 `verifier.Verify(ctx, rawID)`，错误原样往上回。签章、`iss`、`aud`、`exp` 全部掉进同一个分支，后面的程序一行都不会跑。

verifier 造在调用端而不是造在 flow 引擎里面，是一次刻意的取舍，`Finish` 的 doc comment 写明了：它让出一点封装性，换到的是注入 verifier 的能力，而少了这个能力，下面两支测试根本存在不了。`internal/oidcverify` 的 package doc 画的是同一条线。token 本身有没有效，函数库说了算；它属不属于这一次请求，调用端说了算。这条分界就是 `oidcverify` 里刚好只有两个函数的原因。

证明留给两支测试。`internal/oauth/attack_test.go:66` 的 `TestAttack_forgedSignatureRejected` 现生一把 RSA 密钥，签出一份 `id_token`，里面 issuer 正确、audience 正确、连这趟真实请求的 `nonce` 都是对的，接着把 provider 货真价实的 `kid`（`mock-key-1`）盖进 header，好让 verifier 查得到一把存在的密钥。那份 token 每一处都对，只差他弄不到的那一样，而 `verifier.Verify` 退了它。`TestAttack_wrongAudienceRejected`（`internal/oauth/attack_test.go:95`）反过来走：mock provider 用自己的密钥签一份完全有效的 token，收件人写 `"a-different-client"`，audience 检查把它丢出去。两边的断言都跑在真正的 `coreos/go-oidc` verifier 上，setup 里没有任何一处 stub。

---

## Footgun 6：躺在磁盘上的 token

假设前面每一项检查都过了。flow 干净，`id_token` 验过，而你手上握着一张要多少 access token 就给多少的 refresh token，你用 `os.WriteFile(path, b, 0644)` 把它写出去，好让下一次运行捡得到。

这台机器上其他每一个账号都读得到那个文件。备份代理也读得到，log 收集器也是，还有那个很贴心地把工作目录一起附上的 crash reporter。

走 `internal/tokenstore` 存盘会绕远路：先在同一个目录开一个暂存盘，明确 `Chmod(0o600)`，以防 umask 有它自己的意见，再 rename 换到正式位置。结果永远是 `0600`，即使目标文件原本就存在、权限还比较松。中途崩溃的话，你拿到的是旧文件或新文件，中间没有写到一半的状态。`Load` 往另一个方向查，`perm&0o077 != 0` 的文件它一律不读，并且把看到的权限模式回报出来。

它自己的 doc comment 标出了这一切的天花板：正式环境更强的答案是操作系统的 keychain，而 `0600` 文件是为了一个要在三种操作系统上、什么都不必安装就跑得一模一样的 demo，所做的一次有记录在案的取舍。

`TestSave_overwritesPreexistingLoosePermsTo0600`（`internal/tokenstore/tokenstore_test.go:52`）先摆一个 `0644` 的文件在那里，让 `Save` 写过去，再量出 `0600`，于是你知道 rename 这条路径会修好一个已经外泄的文件，而非承接它的权限。反过来，一个好好的文件被 chmod 成 `0644`，`Load` 就会回错误而不是读它（`TestLoad_refusesInsecurePerms`，同一个文件，第 37 行）。

---

## Footgun 7：Open redirect

这一个通常从 `strings.HasPrefix` 开始。

```go
if !strings.HasPrefix(uri, "https://app.example/callback") {
	return errBadRedirect
}
```

`https://app.example/callback.evil.com` 满足它。`https://app.example/callback/../evil` 也满足。改成子字符串比对，换 `https://evil.com/?u=https://app.example/callback` 走进来。每一条模糊规则都有一个 URL 回应得了它，而那个 URL 会落在别的地方；找出来的奖品，是一张送到攻击者手上的 authorization code。

`internal/redirect` 做集合成员判定，然后就没了。`Allowed(uri)` 只在 `uri` 逐 byte 是已注册集合的成员时回传 true，空字符串永远是 false，没有前缀逻辑、没有规范化、也没有解析结果可以吵。它的 doc comment 直接把前缀与子字符串比对称作「可被绕过，且被禁止」。

> ⚠️ **诚实的限制。** 这份 allowlist 已经写好，也有 unit test。它还没接进 flow 引擎。`internal/oauth` 用的是固定的 loopback `redirect_uri`，靠 provider 自己注册的 redirect 比对，`flow.go` 开头的 package doc 白纸黑字写着这件事，README 也把它列为已知限制。请把它读成一个「随时可以采用」的组件，而不是一道现在正站在那里的防线。

注册一个 URI，确认它被允许，然后六个差一点点的变体逐一撞上来：`../evil` 的路径穿越、`callback.evil.com` 的后缀、子字符串嵌入、`?next=evil` 的尾缀、把 `http` 换成 `https`，还有空字符串。每一个都被拒绝（`TestAllowlist_exactMatchOnly`，`internal/redirect/redirect_test.go:5`）。

---

## Footgun 8：把 M2M token 当成用户登录

测试全绿，上线半年，没有任何事故回报。交互式登录那条路是第 1 章那个正确版本，`state`、`nonce`、PKCE、验过的 `id_token` 一应俱全，而且从上线第一天就是对的。坏掉的是第二条路，后来才加的，加的人当时并不是在做登录。

它是怎么长到那里去的？

你的 API 支持服务账号，所以某个合作伙伴的后端握着一组 `client_id` 和 `client_secret`，对着你的用户登录时用的同一台 Authorization Server 跑 Client Credentials grant。这里没有一步是错的。那次交换为什么不给 `id_token`，第 1 章结尾讲过了；这里要紧的是它照样会给一张 access token，而同一个 issuer 发的 access token，长相全都一样。

然后 mobile 团队需要一个 session endpoint。他们把一张 access token POST 到 `/session`，后端拿去 introspect，答案里有一个 `sub`，handler 就用那个 `sub` 盖出 session。拿真的用户一试就通，于是上线。

合作伙伴那张服务用的 token，是同一个 issuer 发的、有效的 access token。把它 POST 到 `/session`。不少 provider 会在 client-credentials token 的 `sub` 里放 client 识别码，所以 introspection 回答的是 `svc-partner-batch` 这类东西，你的 handler 为它开了一个 session，而你的 session 层授予的每一项权限，现在都归一个「被开通成每晚批量读取所有租户数据」的主体所有。谁握着那组 client secret，一台 CI runner、一个配置文件 repo、一个烧进 image 的环境变量，谁就想铸这张 token 就铸。从头到尾没有用户同意过，而 session 层看不出来。

`internal/clientcreds` 修不了那个 `/session` handler，它在另一个服务里，写的人没读过这个 package。它能做的只有一件事：拒绝成为身分的来源。它的 `Result` 长什么样，第 1 章展示过了；把类型做成那样的理由，是它不会留下任何原料。doc comment 里的一句警告，正好是那个赶着接 endpoint 的人会跳过的东西。

代价落在正当的那个情境上，抄这个类型之前你该先看到它。一个有正当理由想知道「是哪台机器在调用」的调用端，同样从 `Result` 里拿不到东西，只能改去打 introspection 或读 token 自己的 claim。让有用的那条路稍微不方便，换到的是危险的那条路构不着。

守着这条路的，是一个不存在的字段。没有代码在跑，没有东西可以被设错，而这个保证会一路成立到某个人赶时间加上一个方便字段为止。所以这片空白上压了一支测试。

要断言一个字段不存在，用的是 reflection：走过整个 struct，只要 `IDToken`、`Subject`、`IDTokenClaims` 或 `User` 之中任何一个冒出来就判失败。那支测试是 `TestResult_hasNoUserIdentity`，`internal/clientcreds/attack_test.go:36`。一支关于类型形状的测试，会在「加上那个字段」的那支 pull request 上就炸开，比它会造成的事故早好几个月。同一个文件往前，第 13 行那支 `TestAttack_wrongSecretRejected` 顾的是这个 grant 的另一半：`client_secret` 错了就 fail closed。

---

## Footgun 9：重用被轮替掉的 refresh token

bug 回报说用户大约一小时后会被注销。refresh 第一次会成功，之后就再也不会，而且本机重现不出来，因为本机那台 provider 不做轮替。

```go
res, err := flow.Refresh(ctx, saved.RefreshToken)
if err != nil {
	return err
}
saved.AccessToken = res.AccessToken // 其他什么都没存
```

往好处读，这段没错。你想要一张新的 access token，你要了，你拿到了，你存起来。回应里同时还带了一张新的 refresh token，被你丢掉了，而 provider 有做轮替：每一次 refresh 都铸一张替代品，并让刚才那张作废。你的第二次 refresh 递出去的是一具尸体。

这是看得见的那一半，也是无害的那一半。轮替存在的理由，是让 provider 侦测得到窃取。一张被偷的 refresh token 如果跟合法的那张同时在用，后动手那一方递出的，就是一张已经被轮替掉的 token，provider 看到一次它没预期的重放，而惯例的反应是把那个用户的整个 token family 撤掉。一个死抱着原始 token 不放的 client，每一次 refresh、每一个用户、永远，都在制造这个信号。

顺着往下走。要嘛 provider 的警报被你的流量淹掉，被人调成忽略，那真正的窃取就不会有人发现；要嘛警报照设计运作，你的用户被一个运作正常的防御注销。表面上是注销 bug，底下是一个坏掉的侦测器。

`Flow.Refresh` 用你传进去的那张 token 造一个 `oauth2.TokenSource`，调用 `src.Token()`，回传一个 `RefreshResult`，里面带着回来的那张 `RefreshToken`。那个类型的 doc comment 用祈使句写下义务：调用端 **MUST** 存下回传的 token，并丢掉自己递进去的那张。一张过期或凭空捏造的 token 会在 `src.Token()` 这一步失败，错误原样回传，不会退回上一个值。

好好采用轮替，自己也有一张帐单，而它会在你跑起第二个 replica 的那天送到。两边读到同一张存下的 refresh token，两边都去 refresh，第二个递出的是第一个已经轮替掉的那张，在 provider 眼里跟窃取分不出来。一开始就决定哪个 process 拥有 refresh 这件事；等第一场撤销风暴之后才补上一把锁，是更糟的起点。

跑一趟完整的 flow，refresh 一次让 mock provider 把原始 token 轮替掉，再拿同一张原始 token refresh 第二次，断言它被拒绝：`TestAttack_staleRefreshRejected`（`internal/oauth/refresh_attack_test.go:11`）。一组断言同时证明了轮替真的发生，以及旧 token 真的死了。`TestAttack_forgedRefreshRejected`（`internal/oauth/refresh_attack_test.go:44`）送出 `"totally-made-up-refresh-token"`，断言它被回绝；`TestRefresh_rotatesAndReturnsNewTokens`（`internal/oauth/refresh_test.go:10`）从另一侧守住 happy path。

---

九个洞，上面每一道防御都住在一个只有单一职责的小 package 里；第 3 章把这些 package 并排摊开，说明为什么只有 flow 引擎被允许一次认得其中不只一个。

**→ [第 3 章：架构](./03-architecture.md)**

---

<!-- nav -->
[English](../en/02-footguns.md) · **简体中文** · [繁體中文](../zh-Hant/02-footguns.md)
[« 上一章：01-concepts](./01-concepts.md) · [index](../README.md) · [下一章：03-architecture »](./03-architecture.md)
