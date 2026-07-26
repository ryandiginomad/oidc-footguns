<!-- nav -->
[English](../en/03-architecture.md) · **简体中文** · [繁體中文](../zh-Hant/03-architecture.md)
[« 上一章：02-footguns](./02-footguns.md) · [index](../README.md) · [下一章：glossary »](./glossary.md)

# 第 3 章：代码是怎么摆的

第 2 章那些检查，全部塞进同一个函数也做得出来。把值生出来、组网址、接住 callback、比对、兑换、验证、把 token 存好。单一文件三百行，整套测试照样全绿。

半年后，你带着一个问题回来打开那个文件：nonce 现在还有在比对吗？除了把整个函数读一遍，没有更小的东西回答得了你。你要找的那个比对，是兑换那堆管线中间的一个 `if`；如果三月某次重构把它拔掉了，画面看起来一模一样。第 2 章那九个洞全都有这个性质。每一个都在自己缺席的那一格隐形，而能抓到那次删除的测试，刚好是没人想到要写的那一支。

所以这份代码是往另一个方向切的。一个决策一个 package，旁边就摆它的测试文件，再由单独一具引擎照固定顺序把它们叫过来。`internal/pkce` 连 import 和 doc comment 一起算，二十七行。它照样是一个 package，因为一道有地址的防御，才是别人走得过去查看的防御。

```
cmd/oauthclient/   进入点：把零件接起来，跑 demo
internal/
  oauth/           flow 引擎：Start / Finish / Refresh
  state/           256 bit 随机值，常数时间比对
  pkce/            只给 S256 的 verifier/challenge 组
  oidcverify/      go-oidc 留给调用端的那两项检查
  tokenstore/      原子性的 0600 token 文件，拒读权限太松的
  clientcreds/     机器对机器的 grant，不带 id_token
  provider/        Google 的 endpoint，凭证从环境变量来
  redirect/        精确比对的 redirect_uri allowlist（尚未接上，见 §4）
  mockidp/         会签章的 OIDC provider，给 demo 和测试用
```

这张清单里没有产品服务器。没有用户数据库，没有 session 层，没有 web 框架。在这里的是 OAuth 意义上的 client：驱动整趟 flow、并处理回来那些东西的那个应用程序。

---

## 1. 零件，一个一个看

### `cmd/oauthclient`，接线的地方

它的 package comment 一句话交代了 runtime 的形状：它「跑一趟 authorization-code + PKCE 的 OIDC flow（默认），或用 `-mode m2m` 跑 Client Credentials 的机器对机器 flow，对手是内置的 mock provider，每一步都印出来，秘密都遮过」。

默认模式会把那台 provider 起起来，对它造一个 `coreos/go-oidc` verifier，在 `127.0.0.1:0` 开 callback 监听让操作系统挑一个闲着的 port，把浏览器送去 authorization URL，再把回来的东西交给 flow 引擎。`-mode m2m` 几乎全部跳过。没有监听、没有浏览器、没有用户，结尾也没有 `id_token`。

`main.go` 里有两个习惯，离开这个 demo 也还用得上。

秘密送到终端之前先遮掉。`mask()` 留头四个字符和末四个字符，而八个字符以内的东西一律变成 `********`，不留线索。demo 因此可以把一趟真 flow 的每一步都旁白出来，同时你的滚动记录或屏幕录像里不会留下一份还能用的 token。

callback handler 从不阻塞。它在 `select` 里往一个容量为一的 buffered channel 送，配一个 `default` 分支，所以多冒出来的第二次 callback（一次重整，或是某个链接预览机器人去抓了那个网址）会被丢掉，不会有一条 goroutine 停在那里陪整个进程活到最后。

关于进入点的一个预期在这里破掉，直说比绕着写便宜。`main.go` 确实做了一个安全决策：`provider.Verifier(&oidc.Config{ClientID: clientID})` 把这个 client 愿意接受的 audience 钉死了。它坐在接线层，没有摆进引擎，为的是让测试能塞自己的 verifier 进去。这笔交易，第 2 章从防御那一侧拆过。同一层完全没有测试文件；`go test ./...` 对 `cmd/oauthclient` 印的是 `no test files`，整套测试碰得到的东西都住在 `internal/` 底下。

### `internal/oauth`，引擎

一百五十一行，五个类型，其中三个承载一次登录的状态。这三个怎么分，就是这个设计的大半。

`Flow` 放不会动的东西：client id、可选的 secret、两个 endpoint 网址、redirect URI、scope，以及你预期的 issuer。造一次，之后每次登录都用它。

接着是不能不动的那一半：

```go
// Request is the per-flow state we must remember between Start and Finish.
type Request struct {
	State       string
	Nonce       string
	Verifier    string
	AuthCodeURL string
}
```

四个字段，其中三个是为单独一次登录尝试生出来的秘密。这个 struct 回答的，是每个真实 client 站在重导向面前都得回答的问题：我得存什么、存到哪，才能在浏览器回来的时候手上还有它？

`State` 弄丢，callback 就没有东西可以拿来比。`Verifier` 弄丢，兑换走不完。一张签过名的短命 cookie 可以，一笔放在服务器端的短期记录也可以。引擎对选哪一种不表意见，但它把这四个值一一取了名字，你就没办法不小心跳过「要存在哪」这个问题。

`Result` 把循环收起来：token 加上 `Subject`。那个 subject 读自验过的 `id_token`，callback 带回来的东西一概不算数。

三个 exported 方法读起来就是第 1 章那趟 flow。`Start` 向 `internal/state` 要新的 `state` 和 `nonce`，向 `internal/pkce` 要一组 S256 pair，再让 `x/oauth2` 把 authorization URL 围着它们组出来。`Finish` 跑七个步骤，顺序挑过两次：不花钱的本机检查排在网络来回之前，所以伪造的 callback 死的时候，手上那张 code 还没被兑换过；而 nonce 比对排在签章验证之后，因为在那之前，那个 claim 只是攻击者给的一串字。`Refresh` 会采用 provider 送回来的那张 refresh token，`RefreshResult` 的 doc comment 用大写把义务写死：调用端 MUST 存下新的那张，并丢掉自己递进去的那张。

那七步每一步都是一行，把工作交到别处，所以 `Finish` 的函数本体读起来像一张清单，不像一段算法。

### 那些防御 package

剩下七个 package 每一个都小到一眼看得完，而且被越少东西 import 越好。同时拉进其中三个的，只有 `internal/oauth`。往下走，这张图几乎是平的：`oidcverify` import 了 `state`，其余防御 package 彼此没有任何 import。平坦本身就是这样切的目的。一个只知道一个决策的 package，改不动第二个决策。

乱数和比对都住在 `internal/state`，总共二十九行。`NewRandomString` 从 `crypto/rand` 抽 32 个 byte 做 base64url 编码，43 个字符里带着 256 bit 熵，而 `state` 和 `nonce` 共用这一支函数，因为需求一模一样。`ConstantTimeEqual` 包住 `crypto/subtle`。那支函数的 doc comment 不替结果吹牛，老实记下长度不同时会提前短路，所以被比对的两个值有多长，这件事没被保护。

PKCE 拿到一个 package 的理由跟它的大小无关。`New()` 回传的 `Pair`，`Method` 是字面值 `"S256"`，而 package doc 提到 `plain` 只有一个用途：说明这个 package 刻意不提供那个方法。exported 的接口上没有任何东西跟这句话抵触。没有参数、没有选项、也没有第二个构造函数生得出弱的那个变体，所以第 2 章 footgun 3 的降级在这里没有东西可以抓。

`coreos/go-oidc` 不做的那两项检查，就是 `internal/oidcverify` 的全部，三十九行、两个函数。两支函数一共回五种错误字符串，而那些字符串就是规格：`nonce missing: cannot confirm replay protection`、`nonce mismatch: possible id_token replay`、`issuer not configured: cannot verify callback iss`、`iss missing from callback: cannot defend against mix-up`，以及 `iss mismatch: possible mix-up attack`。两边的比对都走 `state.ConstantTimeEqual`，时间安全这个性质因此只在一个地方被保证，不会每个调用点各自重写一遍。

文件系统的活全被隔离在 `internal/tokenstore`。`Save` 在目标目录里开一个暂存盘，明确 chmod 成 `0600` 以防 umask 有意见，再 rename 就位；即使原本那里躺着一个权限比较松的文件，结果照样是 `0600`，而且崩溃之后不会留下一份写到一半的 token 文件。回程那道拒绝是一行 mode 算术，`if perm := fi.Mode().Perm(); perm&0o077 != 0`，它回的错误会把看到的权限模式讲出来。

有一个 package 靠一个不存在的字段防守。`clientcreds.Result` 带着 `AccessToken`、`TokenType`、`Expiry`，而那个「没有」挡掉的事故，第 2 章走过一遍了。结构上有意思的是这个保证不花任何 runtime：没有代码在跑，没有东西可以被设错，唯一失去它的方式是有人把字段加回去。所以有一支测试用 reflection 走过整个 struct，只要冒出一个就判失败。

真实世界的设置是 `internal/provider` 唯一的工作。三个常数钉住 Google 的 issuer、authorization endpoint 和 token endpoint；client id 和 secret 只从 `GOOGLE_OAUTH_CLIENT_ID` 和 `GOOGLE_OAUTH_CLIENT_SECRET` 读，别的地方一概不读；两个少一个，函数就回错误，不会交出一个半配好的 `Flow` 去发一次没有认证的请求。

最后是 `internal/redirect`，二十六行的精确比对 allowlist，拿六个差一点点的变体测过，而 repo 里没有任何非测试文件 import 它。这代表什么，§4 会说。

### `internal/mockidp`，线的另一端

它扮演 Authorization Server，存在的理由是让 `go run ./cmd/oauthclient` 和 `go test ./...` 在一台没有账号、没有凭证、也没有网络的机器上都跑得起来。

`Handler()` 注册四条路由：`/.well-known/openid-configuration`、`/jwks`、`/authorize`、`/token`。后面撑着的是每个进程现铸的一把 2048 bit RSA 密钥、用 `go-jose` 签出来的真 JWT、token endpoint 上拿 `/authorize` 当时记下的 challenge 做的 PKCE 强制执行，还有每次使用都轮替的 refresh token。把 JWKS 公开出来，是让其余部分站得住的那一步。跑在这台 provider 前面的 verifier，跟会跑在 Google 前面的是同一份 `coreos/go-oidc` 代码，一样通过 HTTP 抓密钥，一样去验一个它从没见过的签章。

依赖照 import 实际的样子画出来，整张图长这样：

```mermaid
flowchart TD
  cmd["cmd/oauthclient<br/>进入点 · 接线 · demo"]

  subgraph engine["internal/oauth：flow 引擎"]
    oauth["Start / Finish / Refresh"]
  end

  subgraph handwritten["这个 repo 自己写的"]
    state["internal/state<br/>随机值 + 常数时间比对"]
    pkce["internal/pkce<br/>只给 S256 的 pair"]
    oidcverify["internal/oidcverify<br/>nonce + callback iss"]
    tokenstore["internal/tokenstore<br/>0600 原子性文件"]
    redirect["internal/redirect<br/>精确比对 allowlist"]
  end

  subgraph delegated["委派给有人维护的函数库"]
    gooidc["coreos/go-oidc<br/>JWT 签章 · aud · iss · exp · JWKS"]
    xoauth["golang.org/x/oauth2<br/>code 兑换 · PKCE 编码 · refresh"]
  end

  clientcreds["internal/clientcreds<br/>M2M grant，没有 id_token"]
  provider["internal/provider<br/>真 provider 设置 · 环境变量凭证"]
  mockidp["internal/mockidp<br/>demo + hermetic 测试用的 provider"]

  cmd --> oauth
  cmd --> clientcreds
  cmd --> tokenstore
  cmd -->|创建 verifier| gooidc
  cmd -. 仅 demo / 测试 .-> mockidp
  provider -->|创建 Flow| oauth

  oauth --> state
  oauth --> pkce
  oauth --> oidcverify
  oauth --> xoauth
  oauth -->|验证 id_token| gooidc
  oidcverify --> state
  clientcreds --> xoauth

  redirect -. 尚未接上，见 §4 .-> oauth
```

底下那条虚线是故意画成虚的。这张图上其他每一条边，都是一句你 grep 得到的 import。

---

## 2. 哪些自己写，哪些借来

`id_token` 的签章检查是一次函数库调用。站在它旁边的那两个比对，是自成一个 package 的三十九行手写代码。画这条线的规则短到背得起来：

> 把密码学，还有那些标准化、不看上下文的 claim 检查，交出去。只有需要一个「你自己的 client 生出来、别人手上没有」的值的比对，才自己写。

### 为什么签章检查不写在这里

验一个签章听起来是一件事。第 2 章数过，在它里面引进漏洞的方式有五种：JWKS 缓存、密钥轮替、算法 allowlist、`kid` 挑选，还有常数时间比对。算法处理错了，失败的通报方式是一次成功的登录，而那是一个安全检查所能产出的最糟糕的错误报告。

于是 `Flow.Finish` 调用 `verifier.Verify(ctx, rawID)`，出来什么错误就原样回什么。签章、`aud`、`iss`、`exp` 全部落在同一个分支里。

借东西有价，而这个 repo 里看得到其中三笔。这个依赖替你的工具链订了一个下限：`go.mod` 写着 `go 1.25.0`、README 的需求栏列出 Go 1.25+，原因都是 `coreos/go-oidc/v3`。启动时要先花一趟网络来回，还没有任何用户出现就得花，因为 `oidc.NewProvider(ctx, base)` 会去抓 discovery document。第三笔是你连它决定不做的事也一起继承下来，而下一节那些检查，当初就是这样长出来的。

### 为什么 `nonce` 检查写在这里

要判断这份 token 是真的，函数库该有的东西都有。它不可能有的，是那个让这份 token 属于你的值：你的 client 为这一次登录、在浏览器离开之前生出来的 `nonce`。那个值从来没离开过你的进程，所以没有函数库比对得了它，`oidc.IDToken` 把那个 claim 当成一个字段交给你，让你自己检查。

同样的形状还有三次。callback 的 `iss` 比对，需要知道你当初打算跟哪一台 Authorization Server 讲话，而那是一件关于你的设置、跟别人无关的事实。`state` 需要一个你在重导向之前生出来并存起来的值。至于 token 写到磁盘的哪里，这个问题没有哪个 OAuth 函数库有立场回答。

PKCE 的切法不一样，而这一刀最能说明那条界线在哪。编码交给 `x/oauth2`，S256 的哈希也算它的，而它同样乐意替你编出 `plain`。手写的部分是「不提供 `plain`」这个决定。整件事的成果，是一个只 export 一个构造函数的 package，也是一个 client 面对「只有 Authorization Server 才挡得住的降级」时做得到的全部。函数库给你机制；你的 client 能被说服切到它哪些设置上，由你自己管。

### 这样切的代价

手写的检查删得掉，而且删掉不出声，这正好是它们一开始成为 footgun 的那个性质。把 `oidcverify.CheckNonce` 从 `Finish` 拿掉，demo 照跑，真正要紧的那些测试会红，只因为有人特地为这件事写了它们，而编译器一句话都不会说。这是拥有一项检查要付的帐单，第 2 章那些对抗性测试就是付钱的方式。

这一刀还把「这次登录为什么失败」的答案拆散到两个 codebase 里。一次拒绝可能来自 `internal/oidcverify` 里一行你十秒钟读得完的代码，也可能来自某个依赖里的 JWKS 缓存深处，而错误消息是你唯一的线索。升级那个依赖，行为可能因此改变，而改动的那段代码这个 repo 里没有人写过。拿它跟一个写完之后再也没人看过的手刻 JWT verifier 比，它仍然是比较好的那笔交易，也仍然是一笔交易。

照 `Finish` 实际运行的顺序摊开来，那条界线长这样：

```mermaid
flowchart TB
  subgraph here["这个 repo 自己做"]
    direction TB
    h1["Start：state.NewRandomString ×2<br/>state 和 nonce，各 32 bytes"]
    h2["Start：pkce.New<br/>S256 pair，没有 plain 可选"]
    h3["Finish 第 1 步：callback 带着 error 吗？"]
    h4["Finish 第 2 步：state.ConstantTimeEqual"]
    h5["Finish 第 3 步：oidcverify.CheckIssuer<br/>callback 的 iss，RFC 9207"]
    h6["Finish 第 5 步：id_token 在吗？"]
    h7["Finish 第 7 步：oidcverify.CheckNonce"]
  end

  subgraph lib["委派给函数库"]
    direction TB
    l1["x/oauth2 AuthCodeURL<br/>配上 go-oidc 的 oidc.Nonce 选项"]
    l2["Finish 第 4 步：x/oauth2 Exchange<br/>code + PKCE verifier"]
    l3["Finish 第 6 步：go-oidc verifier.Verify<br/>JWKS · 签章 · aud · iss · exp"]
  end

  h1 --> h2 --> l1
  l1 --> h3 --> h4 --> h5 --> l2
  l2 --> h6 --> l3 --> h7
  h7 --> done["Result.Subject = idt.Subject"]
```

一次登录跨越那条界线六次，顺序由 client 自己握着。

---

## 3. 设计决策，以及它们的代价

### mock provider 让每一支测试都不碰网络

`internal/mockidp` 存在，是为了让整套测试永远不去碰一个别人在营运的服务。把测试指向 `accounts.google.com`，你买到四个问题：跑一趟从几毫秒变成几秒、凭证得住在 CI 里、某天一个你管不到的 provider 过得不顺你就跟着坏，还有一次绿灯同时在回报 Google 的可用性和你自己的正确性，而你分不出哪个是哪个。

换成一个回传罐头字符串的 stub，这四个问题一个都没被真正解决，因为被测的代码会变成那个 stub 对 `coreos/go-oidc` 的想像，而不是那个函数库本身。真的去签，买到的才是保真度。`TestEndToEnd_happyPath` 驱动一次真的 authorization request 和一次真的 code 兑换，结尾那道检查通过 HTTP 从 mock 的 JWKS 拉一把密钥下来。接着 `TestAttack_wrongAudienceRejected` 用 provider export 出来的 `SignIDToken` 铸一份签章正确、收件人写着 `"a-different-client"` 的 token，然后看 verifier 把它丢出去。

在你相信这里的一次绿灯之前，这份保真度有三个限制该先知道。

mock 检查 PKCE 的方式是调用 `pkce.ChallengeFromVerifier`，跟 client 用的是同一支函数，所以两边不可能在推导上意见不合。把它锚到「一台真 provider 会算出什么」的，是 `TestChallengeMatchesRFC7636Vector`：它把那支函数钉在 RFC 7636 附录 B 的官方向量上，client 自己的行为在这里不算基准。

它的 `/authorize` 收到什么 `redirect_uri` 就往那里导，不拿它跟任何东西比对。Google 会拒绝一个没在它控制台注册过的 `redirect_uri`；这台 mock 完全没有做这个比对，而这一点会影响你怎么读 §4 的第一项。

还有，它里面从头到尾没有登录页面。mock 直接带着一张 code 导回来，所以 flow 面向用户的那一半，同意画面也算在内，没有任何东西跑过它。

### 每个方向都 fail closed

必要的东西缺席或看起来不对，代码就停。`provider.Google` 在环境变量没设时回错误，不会造出一个之后会发出未认证请求的 flow。`oidcverify` 把缺席的 `nonce` 或缺席的 `iss` 都判成失败，理由是一道没跑过的保护，算不上一道通过了的保护。`tokenstore.Load` 拒读一个全世界都读得到的 token 文件，不会读完再祈祷。`Finish` 里任何一项验证失败都回错误，没有哪个分支会越过它继续往下走。

这四行排除掉的，是另一种行为：一个 client 把某人登了进来，而它本来该跑的某项检查安安静静地没跑。第 2 章整章的长度都花在这一个结局上。

Fail closed 会把帐单寄到集成那天。一家没有实作 RFC 9207 的 provider 不会在 callback 上送 `iss`，这个 client 就直接停在一个工程师面前，而他得去查为什么。这笔交易是拿 staging 环境里一次大声的失败，去换掉正式环境里一个安静的洞，那个洞没有人会遇到，直到有人动手攻击。

---

## 4. 做完的工作停在哪里

第 0 章承诺过，防御已经写好但还没接进实际 flow 的，会被指名，不会被算进去。这个 repo 里有三样东西，第一眼读起来比它实际的样子强：

| 读起来像 | 实际上 |
|---|---|
| client 会强制执行 `redirect_uri` allowlist | `internal/redirect` 写好了也有 unit test；没有任何非测试文件 import 它 |
| token 存得很安全 | 磁盘上一份明文的 `0600` 文件；操作系统 keychain 还在计划中 |
| Google 集成有测试覆盖 | 整套测试从不连接到 Google；那条路径靠手动跑 |

**那份 redirect allowlist 没有接到任何东西上。** `internal/oauth` 不调用它，`flow.go` 开头的 package doc 也是这么写的，§1 那张图里那条虚线就是为了这件事画成虚的。demo 用的是固定的 loopback `redirect_uri`，强制执行留给 Authorization Server 自己那份注册过的 URI 比对。Google 那边，那道比对是真的。换成随附的这台 mock provider 就没有东西可以靠，因为 `mockidp` 收到什么 `redirect_uri` 就往那里导，所以跑一次 demo，没有任何东西在强制检查重导向的目的地。README 防御表里「open redirect」那一列，请读成一个随时可以采用的组件，别读成一道现在站在那里的守卫。

**token at rest 是一个文件，而一个文件就是一份明文秘密。** `internal/tokenstore` 把文件这一段处理得很仔细，而仔细处理文件有一个天花板，再仔细也抬不高。任何用你的身分在跑的东西都读得到一个 `0600` 文件。一个备份代理，还有一个会把工作目录一起附上的 crash reporter，两个都碰得到它，都不需要提权。

正式环境该用操作系统的 keychain，macOS Keychain 或 Windows Credential Manager 或 Linux Secret Service，这个 package 自己的 doc comment 就把那个写成更强的答案。keychain 后端还在计划中。今天出货的，是为了一个「在三种操作系统上什么都不装就跑得一模一样」的 demo 所做的、有记录在案的取舍。

**从来没有任何自动化的东西跟 Google 讲过话。** `internal/provider` 确实把 endpoint 都接好了，README 也带你一步步跑它，而每次 commit 都会绿的那套测试，不会连接到任何外部 provider，§3 花了一整页辩护的就是这件事。真 provider 那条路径靠手动跑，不然就是没跑。一支用环境变量开关、opt-in 的集成测试可以补上这个缺口；还没有人写。而把一套 hermetic 测试当成「关于一台在线 provider」的证据，往哪个方向推论都会错。

三样都是一个 MVP 的边缘，这个 MVP 把力气花在把请求绑定和验证那几个 footgun 做得具体、做得可测。一份安全性代码停在哪里，本来就是读懂它的一部分。

这几章里有哪个名词你当时滑过去了，词汇表都有一行的条目，连同它存在要挡的那个攻击。

**→ [词汇表](./glossary.md)**

---

<!-- nav -->
[English](../en/03-architecture.md) · **简体中文** · [繁體中文](../zh-Hant/03-architecture.md)
[« 上一章：02-footguns](./02-footguns.md) · [index](../README.md) · [下一章：glossary »](./glossary.md)
