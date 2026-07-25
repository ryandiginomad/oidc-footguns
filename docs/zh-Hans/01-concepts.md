<!-- nav -->
[English](../en/01-concepts.md) · **简体中文** · [繁體中文](../zh-Hant/01-concepts.md)
[« 00-overview](./00-overview.md) · [index](../README.md) · [02-footguns »](./02-footguns.md)

# 第 1 章 — 核心概念：从第一性原理理解 OAuth 2.0 和 OIDC

本章假设你会写代码,但从未实现过 OAuth 或 OIDC。它不是照着 API 列表讲,而是从每个概念要解决的问题出发,逐步搭建起来——读完之后,你应该能读懂这个项目其余部分的源码,并且知道每一行代码*为什么*在那里。每个术语在第一次出现时都会解释。

如果你只记得一句话,那就是:**OAuth 2.0 是关于"授予访问权限"的;OIDC 是关于"证明身份"的,两者不是一回事。** 下一节会拆解清楚,为什么这个区别是大多数实际错误的根源。

---

## 1. 授权（authorization）与认证（authentication）——大多数 bug 背后的混淆

这两个词看起来很像,在日常对话里也经常混用,但它们回答的是完全不同的问题:

- **认证（authentication）** 回答的是*"你是谁?"*——它确立一个身份。在边境出示护照,就是认证。
- **授权（authorization）** 回答的是*"你被允许做什么?"*——它授予一种权限,而不一定关心你是谁。电影票就是授权:它让*持票人*在晚上 7 点进 3 号厅。检票员从不核对你的名字,谁拿着票,谁就能进去。

陷阱就在这里。**OAuth 2.0 本身,是一个授权协议。** 它发出的东西就像一张电影票——一个授予资源访问权限的令牌（token）。它从来没打算告诉你持票人*是谁*。如果你把这张票当成护照来用("这个 token 回来了,所以用户 Alice 已经登录了"),那你就是在一个不做任何身份保证的协议之上,搭了一套认证系统。这是 OAuth 最古老、也是危害最大的错误之一。

**OIDC（OpenID Connect）** 是叠加在 OAuth 2.0 之上的一层薄薄的身份层,专门用来以可验证的方式回答"你是谁?"这个问题。它引入了一个专门的身份文档——`id_token`——它和访问票据（access token）是分开的。第 6 节会回到这一点,这是整份文档里最重要的一个概念,没有之一。

> **术语核对。**
> - *OAuth 2.0*——一个开放标准（RFC 6749 及后续规范）,用于**委托授权（delegated authorization）**:让一个应用程序代表你行事,而不需要你的密码。
> - *OIDC（OpenID Connect)*——叠加在 OAuth 2.0 之上的标准,加入了**认证（authentication）**（可验证的身份）。
> - *token（令牌）*——一个不透明或结构化的字符串,代表一项被授予的权限,或一个身份声明。可以把它想成"票"或者"身份证",由受信任的一方签发。

---

## 2. OAuth 2.0 到底解决了什么问题?

想象一下 OAuth 出现之前的世界。一个照片冲印网站想要导入你 Google 账号里的照片。当时唯一可用的办法是:*把你的 Google 用户名和密码交给冲印网站,让它以你的身份登录。*

这是灾难性的,而且值得说清楚*为什么*:

1. **是全权访问,而不是限定范围的访问。** 拿着你的密码,冲印网站可以读你的邮件、删你的文件、改你的找回设置——什么都能做。而你只想让它看*照片*。
2. **没有过期,也没法撤销。** 唯一能切断访问权限的办法是改密码,而这会连带弄坏你授权过的所有其他应用程序。
3. **你的密钥现在存在了别人的服务器上。** 你信任的每一个应用程序,都成了你密码可能泄露出去的地方。
4. **没有可追责性。** 冲印网站的流量和你自己的流量没法区分。没人能分清"你"和"以你的身份行事的应用程序"。

OAuth 2.0 就是为了解决这个问题而存在的:**让第三方应用程序获得对你资源的有限、可撤销的访问权限,而永远不会看到你的密码。**

它的机制是*基于 token 的委托访问（delegated access）*。你不再交出密码,而是直接向已经掌握密码的那一方(Google)做认证,然后 Google 给这个应用程序签发一个**token**——一张范围窄、有时限、可撤销的票据,上面写着"持有者可以读取照片,仅此而已,有效期到星期二。"应用程序永远不会知道你的密码;你可以撤销这个 token,而不影响其他任何东西;而且这个 token 的权限范围仅限于你同意的那部分。

> **术语核对——委托访问（delegated access）：** 你把一项具体、有限的权限*委托*给一个应用程序,而不是通过共享凭证向它冒充自己。

---

## 3. 四个角色

OAuth 定义了四个角色。把它们精确地命名下来,能消除大部分的困惑,因为协议里的每一条消息都是"角色 X 在跟角色 Y 说话"。下面用一个日常类比来说明——想象一下酒店入住的场景:

| 角色 | 是什么 | 酒店类比 |
|---|---|---|
| **Resource Owner（资源所有者）** | 拥有数据、可以授予访问权限的那个人。通常就是"你"。 | **住客**——你拥有自己这次入住,决定谁能进你的房间。 |
| **Client（客户端）** | 想要代表所有者获取访问权限的第三方应用程序。 | 你允许代表你行事的**门童/客房服务应用程序**。 |
| **Authorization Server（AS，授权服务器）** | 认证所有者、并签发 token 的受信任一方。 | **前台**——它核实你是谁,然后给房卡编程。 |
| **Resource Server（RS，资源服务器）** | 持有受保护数据的服务器;它接受 token 并提供资源。 | **房门锁**——它不认识你,它只检查房卡。 |

关于这张表,有两点极其重要:

- **Client 永远不会被交托你的密码。** 它跟前台(Authorization Server)对话,由前台完成实际的身份核验。Client 拿到的始终只是一张房卡(token)。
- **Resource Server 不会重新核对你是谁。** 门锁接受任何有效的房卡。这正是为什么一个被偷走的 access token 很危险,也正是为什么*access token 不是身份证明*(见第 6 节)。

用这个项目的术语来说:你正在阅读的代码**就是 Client**——一个正确驱动这套流程的"依赖方(relying party)"。`internal/mockidp` 这个包扮演的是**Authorization Server**(并签发 token);真实部署时,同一个 Client 会指向 Google 或另一个身份提供方(`internal/provider`)。

```mermaid
flowchart LR
  RO["Resource Owner<br/>(你,这个人)"]
  C["Client<br/>(这个应用 / relying party)"]
  AS["Authorization Server<br/>(前台：认证你、<br/>签发 token)"]
  RS["Resource Server<br/>(门锁：检查 token、<br/>提供数据)"]

  RO -->|"1 - 授予同意"| AS
  C -->|"2 - 向 AS 请求 token<br/>(从不看到密码)"| AS
  AS -->|"3 - 向 Client 签发 token"| C
  C -->|"4 - 带着 token 调用"| RS
  RS -->|"5 - 返回受保护的数据"| C
```

---

## 4. 授权码流程（Authorization Code flow），一步步拆解

OAuth 有好几种"流程"（也叫*授予类型（grant types）*——获取 token 的不同配方）。这个项目实现的、也是你在为已登录用户代为行事的应用程序中应该使用的,是**授权码流程（Authorization Code flow）**。现代规范指引（OAuth 2.1）已经把它定为默认选项,并且*要求*搭配 PKCE 一起使用,PKCE 我们会在第 5 节解释。先来看不带防护措施的流程骨架,让你看清整体形状:

1. **重定向到 Authorization Server。** Client 不会向用户索要密码,而是把用户的浏览器重定向到 AS 的 `/authorize` 端点(endpoint),同时带上自己的 `client_id`、希望回应发送回来的 `redirect_uri`,以及 `scope`(具体请求的权限范围,例如 `openid email`)。
2. **用户认证并同意。** 在 AS 自己的页面上——而不是 Client 的页面——用户登录(真正的认证发生在这里),并批准所请求的 scope。Client 对这一切一无所知。
3. **AS 带着一个短生命周期的 code 重定向回来。** AS 把浏览器送回 Client 的 `redirect_uri`,URL 里带着一个**授权码（authorization code）**——一个一次性、短生命周期的值。关键在于,这个 code *不是* token 本身;它是一张你用来兑换 token 的领取凭证。
4. **Client 用 code 兑换 token(通过后端通道)。** Client 向 AS 的 `/token` 端点发起一次直接的、服务器对服务器的调用,把 code 传过去。AS 验证之后,返回**access token**(如果是 OIDC,还会返回一个 `id_token`)。这一步走的是浏览器看不见、也碰不到的直接 HTTPS 连接。
5. **Client 使用 access token** 调用 Resource Server,获取真正的数据。

为什么要"先拿 code、再兑换"这样两步走,而不是直接把 token 放在 URL 里传回来?因为 URL 是*会泄漏的*:它会留在浏览器历史记录、服务器日志和 `Referer` 头里。授权码被刻意设计成短生命周期、一次性使用,而真正有价值的 token 只在看不见的后端通道上传输。code 本身对小偷来说几乎没什么用——*前提是*兑换这一步本身受到保护,而这正是 PKCE(下一节)所保证的。

下面是**这个项目实际实现的完整流程**,包含第 5 节介绍的三重防护(`state`、PKCE、`nonce`)以及回调时的 `iss` 检查。这是对 `internal/oauth/flow.go` 的忠实还原:

```mermaid
sequenceDiagram
  autonumber
  participant U as User (browser)
  participant C as Client (this app)
  participant AS as Authorization Server

  Note over C: Start(): 生成 state、nonce,<br/>以及 PKCE verifier/challenge (S256)
  C->>U: 重定向到 /authorize<br/>(client_id, redirect_uri, scope,<br/>state, nonce, code_challenge)
  U->>AS: 跟随重定向
  AS->>U: 登录 + 同意页面
  U->>AS: 认证并批准
  AS->>U: 重定向到 redirect_uri<br/>(code, state, iss)
  U->>C: 交付回调参数
  Note over C: Finish(): state 不匹配则拒绝 (CSRF)<br/>iss 不匹配则拒绝 (mix-up 攻击, RFC 9207)
  C->>AS: POST /token (code + PKCE code_verifier)
  AS->>C: access_token + id_token (+ refresh_token)
  Note over C: 验证 id_token 的签名/aud/iss/exp (go-oidc)<br/>然后检查 nonce 是否匹配 (防重放)
  C->>C: 存储 token (0600 文件); Subject = id_token.sub
```

> **术语核对。**
> - *endpoint（端点）*——服务器上做一件事的特定 URL(`/authorize`、`/token`)。
> - *redirect_uri*——AS 把用户送回去的那个 Client URL。这是安全关键点:code 就落在这里。(参见第 2 章的"open redirect"——这个项目为它准备了精确匹配的白名单(allowlist),不过要诚实说明,README 里也标注了这个白名单目前只有单元测试覆盖,*尚未接入*实际的流程引擎。)
> - *scope*——被请求的权限集合。
> - *back channel / front channel(后端通道 / 前端通道)*——*前端通道*指浏览器(可见、可被篡改,走重定向);*后端通道*指直接的服务器对服务器调用(浏览器看不见)。敏感步骤都应该走后端通道。
> - *refresh token（刷新令牌)*——一个生命周期更长的 token,用来在不让用户重新走一遍登录的情况下获取新的 access token。这个项目会对它做轮换(rotate):刷新时采用新的、丢弃旧的(`internal/oauth`,`Refresh`)。

---

## 5. 为什么要有 PKCE、`state` 和 `nonce`

第 4 节里那个裸流程有三个具体的漏洞。下面每一个参数,恰好补上其中一个。理解一项防御措施最好的办法,是先想清楚它挡住的是哪种攻击,所以针对每一项,我们都先描述"没有它会怎样"。

### `state`——阻止回调上的 CSRF

**这个参数是什么:** 一个 Client 在重定向*之前*生成的、无法被猜到的随机值,在第 1 步里发送出去,并期望在第 3 步原封不动地收回来。在回调时,Client 会把收到的值和自己存的值做比对;如果不一致,就中止流程。

> **术语核对——CSRF(跨站请求伪造,Cross-Site Request Forgery):** 一种攻击,受害者的浏览器被诱导发出一个由攻击者构造的请求,搭载着受害者自己的会话(session)。

**没有它会怎样:** 攻击者用*自己的*账号发起一次 OAuth 流程,捕获生成的授权码,然后诱骗你已登录的浏览器去访问你的 Client 的回调 URL,并附上攻击者的 code。你的 Client 看到一个看起来有效的回调,就完成了兑换——于是*你的*会话就被悄悄地关联到了*攻击者的*账号上(这是一种"login CSRF" / 账号绑定攻击)。你以为自己在用自己的账号,实际上却在把数据喂给了他们的账号。因为 `state` 是不可猜测的、且绑定在*你自己*浏览器发起的这次流程上,伪造的回调会带着错误的 `state`,从而被拒绝。

在这个项目里:`state` 在 `internal/state` 中生成(256 位熵),并在 `internal/oauth` 中以常数时间(constant time)比较(`flow.go`:`state mismatch: possible CSRF`)。

### PKCE——阻止被拦截或被降级的授权码

> **术语核对——PKCE(Proof Key for Code Exchange,RFC 7636,读作 "pixy"):** 一种把 code 的兑换过程绑定到一个只有原始 Client 知道的密钥的机制。它是这样工作的:
> - 在重定向之前,Client 生成一个随机密钥,叫**code_verifier**。
> - 它在第 1 步只发送这个密钥的哈希值——**code_challenge**,计算方式是 `BASE64URL(SHA256(code_verifier))`,称为 **S256** 方法。
> - 在第 4 步兑换 code 时,它发送原始的 `code_verifier`。
> - AS 重新对这个 verifier 做哈希,检查它是否和之前看到的 challenge 匹配。只有发起这次流程的那个 Client,才能产出匹配的 verifier。

**没有它会怎样:** 在那些授权码可能被拦截的场景里——比如移动端上注册了同一个自定义 URL scheme 的恶意应用程序、泄露的 `Referer`、一个代理——拿到 code 的窃取者,可以直接拿它去兑换 token。光有 code 就够了。有了 PKCE,被偷走的 code 就没用了:窃取者没有 `code_verifier`,兑换会失败。

**"降级"这个 footgun,具体说的是:** RFC 7636 还定义了一种 `plain` 方法,challenge *等于* verifier(不做哈希)。如果 Client 或 AS 接受 `plain`,拦截到 challenge 的攻击者就直接知道了 verifier,整个防护的意义就没了。一个安全的 Client 必须**只提供 S256**,绝不回退到 `plain`。

在这个项目里:`internal/pkce` 只产出**仅 S256** 的配对,并且*刻意不暴露 `plain` 选项*——降级这条路根本走不通。单元测试里用 RFC 7636 的测试向量做了确认。

### `nonce`——阻止 `id_token` 重放攻击(OIDC 特有)

**这个参数是什么:** 第二个无法被猜测的随机值,每次请求生成一个,在第 1 步发送出去。AS 会把它作为一个 claim(声明字段)嵌入到它签发的 `id_token` 里。验证完 token 之后,Client 会检查其中的 `nonce` claim 是否等于自己为*这次*流程生成的那个值。

> **术语核对——重放攻击(replay attack):** 攻击者捕获一条有效的消息(这里指一个签过名的 `id_token`),然后在之后重新提交它,以此冒充原来的那一方。

**没有它会怎样:** 一个签过名的 `id_token` 是一份自包含的身份证明。如果攻击者捕获到了一个——从日志里、从一个被攻破的通道、从共享设备上——他们就可以在一次*新的*登录尝试中,把这同一个有效的、签名正确的 token 呈递给你的 Client,并被当作那个用户接受。签名是对的;token 是真的;它只是被重复使用了而已。`nonce` 把每一个 `id_token` 都绑定到某一次具体的登录请求上:被重放的 token 带的是*旧的* nonce,和新的请求对不上,因此会被拒绝。

在这个项目里:`nonce` 在 `internal/state` 中生成,经由 `internal/oauth` 贯穿整个请求,并在 `internal/oidcverify` 中于签名验证*之后*被检查(`CheckNonce`)。注意这一步是在*调用方(caller)一侧*做检查的——JWT 库负责验证 token 本身是真实的,但把它绑定到*你的*请求上,这件事是留给你自己做的,而这恰恰正是这个项目存在的意义所在:补上这类空隙。

### 再加一个:回调时的 `iss` 检查(RFC 9207)——阻止 mix-up 攻击

它不算经典三件套之一,但属于同一类防护,所以放在这里讲。当一个 Client 需要跟*不止一个* Authorization Server 打交道时,攻击者可以尝试一种**mix-up 攻击**:诱骗 Client 把从 AS-A 拿到的 code 发到 AS-B 的 token 端点(或者反过来),把线路搅乱。RFC 9207 在回调里加了一个 `iss`(issuer,签发方)参数,让 Client 能够确认这个响应确实来自它*预期*的那个 AS。这个项目在使用这个 code 做任何事之前,会在 `internal/oidcverify` 中做这项检查(`CheckIssuer`)。

> 第 2 章会把这里的每一项,都当作一个动手实践的"footgun(自伤陷阱)"来走一遍,配上失败和通过的测试用例。这里的目标只是让你理解*每一项为什么存在*。

---

## 6. OIDC 加了什么:`id_token`——以及为什么 access token 不是身份证明

现在到了第 1 节埋下的伏笔要兑现的时候了。到目前为止的一切(`state`、PKCE、code 兑换)都是纯粹的 OAuth 2.0——纯粹的*授权*。Client 最终拿到的是一个**access token**:一张 Resource Server 会接受的票据。但仔细想想,这个 access token 到底能告诉 Client 关于"用户是谁"的什么信息:

**什么可靠的信息都没有。** access token 被设计成供 *Resource Server* 消费,而不是给 Client 理解的。在很多系统里,它是一个不透明的字符串——Client 字面意义上根本读不了它。就算它是可读的,它的内容和受众(audience)也是 Resource Server 该关心的事。把"我收到了一个 access token"或者"这个 access token 里有个 `sub` 字段"当作登录信号,是经典的 footgun,原因很具体:access token 是一种**bearer(持有者)**凭证(就像那张电影票一样——谁拿着,谁就能用)。一个恶意或有 bug 的应用程序,可能把它为了*另一个*目的获取的 access token 交给你的 Client,如果你的 Client 把"access token 有效"当成"登录有效",它就可能被骗去登录成错误的用户。access token 回答的是"持有者是否可以访问资源 X?",从来都不回答"持有者是谁?"

**OIDC 的解决方案,是一份独立的、专门为此设计的身份文档:`id_token`。**

> **术语核对——`id_token`:** 一个**JWT(JSON Web Token)**——一个经过 Authorization Server *加密签名*的 JSON 载荷。"签名"的意思是,AS 用一个私钥签名,这样任何拥有对应公钥的人都能验证这个 token 确实是那个 AS 签发的、且没有被篡改过。和 access token 不同,`id_token` *就是给 Client 读的*,它存在的目的,就是明确说明"刚刚完成认证的是谁"。

一个 `id_token` 只有在你验证过它之后,才算得上是身份证明。下面是几个关键 claim(声明字段)以及为什么每一个都要检查:

| Claim | 含义 | 为什么必须检查它 |
|---|---|---|
| `iss`(issuer,签发方) | 这个 token 是哪个 AS 签发的。 | 确认它来自你信任的那个 AS,而不是攻击者的。 |
| `aud`(audience,受众) | 这个 token 是签发给*哪个* Client 的(你的 `client_id`)。 | 一个为*另一个* Client 铸造的 `id_token`,不是你该接受的——检查 `aud` 能阻止你误认了别人的 token。 |
| `exp`(expiry,过期时间) | 这个 token 何时失效。 | 过期的 token 必须被拒绝;身份声明也是会过期的。 |
| `nonce` | 第 5 节里那个逐请求生成的值。 | 把这个 token 绑定到*你自己*发起的这次登录请求上,阻止重放。 |
| `sub`(subject,主体) | 用户稳定、唯一的 ID。 | *这个*——而不是 access token 里的任何东西——才是你对"你是谁?"这个问题的可靠答案。 |

**验证签名这件事,是手搓密码学(hand-rolled crypto)的葬身之地**,所以这个项目刻意*不*重新造轮子:签名、`iss`、`aud`、`exp` 的检查,全都委托给维护良好的 `coreos/go-oidc` 库,由它去获取 AS 的公钥(它的 JWKS)并验证 token。这个库留给*调用方*去做的——也是这个项目手动补上的部分——是把 token 绑定到你的请求上:`internal/oidcverify` 里的 `nonce` 检查和回调 `iss` 检查。所有检查都通过之后,Client 才把 `id_token.sub` 当作已认证用户的身份来读取(`flow.go`:`Subject: idt.Subject`)。

**这个仓库把对比讲得非常具体。** Client Credentials 授予方式(`go run ./cmd/oauthclient -mode m2m`)是机器对机器(machine-to-machine)的:没有用户,没有浏览器,因此也*没有 `id_token`*。`internal/clientcreds` 从结构上就拒绝让你把它误读成一次登录——它的 `Result` 类型里**根本没有 `Subject` 字段,也没有 `IDToken` 字段**。压根没有任何东西可以被误认成用户。这就是"授权 vs 认证"这一课,被直接写进了类型签名里:如果根本没有发生认证,代码就不会给你任何看起来像身份的东西。

```mermaid
flowchart TB
  subgraph AT["Access token — 一张授权(authORIZATION)票据"]
    A1["受众(Audience)：Resource Server"]
    A2["回答：持有者是否可以访问资源 X?"]
    A3["对 Client 来说常常是不透明的"]
    A4["不是用户身份的证明"]
  end
  subgraph IT["id_token — 一份认证(authENTICATION)文档 (OIDC)"]
    B1["受众(Audience)：你的 Client (aud = client_id)"]
    B2["回答：刚刚完成认证的是谁? (sub)"]
    B3["签过名的 JWT：验证 iss / aud / exp / 签名 / nonce"]
    B4["这才是你的登录信号"]
  end
```

---

## 7. 接下来去哪

现在你已经有了完整的心智模型:OAuth 通过 token 授予*访问权限*而不共享密码;带 PKCE 的授权码流程,是 Client 安全获取这些 token 的方式;`state`、PKCE 和 `nonce` 各自堵住一种具体的攻击;而 OIDC 的 `id_token`——经过验证、而不只是被收到——是唯一能回答"你是谁?"的东西。

第 2 章会把这些概念,一个一个从理论变成具体的**footgun(自伤陷阱)**:错误本身、它开启的攻击方式,以及这个仓库里能证明防御措施确实有效的通过/失败测试。接下来请读它。

**→ [第 2 章 — 各个 footgun,以及它们是如何被防御的](./02-footguns.md)**

---

<!-- nav -->
[English](../en/01-concepts.md) · **简体中文** · [繁體中文](../zh-Hant/01-concepts.md)
[« 00-overview](./00-overview.md) · [index](../README.md) · [02-footguns »](./02-footguns.md)
