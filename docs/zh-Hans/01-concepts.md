<!-- nav -->
[English](../en/01-concepts.md) · **简体中文** · [繁體中文](../zh-Hant/01-concepts.md)
[« 上一章：00-overview](./00-overview.md) · [index](../README.md) · [下一章：02-footguns »](./02-footguns.md)

# 第 1 章：OAuth 2.0 与 OIDC，从问题长出来的观念

这一章假设你会写程序，但没实作过 OAuth 或 OIDC。每个观念都从「它当初是为了修什么」开始讲，读完之后，这个项目其余的源代码你都能看懂每一行为什么要写在那里。名词第一次出现时会就地解释。

---

## 1. token 拿到了，这样算登录吗？

你上周把「使用 Google 登录」接起来了。用户按下按钮、跳到 Google、选好账号、按下同意，浏览器再跳回你的 `/callback`。程序跑完，你手上多了一串字，叫 access token。

看起来一切都对。用户真的证明过自己是谁，Google 也真的说了好，你也真的拿到了东西。

于是你很自然地往下写：token 到手，就代表有人登录了。你拿它去问 Google 这是谁的账号，再帮那个人开一个 session。

我们来看看这样会发生什么事。

假设有个攻击者，他自己也写了一个 app。这个 app 没有一处是假的：在 Google 注册过，有自己的 `client_id`，要的权限跟你要的一模一样。用户 Alice 到他那边登录，是她自己按的，同意画面也是 Google 自己跳出来的。他的服务器因此收到一张货真价实、属于 Alice 的 access token。

接着他把这张 token 送进你的 app。

送法不只一种。你的手机端可能会把 token 贴回自己的后端来换 session，这是很常见的设计；也可能你在 callback 上就直接收 token。走哪条路不是重点，重点是一张有效的 token 进到了你的程序里。

你的程序照平常的逻辑走。拿 token 去问 Google，Google 回答「这是 Alice 的」，你就发了一张 session cookie 出去。攻击者现在就是 Alice。他没有偷密码。他没有破解任何签章。他只是把一张合法发给他的票，投进了一个从来不看收件人的投递口。

你的程序没办法察觉。access token 是**持有即有效**的凭证，谁拿着谁就能用；它要交给的对象是那个会收下它的 API，不是你。很多时候它就是一串看不出结构的乱码，你根本读不动；就算读得动，里面写什么也是资源服务器的事。上面没有任何一个字段在说：这是发给**你这个 app**、为了**这一次登录**用的。

把刚才那条路整个摊开来看，会发现每一步都合法：

```mermaid
sequenceDiagram
  autonumber
  participant A as Alice
  participant E as 攻击者的 app<br/>（真的有在 Google 注册）
  participant G as Google
  participant Y as 你的 app

  A->>E: 登录（同意画面是 Google 自己跳的）
  E->>G: 拿 code 换 token
  G->>E: 发出属于 Alice 的 access token
  Note over E: 这张票完全合法<br/>只是它是发给攻击者的
  E->>Y: 把这张 token 送进你的 app
  Y->>G: 这张 token 是谁的？
  G->>Y: 「是 Alice 的」
  Note over Y: 问题问对了，也答对了<br/>但没有人在问：<br/>这张票原本是发给谁的？
  Y-->>E: 发出 Alice 的 session
```

这里有两个问题被搅在一起了，而那张 token 只回答得了其中一个。

**认证（authentication）** 回答的是*「你是谁」*。它要创建的是身分。出入境时查验护照，就是在做这件事。

**授权（authorization）** 回答的是*「你可以做什么」*。它给的是一项权限，而且完全不必知道你是谁。悠游卡就是这种东西：卡片不记名，谁拿着谁就能刷过闸门，闸门也不会抬头问你叫什么名字。

access token 就是那张悠游卡。OAuth 2.0 本身是授权协定，它发的是通行用的票，一开始就没打算告诉你持票的人是谁。把票当成证件用，就是上面那个攻击者走进来的那道门。你会在一个对身分不做任何保证的协定上面，盖出一套登录系统。这是 OAuth 世界里最老、也最痛的错误之一。

你真正需要的是那张证件。上面要写着这个人是谁，要注明它是发给哪一个 app 的，而且要能让你自己验，而不是只能选择相信。

补上这张证件的，就是 **OIDC（OpenID Connect）**。它是叠在 OAuth 2.0 上面的一层薄薄的身分层，专门用可验证的方式回答「你是谁」。做法是在访问用的票之外，另外发一份独立的文件：`id_token`。但收到不等于验过。`id_token` 要先验过才算得上身分证明；第 6 节会把它拆到字段层级，包括那个能挡下「Alice 的 session 被交给陌生人」的字段。

三个名词先钉住。OAuth 2.0 是一份开放标准（RFC 6749 以及后续一系列规格），处理的是**委派授权**：让一个程序代替你行事，但拿不到你的密码。OIDC 叠在它上面，补的是**认证**，也就是可验证的身分。至于 token，它就是一串字，可能是乱码、也可能有结构，由一个你信任的一方发出来，代表「某项权限被授予了」，或是「某个人是谁」。是票还是证件，看你手上拿的是哪一张。

那就还剩一个问题没回答：如果 OAuth 2.0 不打算告诉你任何人是谁，它当初到底是为了什么而生？

---

## 2. OAuth 2.0 到底解决了什么问题？

回到还没有 OAuth 的年代。有个在线冲印网站，想把你 Google 账号里的照片抓过去印。当时能用的办法只有一个：你把 Google 的账号密码打进冲印网站，让它用你的身分登录。

这一步会同时炸开四件事，每一件都值得讲清楚。

1. **一交出去就是全开。** 拿到密码，冲印网站就能读你的信、删你的文件，还能改掉你日后想拿回账号时要用的救援设置。你本来只想让它看照片。
2. **没有到期，也没办法只收回这一个。** 想切断只有一招：改密码。你一改，其他给过同一组密码的服务会一起坏掉。
3. **你的秘密现在放在别人的机器上。** 你信任过的每一个服务，都变成你的密码可能外泄的一个地方。
4. **出事查不出是谁做的。** 冲印网站发出来的流量，跟你本人发的长得一模一样。没有人分得出「你」和「一个代替你行动的程序」。

OAuth 2.0 就是为了拆掉这四颗炸弹而存在的：**让第三方程序拿到有限、可撤销的访问权，而且从头到尾看不到你的密码。**

它的做法是用 token 委派访问权。密码不再交给冲印网站，你改成直接去跟本来就保管密码的那一方（Google）证明自己，再由 Google 发一张 **token** 给冲印网站：范围很窄、有时效、随时可以收回，上面写的是「持有者可以读照片，只能读照片，到星期二为止」。网站从头到尾学不到你的密码。你把这张票撤掉，其他东西一样都不会坏。它碰得到的范围，就是你点头答应的那一块。

真正吃重的是「委派」这两个字。你交出去的是一项讲清楚范围的权限，不是把自己的身分借给它用。

回头数一下这个故事里站了几个角色：你、冲印网站、Google 那个核对密码并开票的柜台，还有最后收票放行的照片 API。四个。OAuth 里的每一则消息，都是这四个之中的某一个在跟另一个讲话，所以下一节会停下来，先给他们名字。

---

## 3. 四个角色

把其中任何两个并起来，故事就走不下去了。看冲印网站自己试一次。

它得知道要抓谁的照片，所以假设这件事由它自己认定。那它就需要你的 Google 密码，第 2 节那四颗炸弹原封不动全部回来。谁来核对一个人类，谁就得是本来就保管那个人秘密的一方，而一个 Google 账号，这样的一方只有一个。

好，那它不碰身分这块，交给 Google 去核对。现在换照片 API 想多做一手，顺便也确认一下身分，理由听起来很顺：一扇认得脸的门，总比一扇只读卡的门强。可是它没有脸可认。抵达那个 API 的，是一个带着票的 HTTPS 请求，由冲印网站的调度任务在凌晨三点发出，那时你早就把分页关了。人不在现场。

四份各自独立的工作，OAuth 给了它们各自的名字。换成住饭店的版本比较好记：

| 角色 | 是什么 | 饭店 |
|---|---|---|
| **Resource Owner（资源拥有者）** | 拥有数据、能授予访问权的那个人。通常就是你。 | **房客**。住的是你的，谁能进你的房间也由你决定。 |
| **Client（客户端）** | 想代表拥有者取得访问权的第三方应用程序。 | 你放行去替你办事的**客房服务 app**。 |
| **Authorization Server（授权服务器，AS）** | 对拥有者做认证、并发出 token 的受信任一方。 | **柜台**。先确认你是谁，再帮你写一张房卡。 |
| **Resource Server（资源服务器，RS）** | 存放受保护数据的服务器。它收票，然后把资源给出去。 | **门锁**。它没见过你。它只读卡。 |

这张表里有两行，扛着协定大半的重量。

Client 从头到尾不会被托付你的密码。它跟柜台讲话，柜台做身分核对，回到 Client 手上的是一张房卡。

Resource Server 不会重新确认你是谁。门锁对任何一张有效的房卡都会开，不管当下拿着它的是谁。小偷要的就是这个，而这也正好说明了 access token 为什么兼不了身分证明。第 6 节会把这个念头讲完。

换成这个项目的说法：你正在读的代码**就是 Client**，那个得把整趟 flow 正确驱动完的 relying party。`internal/mockidp` 扮演 Authorization Server，token 由它发。把同一个 Client 指向在线的 provider，就换成 `internal/provider` 给出 Google 的 endpoint，它从环境变量读凭证，设置没配齐就拒绝启动。

```mermaid
flowchart LR
  RO["Resource Owner<br/>（你，这个人类）"]
  C["Client<br/>（这个应用程序 / relying party）"]
  AS["Authorization Server<br/>（柜台：确认你是谁，<br/>发出 token）"]
  RS["Resource Server<br/>（门锁：读 token，<br/>把数据给出去）"]

  RO -->|"1 - 授予同意"| AS
  C -->|"2 - 向 AS 索取 token<br/>（永远看不到密码）"| AS
  AS -->|"3 - 发出 token 给 Client"| C
  C -->|"4 - 带着 token 调用"| RS
  RS -->|"5 - 回传受保护的数据"| C
```

---

## 4. Authorization Code flow，一步一步走

OAuth 定了好几种 flow，也叫 grant type，就是取得 token 的各种配方。这个项目实作的那一种，也是只要你的 app 要代表一个已登录的人类行事就该拿来用的那一种，是 **Authorization Code flow**。它有五步。每一步看起来都像还能再省一点，所以照顺序走，每走一步就问：抄那条近路要付什么代价。

**1. Client 把浏览器重导向到 AS。** 你的网站上不会冒出密码字段。你的程序把用户的浏览器送去 AS 的 `/authorize`，带上自己的 `client_id`、希望答案送回哪里的 `redirect_uri`，还有要请求的 `scope`，例如 `openid email`。既然在自己页面上放个表单可以少两趟来回，何必把用户送走？因为收 Google 密码的那一页，必须由 Google 自己送出来。其他做法都是第 2 节重演一次，只是这回打扮成登录表单。

**2. 用户在 AS 自己的页面上登录并同意。** 真正的认证发生在这里，而你的 Client 一点都看不到。这里最诱人的省事做法是 iframe：把 Google 的登录画面塞进你自己的版面，用户看起来就没离开过。这么做等于把网址列藏起来，而网址列刚好是浏览器窗口里攻击者画不出来的那一块。你同时也教会了你的用户：把 Google 密码打进一个来历不明的框框，是正常的。

**3. AS 带着一张 authorization code 导回来。** 浏览器落在你的 `redirect_uri` 上，网址里带着一个一次性、短命的值：一张你拿去兑换 token 的兑换券，它本身不是 token。

第 3 步是最想抄近路的地方。AS 已经认证过用户，也知道他核准了什么，而且它本来就要把浏览器送去你的网址。那把 access token 直接挂在那个网址上收工，不行吗？

因为网址是整个 web stack 里最会漏的一个面。它会进浏览器历史纪录，活得比分页久，任何摸得到 profile 目录的东西都读得到。它会进每一台处理过这个请求的服务器和代理服务器的访问日志，明文的，那个团队的日志留多久它就躺多久。而当它加载的那一页去别处抓一张图或一支 script 时，浏览器可能把整串网址塞进 `Referer` 标头，把你的 token 交给一个从来不在这趟 flow 里的对象。

OAuth 以前真的有一种 grant type 这样做，叫 implicit flow。它想闪掉一部分问题，把 token 放在 `#` 后面的 fragment 里回传，那一段浏览器不会送给服务器。历史纪录照样留下它，页面上每一支 script 照样读得到。现行的指引直接让这个 flow 退场，没有再继续补它。

现在穿过浏览器的，是一张自己几乎一文不值的 code：只能用一次，活个一两分钟，而且从日志里把它捞出来的人兑不掉它。

**4. Client 走 back channel 拿 code 换 token。** 你的服务器直接调用 AS 的 `/token`，把 code 送过去，换回一张 access token，走 OIDC 的话还有一份 `id_token`。改让浏览器去打这一通可以省一趟，代价是赔掉唯一一条攻击者读不到的通道。浏览器送出去的东西，扩展看得到，devtools 看得到，任何混进那一页的 script 也看得到。

**5. Client 带着 access token 去调用 Resource Server**，总算拿到用户答应分享的那份数据。

从这五步里挑六个词钉住。**endpoint（端点）** 是服务器上做单一件事的一个网址，像 `/authorize` 或 `/token`。**`redirect_uri`** 是 AS 把用户送回去的那个 Client 网址，code 就落在这里，所以一个什么值都收的 Client，等于谁来要就把 code 给谁。**`scope`** 是正在请求的那组权限。

另外三个讲的是消息怎么走、能活多久。**front channel（前端通道）** 就是浏览器：看得见、动得了手脚、由一串重导向串起来。**back channel（后端通道）** 是服务器对服务器的直接调用，浏览器完全看不到。敏感步骤走后者。把第 3 步和第 4 步拆开的全部理由就在这里。**refresh token** 跟其他 token 一起回来，效期较长，用来换一张新的 access token，不必再把用户拖去重登一次。这个项目会做轮替：`internal/oauth` 的 `Refresh` 会把 provider 送回来的那张 refresh token 原样回传，而它的 doc comment 要求调用端存下这一张、丢掉自己传进去的那张。

趁 `redirect_uri` 还在眼前，补一个但书。这个 repo 在 `internal/redirect` 附了一份精确比对的 allowlist，而 `internal/oauth/flow.go` 开头的 package doc 白纸黑字写着：这份 allowlist 还没接进 flow 引擎。这留下什么缺口，第 2 章会讲。

所以这张 code 对小偷来说几乎没用。「几乎」这两个字在那句话里是真的有在做事的，而下一节就是它挣来的地方。

---

## 5. 三道防线，外加一道

第 4 节那副骨架是完整的 OAuth，也是完全打得穿的 OAuth。它有三个洞。每个洞各有一个参数刚好补上，另外还有第四道防御，补的是原始规格当年没料到的状况。下面每一项都从「坏掉的地方」开始讲。

### `state`

第 0 章整个例子讲的就是这个，所以从那里收尾的地方接下去。攻击者用自己的账号弄到一张货真价实的 authorization code，让你的浏览器把它送进你的 callback，你的 session 回来时就挂在他的账号上。

`state` 提供的，是一件只有你的 app 有位置知道的事实：哪个浏览器启动了哪一趟 flow。Authorization Server 从不检查这个值的内容。它在第 1 步收下一串不透明的字符串，一路带着，第 3 步再把同一串原样还你。另一端那个比对，做或不做都只有你说了算，而不做它不会有错误、不会有警告，也不会有测试变红。

这个比对有两个细节，可以直接抄走。`internal/state` 抽 32 个随机 byte，所以伪造的人要猜 256 bit。而 `ConstantTimeEqual` 包了 `crypto/subtle`，错的值不管前面对上几个 byte 都花一样久才失败，攻击者也就没机会一个 byte 一个 byte 把它试出来。那个函数的 doc comment 老实标出了限制：长度不同时会提前短路，所以长度本身没有被藏起来。`Flow.Finish` 在完全还没碰到那张 code 之前就先跑这个检查，不合就回 `state mismatch: possible CSRF`。

### PKCE

把同一趟 flow 搬到手机上。

手机 app 藏不住 client secret。你编进 binary 的任何东西，任何下载得到它的人都挖得出来，这让它成为一个 **public client**：向 token endpoint 表明身分时，手上只有一个本来就不算秘密的 `client_id`。callback 是通过自订 URL scheme 回来的，`yourapp://callback`，而在比较旧的行动平台上，没有任何东西拦得住第二个 app 去注册同一个 scheme。

现在，同一台设备上的恶意 app 握着你的 authorization code。它要的就只有这个。它拿这张 code 和你那个公开的 `client_id` 去打 `/token`，两样它本来就有，AS 就把那个用户账号的整套 token 交给它。用户看到登录失败，重试一次。画面上没有任何一句话说明刚刚发生了什么。

同样的形状在手机以外也会出现。躺在 query string 里的 code 会从 `Referer` 标头漏出去，会从共用的代理服务器漏出去，也会从某条没人把它当成攻击面的日志收集管线漏出去。不管从哪漏，光有 code 就够了，因为 token endpoint 没有办法分辨「启动这趟 flow 的 app」和「偷走它答案的 app」。

**PKCE（Proof Key for Code Exchange，RFC 7636，念作 "pixy"）** 给了它办法。重导向之前，Client 先生一个随机秘密叫 **code_verifier**，留在内存里，绝不让它靠近浏览器。第 1 步送出去的只有 `BASE64URL(SHA256(code_verifier))`，也就是 **code_challenge**，并标上方法名 **S256**。等到第 4 步兑换 code，才把原始的 verifier 送出去。AS 对收到的值重算哈希，跟它先前存下的 challenge 比对。

小偷手上有 code，也有 challenge，因为那个一样穿过了浏览器。SHA-256 倒推不回去，他生不出 verifier，兑换就失败。

只剩一种输法。RFC 7636 另外定义了一个 `plain` 方法，challenge 直接等于 verifier，不做哈希，当初是为了那些算不动 SHA-256 的设备而加的。只要有任何一端接受 `plain`，看得到 challenge 的人就等于拿到了 verifier，而那就是全部的秘密。有能力改写 authorization request 的攻击者可以硬把它压下去：把 `code_challenge_method` 改成 `plain`，challenge 换成他挑的值，防御就这样蒸发，而 flow 照样会成功。只提供 S256。

`internal/pkce` 把这件事做进了结构里。`New()` 回传的 `Pair`，`Method` 是字面值 `"S256"`，而整个 package 里没有任何参数、选项或构造函数生得出一个 `plain` 的 pair。降级这条路是走不通，不是不建议走。`TestChallengeMatchesRFC7636Vector` 拿 RFC 附录 B 的官方测试向量去验那个推导，所以哈希是确认算对，不只是有算。在 flow 引擎里，`Flow.Start` 用 `oauth2.S256ChallengeOption` 把 challenge 挂上去，`Flow.Finish` 用 `oauth2.VerifierOption` 把 verifier 送回去。

```mermaid
sequenceDiagram
  autonumber
  participant Y as 你的 app
  participant AS as Authorization Server
  participant M as 小偷<br/>（握着偷来的 code）

  Note over Y: Start()：产生 code_verifier，<br/>只留在内存里
  Y->>AS: /authorize（client_id、<br/>code_challenge = S256(verifier)）
  Note over AS: 把 challenge 跟它<br/>即将发出的 code 存在一起
  AS-->>Y: 带着 code 导回来
  Note over M: 在这里把 code 拦走
  M->>AS: POST /token（code、client_id）
  AS-->>M: 拒绝：没有 verifier，<br/>而 SHA-256 倒推不回去
  Y->>AS: POST /token（code、code_verifier）
  Note over AS: SHA256(verifier) 等于存下的 challenge 吗？
  AS->>Y: access_token + id_token
```

### `nonce`

一份货真价实的 `id_token`，是什么在拦它被用第二次？

token 本身没有任何东西在拦。它天生就是自足的：由 AS 签名，任何持有对应公钥的人都验得过，而且一路验得过到它过期为止。验签章的过程里，没有哪一段在问「这是不是第一次有人拿出它」。

所以想像一个攻击者捞到了一份。从某份把 request body 记下来的日志，从一台共用的机器，从一个权限伸太长的浏览器扩展。他在一次全新的登录尝试里，把它交给你的 Client。签章验得过，因为 AS 真的签了它。issuer 和 audience 也都对得上：发的人本来就是你信任的那一家，而这份 token 一开始就是为你的 app 铸的。它还没过期。你做的每一项检查都通过，而这份 token 正在被重复使用。

`nonce` 把每一份 token 绑到单独一次登录尝试，缺口就补起来了。你的 Client 每次请求各生一个猜不到的值，在第 1 步送出去，AS 把它当成一个 claim 抄进 `id_token`，等你验完 token，再拿那个 claim 跟你为**这一次**产生的值比对。重放的 token 带着旧的那个 nonce，过不了。

顺序在这里有差。nonce 要在签章验证**之后**才检查，因为签章确认之前，那个 claim 就只是攻击者塞进来的文本。`Flow.Start` 用跟 `state` 同一支 `state.NewRandomString` 生出它，再通过 `oidc.Nonce` 串进请求。`Flow.Finish` 要等 `verifier.Verify` 回来之后才调用 `oidcverify.CheckNonce`，而 `CheckNonce` 对两边任何一边的空值都判失败，不把「没有」当成「一致」。nonce 不见了，代表防重放从头到尾没生效过，那跟通过是两回事。

JWT 函数库保证的是这份 token 是真的；把它绑到**你的**那一次请求，整件事留给调用端。这个 repo 存在的理由，就是补这一类缺口。

### callback 上的 `iss` 检查

如果你的 app 从头到尾只跟一台 Authorization Server 讲话，这一小节里的事不会落到你头上。接上第二台就会。

假设你的 Client 支持两家 provider。攻击者控制了其中一家，或把它打下来了，他在那边启动一趟 flow，而回应送到的是你另一家 provider 在用的同一个 callback 网址。如果你的 Client 已经搞不清楚这一趟 flow 当初是从哪台 AS 开始的，它就会把 code 送去错的 token endpoint，连同它为那个 endpoint 保管的 client 凭证一起送过去。攻击者的服务器现在握有你在那家老实 provider 的凭证。

反过来跑也一样：从老实 provider 拿到的 code，被送去攻击者的 token endpoint。两个方向都叫 **mix-up 攻击**，根因一模一样：经典的 callback 带着 `code` 和 `state`，关于「这是谁送来的」则什么都没带。

RFC 9207 把那个信息补上了。AS 在 callback 里附一个 `iss` 参数，Client 在对那张 code 做任何事之前，先拿它跟自己当初启动的 issuer 比对。

比对由 `oidcverify.CheckIssuer` 做，常数时间，而且两端缺东西的时候都 fail closed。你这端没有设置 issuer，它直接算成错误，不会变成一个被默默跳过的检查；callback 那端少了 `iss`，flow 就停住，不会被耸耸肩放过。`Flow.Finish` 在 `state` 比对完之后立刻调用它，所以一张接错线的 code 根本走不到兑换那一步。安全参数不见了就当成停下来的理由，而不是当成没防护也继续走的理由。这一条照抄就对了。

四道都到位之后，这个项目实际跑的 flow 长这样，跟 `internal/oauth/flow.go` 逐行对得上：

```mermaid
sequenceDiagram
  autonumber
  participant U as 用户（浏览器）
  participant C as Client（这个 app）
  participant AS as Authorization Server

  Note over C: Start()：产生 state、nonce，<br/>以及一组 PKCE verifier/challenge（S256）
  C->>U: 重导向到 /authorize<br/>（client_id、redirect_uri、scope、<br/>state、nonce、code_challenge）
  U->>AS: 跟随重导向
  AS->>U: 登录 + 同意页面
  U->>AS: 认证并核准
  AS->>U: 重导向到 redirect_uri<br/>（code、state、iss）
  U->>C: 送出 callback 参数
  Note over C: Finish()：state 不符就拒绝（CSRF）<br/>iss 不符就拒绝（mix-up，RFC 9207）
  C->>AS: POST /token（code + PKCE code_verifier）
  AS->>C: access_token + id_token（+ refresh_token）
  Note over C: 验证 id_token 的签章/aud/iss/exp（go-oidc）<br/>接着检查 nonce 是否相符（防重放）
  C->>C: 保存 token（0600 文件）；Subject = id_token.sub
```

---

## 6. OIDC 补上的那一块：`id_token`

第 5 节里的每一道防御，保证的都是同一件事：在你的 callback 收尾的那趟 flow，就是你的 app 启动的那趟。至于用户是谁，它们一个字都没说，而第 1 节已经示范过，那样不够。

回头看那个攻击者实际做了什么。他根本没碰你的 flow。他老老实实跑完自己的一趟，然后把结果从侧门送进你的 app。那里没有 callback 让 `state` 去保护，没有兑换让 PKCE 去绑定，也没有 `iss` 参数可以比对。你的 app 收到的是一张已经刷过的悠游卡，然后只能自己从它推出一个结论。

要推出那个结论，你需要一份自己读得懂、自己验得了的文件。

`id_token` 就是那份文件。它是一个 **JWT（JSON Web Token）**：一份用 AS 的私钥签过的 JSON payload。手上有对应公钥的人，验得出它是不是那个 AS 发的，也看得出它签完之后有没有被人动过一个 byte。AS 会把那些密钥做成 JWKS，放在一个 well-known 网址上公开。跟 access token 不一样，这一份就是要给 Client 读的，它存在的目的，就是说明刚刚完成认证的人是谁。

收到它跟把它当成身分之间，隔着五项检查，任何一项跳过都会打开一个真的攻击：

| 检查 | 它确立了什么 | 跳过它等于放行什么 |
|---|---|---|
| **签章** | 这份 token 是 AS 铸的，而且事后没被动过。 | 任何人都能写一份自称是 Alice 的 JSON 交给你。 |
| **`iss`** | 它来自你信任的那个 issuer。 | 一份来自你从没打算接受的 provider 的 token，被当成你接受的那家。 |
| **`aud`** | 它是**发给你**的，上面写着你的 `client_id`。 | 一份为别的 app 铸的 token，被你当成自己的来认。 |
| **`exp`** | 它还在有效期内。 | 被捞走的 token 永远有效，账号早就换人了它还在用。 |
| **`nonce`** | 它属于**这一次**登录尝试。 | 第 5 节那个重放。 |

第三列就是第 1 节的收尾。

那个攻击者的 `id_token`，如果他把它转送过来，`aud` 上写的是他自己的 `client_id`，因为 AS 当初就是发给他那个 app 的。你的检查读到那个字段，光凭它就把 token 退掉。他改不了这个字段，签章盖住了整份 payload。他也没办法说服 AS 铸一份收件人是你的出来，因为那意味着他得用你的 `client_id` 走完一趟他从没启动过的 flow。第 1 节里你的程序忘了问的那个问题，这张票原本是发给谁的，原来它有名字、有值，也有一行代码。

手刻签章验证是密码学送命的地方，所以这个项目不刻。`cmd/oauthclient/main.go` 用 `provider.Verifier(&oidc.Config{ClientID: clientID})` 造出 verifier，由 `coreos/go-oidc` 去抓 JWKS，处理签章、`iss`、`aud`、`exp`。函数库留给调用端的是绑定那部分的工，所以才有 `internal/oidcverify` 这个 package，里面刚好两个函数：`CheckNonce` 和 `CheckIssuer`。全部通过之后，`Flow.Finish` 才会把 `idt.Subject` 读进 `Result.Subject`。那个值就是 `sub` claim，是你对「你是谁」这个问题最稳定的答案，而它来自 `id_token`，不来自 access token 里的任何东西。

这个 repo 还有一个地方，把这一课写成了 type 签名。`go run ./cmd/oauthclient -mode m2m` 跑的是 Client Credentials grant：一个 app 用自己的身分认证，整场交换里没有人类。浏览器不会开，也不会有 `id_token` 回来，因为根本没有人可以让它去描述。`internal/clientcreds` 把这个「没有」变成永久的。它的 `Result` 带着 `AccessToken`、`TokenType`、`Expiry`，没有 `Subject`，也没有 `IDToken` 字段可以让谁误读成一次登录，而 `TestResult_hasNoUserIdentity` 断言它会一直是这样。没有发生过认证的地方，代码不会给你任何长得像身分的东西。

整套模型就是这样，每一块都从它当初要修的那个麻烦里长出来。第 2 章把同样这些零件拆开来看。

九个 footgun，一次一个。每一个都从你八成会写出来的那一版开场，走一遍打得穿它的攻击，再把修法摆在这个 repo 里的一支测试旁边，那支测试拿同一个攻击去打出货版的代码，并要求它拒绝。其中好几个，是有名的函数库会默默让你跳过的检查，而第一个就是你刚刚读完的 `id_token` 验证。

**→ [第 2 章：各种 footgun，以及它们是怎么被防住的](./02-footguns.md)**

---

<!-- nav -->
[English](../en/01-concepts.md) · **简体中文** · [繁體中文](../zh-Hant/01-concepts.md)
[« 上一章：00-overview](./00-overview.md) · [index](../README.md) · [下一章：02-footguns »](./02-footguns.md)
