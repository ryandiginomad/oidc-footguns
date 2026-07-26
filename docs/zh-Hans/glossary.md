<!-- nav -->
[English](../en/glossary.md) · **简体中文** · [繁體中文](../zh-Hant/glossary.md)
[« 上一章：03-architecture](./03-architecture.md) · [index](../README.md) · 下一章：—

# 词汇表

这几章用到的每个名词，照这个项目用它的意思解释。每一条先给白话的意思，再给你会在意它的理由，而那个理由多半是[第 1 章](./01-concepts.md)里的某项检查，或[第 2 章](./02-footguns.md)里的某个 footgun。

---

**Access token（访问权杖）**：client 拿去给 API 看、API 就把数据交出来的那串字，像一张不记名的入场票。它带的是权限，没有身分，而第 1 章的开场就是有人想从这里读出一次登录。

**Authentication（认证）**：证明一个人是谁，出入境查验护照做的就是这件事。OAuth 自己从来不回答这个问题，OIDC 每一块零件的存在，都是因为总得有东西来回答。

**Authorization（授权）**：批准一件明确的事，过程中完全不必弄清楚提出要求的是谁。悠游卡就是这样运作的，access token 也是，所以两者都顶不了一次登录。

**Authorization code（授权码）**：用户按下同意之后，Authorization Server 丢到你 callback 网址上的一个短命、只能用一次的值。你拿它走一次服务器对服务器的直接调用去换 token，所以 token 从不经过浏览器历史纪录或 `Referer` 标头。

**Authorization Code flow（授权码流程）**：一个 app 代表已登录的人类行事时，OAuth 给的那份五步配方，也是这个 repo 实作的那一种。重导向、登录、code 回来、兑换、调用 API，第 1 章每一道防御各补这串顺序里的一个洞。

**Authorization Server（授权服务器，AS）**：本来就保管着用户密码、负责核对、也负责发 token 的那一方。`internal/mockidp` 在本机扮演它，`internal/provider` 把同一个 client 指向 Google，密码从头到尾不会抵达这份代码。

**Back channel（后端通道）**：服务器对服务器的直接请求，浏览器看不到。兑换 code 就发生在这里，而这是 flow 的第 3 步和第 4 步当初没有被并成一步的全部理由。

**Bearer（持有即有效）**：形容一种凭证，谁握着它就对谁有效，没有人会追问它是怎么到你手上的。access token 就是这种凭证，所以一张被偷走的立刻就能用，而 Resource Server 没有办法察觉。

**Client（客户端）**：OAuth 对「代表用户请求访问权的那个 app」的称呼，也就是这个 repo 里的代码。它从不碰用户的密码，所以它可能出的每一个错，都是某项检查跑了或没跑。

**Client Credentials grant**：机器对机器的 OAuth，app 以自己的身分认证，没有用户、没有浏览器、没有同意画面。没有人被认证过，所以不会有 `id_token` 回来，而 `clientcreds.Result` 上也没有 `Subject` 字段可以让谁误认成一个。

**Confidential client（机密客户端）**：跑在用户查看不到的地方，所以握得住 `client_secret`，也拿得出它来证明自己。`go run ./cmd/oauthclient -mode m2m` 就是这种 client，你出货到用户设备上的 app 则不是。

**Footgun**：读起来合理、编得过、跑起来不出错，然后就是不安全的代码。OAuth 这种地方多到不寻常，因为规格把太多检查留给调用端，而漏掉一个，在有人动手之前不花你一毛钱。

**Front channel（前端通道）**：所有经过用户浏览器的东西，也就是重导向和网址。有扩展、有代理服务器、或摸得到历史记录文件的人都读得到它，有时候还改得动，而 footgun 3 那个降级要的就只有这些。

**id_token**：一份签过名的文件，写明刚刚完成认证的是谁，也是 OIDC 加在 OAuth 上唯一的那样东西。签章、`iss`、`aud`、`exp`、`nonce` 全部检查完才可以读它，跳过 `aud` 等于收下一份铸给别的 app 的 token。

**JWKS（JSON Web Key Set）**：公开发布、通过 HTTP 取得的一组公钥，让任何人都验得了 Authorization Server 做出来的签章。mock provider 在 `/jwks` 提供自己的那一份，所以这些测试里被退掉的伪造，是被真的密码学退掉的。

**JWT（JSON Web Token）**：签过名的 JSON，手上有签发者公钥的人就看得出它是谁发的、以及签完之后没有人动过它。`id_token` 是一份 JWT，access token 也可能是，而读得动跟信得过是两件事。

**Mix-up attack（mix-up 攻击）**：把从一台 Authorization Server 拿到的 code，送去另一台的 token endpoint，前提是攻击者先把你信任的两家 provider 之间的线接错了。RFC 9207 让 AS 在 callback 上盖一个 `iss`，`CheckIssuer` 负责比对它。

**nonce**：你的 client 为单独一次登录尝试发明、并且预期会出现在验过的 `id_token` 里的一个猜不到的值。重放的 token 带的是比较旧的那一个，过不了关，而 `CheckNonce` 把任一边的空值都判成失败。

**OAuth 2.0**：RFC 6749 以及它周边那一系列规格，讲的是怎么让一个 app 代替你行事，而且从头到尾看不到你的密码。它发的是权限，对身分一个字都不保证，那个空缺就是 OIDC 被写出来要填的。

**OIDC（OpenID Connect）**：叠在 OAuth 2.0 上面的身分层，用 `id_token` 交出一个「刚刚完成认证的是谁」的可查证答案。别把那个答案跟 access token 搞混，这整个项目讲的就是这件事。

**PKCE（Proof Key for Code Exchange，RFC 7636）**：code 兑换会被绑到一个秘密上，而那个秘密只有启动这趟 flow 的 app 知道。一张被偷走的 code 因此单独拿在手上没有用，而 `internal/pkce` 没有任何构造函数生得出比较弱的 `plain` pair。

**Public client（公开客户端）**：藏不住秘密的那一种，因为任何人都能反编译 binary 或读 JavaScript。它拿一个本来就不算秘密的 `client_id` 认证，于是把兑换绑到它身上的就只剩 PKCE。

**redirect_uri（重导向网址）**：你的 client 自己那个、向 provider 注册过的网址，浏览器带着 code 回到这里。把这个 callback 导去别处就等于在收集 code，`internal/redirect` 守的是这件事，只是目前还没有非测试文件 import 它。

**refresh token（更新权杖）**：旧的 access token 过期之后，你拿去换一张新的的东西，过程中不必再把用户拖去登录一次。`RefreshResult` 的 doc comment 告诉调用端：MUST 存下回传的那张，并且丢掉自己送出去的那张。

**Relying party（依赖方）**：Client 的另一个名字，话题落在身分而非访问权的时候用它。它依赖 Authorization Server 的 `id_token` 来知道用户是谁，自己不去核对密码。

**Resource Owner（资源拥有者）**：几乎每一趟 flow 里都是你，那个拥有数据、决定谁碰得到的人类。Client Credentials grant 里根本没有 Resource Owner，这正好是它不回传 `id_token` 的原因。

**Resource Server（资源服务器）**：存着受保护数据的 API，收下一张 token，然后把这张 token 允许的东西给出去。它从不重新确认拿着那张 token 的是谁，一张被偷走的 access token 值得偷的原因就在这里。

**S256**：PKCE 的哈希方法，challenge 是 `BASE64URL(SHA256(code_verifier))`。RFC 9700 说 client SHOULD 用它，server MUST 拿收到的 verifier 去对记录下来的 challenge 与 method 比对，而它没有禁掉 `plain`。

**scope（授权范围）**：这是 client 正在请求的访问权范围，在重导向里写成一份清单送出，例如 `openid email`。它让委派出去的访问权有边界，换掉了把密码交给别人之后那种全有或全无。

**state**：重导向之前由你的 client 生出来的一串随机 byte，等 callback 抵达时逐 byte 比对。把一次 callback 绑回启动这趟 flow 的那个浏览器，靠的只有它，而 `x/oauth2` 会替你带上一个，却从不比对。

**Token rotation（权杖轮替）**：每次 refresh 都发一张新的 refresh token，并且把旧的杀掉。这里的 mock provider 做的正是这件事，所以一个抱着原始 token 不放的 client，在 provider 眼里就像小偷在重放一张偷来的。

---

<!-- nav -->
[English](../en/glossary.md) · **简体中文** · [繁體中文](../zh-Hant/glossary.md)
[« 上一章：03-architecture](./03-architecture.md) · [index](../README.md) · 下一章：—
