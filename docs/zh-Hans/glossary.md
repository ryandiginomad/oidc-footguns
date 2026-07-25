<!-- nav -->
[English](../en/glossary.md) · **简体中文** · [zh-Hant](../zh-Hant/glossary.md)
[« 03-architecture](./03-architecture.md) · [index](../README.md) · —

# 术语表（Glossary）

这里给出本项目文档中所有术语的一句话教学式定义。如果某个术语单独看起来有点抽象，
[第 1 章](./01-concepts.md)或[第 2 章](./02-footguns.md)里会有更深入的讲解（并在相关的地方说明它防御的是哪种攻击）——这一页只是快速查阅用，不能替代通读正文。

---

**Access token（访问令牌）** —— Client 用来调用 Resource Server 的凭证。它回答的是"持有者是否可以访问资源 X？"，而**不是**"持有者是谁？"——它是一种 **bearer**（不记名）凭证（谁拿着它谁就能用，就像电影票一样），对 Client 来说通常是不透明的，即便碰巧是可读的，也**不能**当作身份证明。

**Authorization code（授权码）** —— 用户登录并同意授权后，Authorization Server 回传给 Client 的 `redirect_uri` 的、一次性且短期有效的值。它本身不是令牌——而是一张"提货单"，Client 要拿它去 `/token` 端点、通过后端信道兑换成真正的令牌，这样有价值的令牌就永远不会经过更容易泄露的前端信道（浏览器网址栏、历史记录、`Referer` 请求头）。

**Authorization Server（认证服务器，简称 AS）** —— 负责认证 Resource Owner 并签发令牌的可信第三方。用酒店做类比，它就是前台：核实你的身份证，并为门卡编程。本项目的 `internal/mockidp` 包在本地测试中扮演这个角色；`internal/provider` 可以让同一个 Client 指向真实的 AS（Google）。

**Client（客户端）** —— 代表 Resource Owner 请求访问权限的第三方应用。它永远看不到用户的密码——只会从 Authorization Server 拿到一个令牌。本仓库里的代码本身就是这个 Client（在讨论其 OIDC/身份相关角色时，也叫 "relying party"）。

**Confidential vs. public client（机密客户端 vs. 公开客户端）** —— **机密客户端**能够安全地保存一个密钥（`client_secret`），因为它运行在用户无法查看内部的服务器上——本项目中 Client Credentials 授权模式（`internal/clientcreds`）就是用这种密钥认证的机密客户端。**公开客户端**无法保守秘密（比如手机 App 或 SPA，任何人都能反编译二进制文件或读取 JS 源码），所以它必须依赖 PKCE 而不是 client secret 来保护授权码交换过程。

**Client Credentials grant（客户端凭证授权模式）** —— 面向机器对机器调用场景的 OAuth 授权模式：没有用户、没有浏览器、没有同意界面。Client 直接用自己的凭证认证，并为自己获取一个 access token。因为这个场景里根本没有用户，所以也就没有 `id_token`——本项目 `internal/clientcreds.Result` 类型在结构上就没有 `Subject` 或 `IDToken` 字段，从根本上杜绝了误把它当成一次登录来读取的可能。

**id_token** —— OIDC 在 OAuth 基础上新增的 JWT，专门用来回答"刚才是谁完成了认证？"这个问题。和 access token 不同，它是设计给 Client 读取的；在验证了它的签名和各项声明（`iss`、`aud`、`exp`、`nonce`）之后，Client 就可以信任其中的 `sub` 声明作为用户身份。这正是 OIDC 存在的全部意义。

**JWKS（JSON Web Key Set，JSON Web 密钥集）** —— Authorization Server 公开发布的一组公钥（本项目的 mock AS 在 `/jwks` 端点提供），任何持有 `id_token` 的人都可以据此获取匹配的公钥并验证签名。本项目把 JWKS 的获取和签名验证都委托给了 `coreos/go-oidc`，而不是自己手写实现。

**JWT（JSON Web Token）** —— 一段经过加密签名的 JSON 数据，任何拥有签发者公钥的人都可以验证是谁签发的、内容是否被篡改过。`id_token` 就是一个 JWT；access token *也可能*是 JWT，但 Client 绝不应该因此就以对待已验证 `id_token` 的方式去信任它的内容。

**Mix-up attack（混淆攻击）** —— 一种针对同时对接多个 Authorization Server 的 Client 的攻击：攻击者诱使 Client 把从 AS-A 拿到的授权码发送给 AS-B 的 token 端点（或者反过来），把 Client 信任的两个提供方之间的线路搞混。防御方法是在对授权码做任何操作之前，先按照 RFC 9207 检查回调中的 `iss`（issuer，签发者）参数。

**nonce（随机数）** —— Client 在每次登录尝试时生成的一个随机、不可猜测的值，会在最初的重定向中发送出去，之后应该能在经过验证的 `id_token` 里原样找回来。它唯一的作用就是阻止重放攻击：一个被截获的、来自*上一次*登录、本身完全有效的 `id_token`，携带的是*旧的* nonce，所以把它重放进一次新的流程里就会验证失败。

**OIDC（OpenID Connect）** —— 构建在 OAuth 2.0 之上的一层薄薄的身份层。OAuth 只负责授予访问权限，而 OIDC 通过 `id_token` 加上了一个可验证的"你是谁"的答案。本项目最核心的一课，就是不要把这两者混为一谈。

**OAuth 2.0** —— **委托授权（delegated authorization）**的标准：让一个应用在不接触你密码的情况下，获得对你资源的有限、可撤销的访问权限。它本身不对身份做任何保证——那是 OIDC 补上的部分。

**PKCE（Proof Key for Code Exchange，RFC 7636，读作 "pixy"）** —— 一种防御手段，把授权码交换过程和一个只有发起该流程的 Client 才知道的密钥绑定在一起，这样即便授权码被盗，单独拿到手也没用。**S256** 是必须使用的哈希方法（`code_challenge = BASE64URL(SHA256(code_verifier))`）；RFC 中的 `plain` 方法（challenge 等于未经哈希的 verifier）是一种会让整个防护失效的降级方案，本项目的 `internal/pkce` 甚至都没有把它作为一个可选项暴露出来。

**redirect_uri（重定向 URI）** —— Authorization Server 把用户浏览器连同授权码一起送回去的 Client 网址。它之所以安全攸关，是因为授权码正是落在这里；攻击者如果能把这个回调重定向到别处，就能窃取授权码。本项目在 `internal/redirect` 里实现了一个精确匹配的白名单——README 里也如实标注了：该白名单已经实现并有单元测试，但*尚未接入*到 flow engine 中。

**refresh token（刷新令牌）** —— 一种生命周期更长的令牌，用来在不需要用户重新走一遍登录流程的情况下换取一个新的 access token。本项目在刷新时采用的是下面的**令牌轮换（token rotation）**机制，而不是无限期地重复使用同一个 refresh token。

**Relying party（依赖方）** —— OIDC 语境下对 Client 的专门称呼，强调它在*身份*层面扮演的角色：它"依赖"Authorization Server 的 `id_token` 来知道用户是谁，而不是自己去认证用户。

**Resource Owner（资源所有者）** —— 拥有受保护数据、并且能够授权访问这些数据的那个人。用酒店做类比，就是住客。通常是"你"——但也不总是：Client Credentials 授权模式里根本没有 Resource Owner，这也正是它没有 `id_token` 的原因。

**Resource Server（资源服务器）** —— 持有受保护数据、接受令牌并对外提供资源的服务器。用酒店做类比，它是房门锁：它检查门卡，但不会再去核实拿门卡的人到底是谁——这正是为什么被盗的 access token 会很危险。

**scope（授权范围）** —— Client 在最初的重定向中发送给 Authorization Server 的一组具体权限请求（例如 `openid email`）。这正是 OAuth 实现*有限*访问、而不是像共享密码那样"全有或全无"访问的方式。

**state（状态值）** —— Client 在重定向之前生成的一个不可猜测的随机值，会在流程第一步中发送出去，并在回调返回时核对是否精确匹配。它的作用是阻止针对回调的 CSRF 攻击：如果没有它，攻击者就能诱使你的浏览器在*你的* Client 会话里，完成*他们自己*的登录流程。

**Token rotation（令牌轮换）** —— 每次使用 refresh token 时，Authorization Server 都会签发一个*新的* refresh token，旧的那个随即作废——绝不重复使用。本项目的 mock AS 和 `internal/oauth.Refresh` 就是这样实现的，所以一个已经被用过一次、现在已经过期的 refresh token，如果之后被重放，会被拒绝。

---
[« 03-architecture](./03-architecture.md) · [index](../README.md) · —
