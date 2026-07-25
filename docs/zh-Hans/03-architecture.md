<!-- nav -->
[English](../en/03-architecture.md) · **简体中文** · [繁體中文](../zh-Hant/03-architecture.md)
[« 02-footguns](./02-footguns.md) · [index](../README.md) · [next: glossary »](./glossary.md)

# 第 3 章 —— 架构：代码是怎么拼起来的

第 1 章和第 2 章回答了 OAuth/OIDC *是什么*、每一道防护 *为什么* 存在。这一章要回答一个不同的问题：**如果你第一次冷启动打开这个仓库，该怎么摸清方向？代码为什么要按现在这个方式切分？**

简短版本是：这个项目是一个单纯的 OAuth/OIDC **Client**（依赖方，relying party），每一个和安全相关的决策都被拆到了自己的小包（package）里，目的是让这个决策容易 *找到*、容易 *单独测试*，也很难被 *不小心* 弄错。一个只能靠翻遍散落在一个 500 行函数里的三个文件才能看见的 footgun（自伤式设计陷阱），迟早会踩上；而一个住在 `internal/pkce` 里、自带测试文件的 footgun，是你可以推理清楚的。

如果这一章你只记一句话：**流程引擎（`internal/oauth`）是指挥，其余每个 `internal/*` 包都是它指挥的一件乐器，而真正危险的加密运算被有意交给了一个有人维护的库。**

---

## 1. 客户端（relying party）结构

这里的一切都是一个 *客户端*。没有产品服务器，没有用户数据库，没有 Web 框架 —— 只有正确驱动一次 authorization-code + PKCE 流程（以及一个机器对机器流程）、并安全处理回调结果的代码。正是这个狭窄的聚焦，让整个目录结构小到能装进脑子里。

下面是完整的目录树，附上每一块一句话的职责：

```
cmd/oauthclient/         入口点 —— 把所有部件接在一起，跑 demo
internal/
  oauth/                 流程引擎（Start / Finish / Refresh）—— 指挥
  state/                 不可猜测的随机值 + 常数时间比较
  pkce/                  只支持 S256 的 PKCE 对（没有 'plain'——降级路径根本不可达）
  oidcverify/            go-oidc 不做、需要调用方自己做的检查（nonce、callback iss）
  tokenstore/            token 落盘：原子写入的 0600 文件，拒绝不安全的权限
  clientcreds/           机器对机器授权 —— 有意地不返回 id_token
  provider/              为真实 provider（如 Google）预置的 Flow 配置，凭据取自环境变量
  redirect/              精确匹配的 redirect_uri 白名单（见 §4 —— 尚未接入）
  mockidp/               一个真正会签名的 OIDC provider，只用于 demo + 封闭式测试
```

### `cmd/oauthclient` —— 入口点与装配

`main.go` 是唯一一个把所有部件组装在一起的地方，读它是理解整个运行时结构最快的方式。它有两种模式，由一个 flag 选择：

- `-mode authcode`（默认）跑完整的浏览器流程：启动进程内的 mock provider，针对它构建一个 `coreos/go-oidc` verifier，在一个**随机**端口（`127.0.0.1:0`）上开一个本地 callback 服务器，打开浏览器跳到 authorization URL，等待重定向回调，然后调用流程引擎并保存 token。
- `-mode m2m` 针对同一个 mock provider（配置为 confidential client）跑 Client Credentials 授权 —— 没有浏览器，没有用户，也没有 `id_token`。

`main.go` 里有两个细节值得留意，因为它们反映的是这个项目的价值取向,而不是随手写出来的偶然结果：

1. **打印时会遮蔽敏感信息。** 一个很小的 `mask()` 辅助函数把 `access-abc…xyz` 变成 `abc…xyz`，这样 demo 就能一步步讲解整个流程，而不会有真实 token 完整地留在你的终端滚动记录或屏幕录像里。
2. **callback 处理器是非阻塞的。** 一次意外的第二次回调（一次刷新、一次双击）绝不能卡死 handler 的 goroutine，所以它用 `select { case ch <- …: default: }` 发送后就继续往下走。

不过，真正和安全相关的一切，都活在 `main.go` *之下*的 `internal/` 里。入口点只负责装配，本身不对任何安全问题做决定。

### `internal/oauth` —— 流程引擎（指挥）

这是整个项目的核心。`flow.go` 定义了三个类型，对应一次流程的完整生命周期：

- **`Flow`** —— 一个客户端的*静态*配置：`ClientID`、`ClientSecret`、`AuthURL`、`TokenURL`、`RedirectURI`、`Scopes`，以及预期的 `Issuer`。构建一次，反复复用。
- **`Request`** —— *某一次流程*的状态，必须在跳出去、再跳回来之间存活下来：为*这一次*登录尝试生成的 `State`、`Nonce`、PKCE `Verifier`，还有要把用户送去的 `AuthCodeURL`。这正是 `state` 和 `nonce` 这两道防护所依赖的"记住我发出去了什么，好核对回来的东西"那部分状态。
- **`Result`** —— 一次完整流程的结果：token 加上已验证的 `Subject`。

引擎对外暴露三个方法，按顺序读它们，*就是*在重读第 1 章讲的那个流程：

- **`Start()`** 向 `internal/state` 要一份新鲜的 `state` 和 `nonce`，向 `internal/pkce` 要一对 S256 pair，然后用 `x/oauth2` 把这三样都嵌进去,拼出 authorization URL。
- **`Finish()`** 按一个刻意安排的顺序跑检查：先在授权出错时直接拒绝，比较 `state`（常数时间比较），检查回调的 `iss`,*然后*才用授权码去换 token（同时带上 PKCE verifier），*然后*通过 go-oidc 验证 `id_token` 签名，*最后*才检查 `nonce`。这个顺序不是随便排的：不需要网络请求的、廉价的"请求绑定"检查排在 token 交换之前;而 nonce 检查只在签名被证明为真之后才跑——去检查一个未经验证的 token 上的某个 claim,本身就是没有意义的。
- **`Refresh()`** 用一个 refresh token 换新的 access token，并且**采用 provider 返回的任何被轮换过的 refresh token** —— 调用方在这个类型的文档注释里被明确告知：要保存新的、丢弃旧的，因为复用一个已被轮换掉的 token,正是 provider 用来侦测被盗用的信号。

流程引擎本身并不*实现*每一道具体防护，它只是*编排*它们。它调用的每一个检查,都只是一行代码,委托给下面某个专注的包去做。

### 单一职责的防护包

下面这些包个个都刻意做得很小。小到整个接口能装进一屏,小到它的测试文件能把通过路径 *和* 每一条拒绝路径都覆盖到。

- **`internal/state`** —— 为 `state` 和 `nonce` 生成携带 256 位熵的加密安全随机字符串（32 字节、base64url 编码），并提供 `ConstantTimeEqual` —— 一个基于 `crypto/subtle` 实现的、抗时序攻击的比较函数。流程引擎里的 `state` 检查、以及 `oidcverify` 里的 `nonce`/`iss` 检查,都走这同一个比较函数,所以"时序安全"这个性质只在一个地方保证,而不是在每个调用点各自实现(然后各自实现错)。
- **`internal/pkce`** —— 用官方的 `x/oauth2` 辅助函数生成**只支持 S256** 的 verifier/challenge 对。它的 API 里*有意地*完全没有 `plain` 这个选项;第 2 章讲的那个降级 footgun 不是靠"防御"挡住的,而是被做成了**结构上不可达**——你没法向这个包要那个不安全的变体,因为它压根不存在。
- **`internal/oidcverify`** —— JWT 库留给*你*自己做的那两项检查:`CheckNonce`(已验证的 `id_token` 里的 `nonce` claim,是否和我为这次请求生成的那个一致?)和 `CheckIssuer`(回调里的 `iss` 参数,是否和我一开始指定的 issuer 一致——这是 RFC 9207 的 mix-up 防护?)。两者都**拒绝空值**:缺失的 nonce 或缺失的 `iss` 意味着这项保护*不存在*,这被当作失败处理,而不是放行。
- **`internal/tokenstore`** —— token 落盘的处理。`Save` 先把内容写到同一目录下的一个临时文件(创建时就是 `0600`),再显式地 `chmod` 一次以规避 umask 带来的意外,最后 `rename` 到位——这样即便之前存在一个权限更松的文件,最终结果也**原子性地**是 `0600`,而且一次崩溃永远不会留下一个写到一半的 token 文件。`Load` 会直接拒绝读取权限比 `0600` 更松的 token 文件(fail-closed——见 §3)。
- **`internal/clientcreds`** —— 机器对机器的 Client Credentials 授权。设计本身*就是*这一课要讲的道理:它的 `Result` 类型**没有 `Subject` 字段,也没有 `IDToken` 字段**。因为这个授权类型里根本没有用户,所以也就没有任何东西会被误当成一次登录。第 1 章讲的"authorization(授权)vs. authentication(认证)"这条界线,在这里是靠*类型签名*来强制的,而不是靠一句"请小心"的注释。
- **`internal/provider`** —— 为真实 provider(Google 的稳定端点被硬编码在里面)构建一个开箱即用的 `oauth.Flow`。凭据**只从环境变量**读取,缺任何一个都会返回错误,而不是拼出一个半吊子的、配置不全的 flow(fail-closed——见 §3)。
- **`internal/redirect`** —— 一个**精确匹配**的 `redirect_uri` 白名单(前缀匹配、子串匹配都是可绕过的,所以这里刻意不提供)。它已经完整实现并有单元测试,但老实说**还没有接入流程引擎**——见 §4。

### `internal/mockidp` —— 让整套东西自成一体的 provider

`mockidp` 不属于客户端的一部分;它扮演的是**Authorization Server**,好让整个项目能够在零外部依赖的情况下运行和测试。它是一个真正意义上正确的最小化 provider:它会生成一个进程级别的 RS256 密钥,签发真实的 `id_token` JWT,并且同时发布一份 discovery 文档 *和* 一个 JWKS 端点,好让*真正的* `coreos/go-oidc` verifier 能取到它的公钥,并按照对付 Google 时一模一样的方式去校验 token。它还会在 token 端点强制执行 PKCE,并对 refresh token 做轮换,所以那些对抗性测试有一个真实的对手可以去攻打。它在整体架构里的角色在 §3 有更详细的说明。

---

## 2. 哪些是手写的,哪些是委托出去的

整个项目里最重要的一条架构决策是**决定什么*不*要自己写**。一个安全相关的客户端,里面充满了你绝不该自己动手写的代码,同时也充满了只有*你*才能写的代码——因为它依赖你这个应用特有的上下文。把这条线划对,就是"一个安全的客户端"和"一个隐蔽出错的客户端"之间的区别。

这个项目遵循的规则是:

> 把加密运算、以及标准化的、不依赖上下文的验证工作,委托给一个有人维护的库。只手写那些库*没办法*替你做的、依赖只有你的客户端才掌握的状态的"请求绑定"检查。

### 委托给 `coreos/go-oidc`(以及 `x/oauth2`)的部分

- **`id_token` 签名验证**—— 拉取 provider 的 JWKS、匹配 key ID、校验 RSA/EC 签名。这是手撸加密代码最容易送命的地方:那些细微的错误(接受 `alg: none`、把签名密钥和验证密钥搞混、处理密钥轮换时出岔子)都是无声且致命的。
- **标准 claim 校验**—— `id_token` 本身携带的 `aud`、`iss`、`exp`。在流程引擎里这就是一次 `verifier.Verify(ctx, rawID)` 调用;任何一种失败都会返回一个 error,流程随之中止。
- **授权码交换、PKCE 编码、以及刷新机制**—— `golang.org/x/oauth2` 负责构建 authorization URL、执行 `/token` 交换、编码 S256 的 PKCE 参数、驱动刷新 token 的 `TokenSource`。`clientcreds` 同样用了这个库自带的 `clientcredentials` 辅助函数来跑 M2M 授权。

把这些工作委托出去不是偷懒——恰恰是更安全的选择。一个有人维护的库会持续拿到安全补丁;你 fork 出来的那份加密代码不会。

### 这个仓库里手写的部分

下面这些是库*没办法*替你做的检查,因为它们要拿回来的东西,和只有你的客户端自己才生成的、针对*这一次*具体登录的状态做比对:

- **`nonce` 绑定**(`oidcverify.CheckNonce`)—— go-oidc 会确认 token 是真实且未过期的,但只有*你*知道你在*这一次*请求里放进去的是哪个 nonce。把已验证的 token 和你自己这次请求绑定起来,是调用方自己的活。
- **回调 `iss` 检查**(`oidcverify.CheckIssuer`,对应 RFC 9207)—— 一道 mix-up 防护,拿重定向回来的 issuer 和你一开始指定的那个做比对。同样地,只有你的客户端知道自己原本打算对话的是哪个 AS。
- **`state` / CSRF 防护**(`state` 包 + 流程引擎里的比较)—— 在跳转之前生成,在回调时检查。纯粹是客户端一侧的状态。
- **PKCE 强制只用 S256**(`pkce`)—— 库本身*可以*编码 `plain` 这个选项;而"绝不提供它"这个安全决策,才是手写的那部分。
- **token 落盘**(`tokenstore`)—— token 怎么持久化、存在哪里,完全是客户端自己的责任;没有哪个 OAuth 库会替你做这件事。

```mermaid
flowchart TD
  cmd["cmd/oauthclient<br/>入口点 · 装配 · demo"]

  subgraph engine["internal/oauth — 流程引擎(指挥)"]
    oauth["Start / Finish / Refresh"]
  end

  subgraph handwritten["手写的防护"]
    state["internal/state<br/>随机值 + 常数时间比较"]
    pkce["internal/pkce<br/>只支持 S256 的 pair"]
    oidcverify["internal/oidcverify<br/>nonce + callback iss"]
    tokenstore["internal/tokenstore<br/>原子写入的 0600 文件"]
    redirect["internal/redirect<br/>精确匹配白名单"]
  end

  subgraph delegated["委托给有人维护的库"]
    gooidc["coreos/go-oidc<br/>JWT 签名 · aud · iss · exp · JWKS"]
    xoauth["golang.org/x/oauth2<br/>授权码交换 · PKCE 编码 · 刷新"]
  end

  clientcreds["internal/clientcreds<br/>M2M 授权 — 没有 id_token"]
  provider["internal/provider<br/>真实 provider 配置 · 环境变量凭据"]
  mockidp["internal/mockidp<br/>demo + 封闭式测试用 provider"]

  cmd --> oauth
  cmd --> clientcreds
  cmd --> tokenstore
  cmd -->|构建 verifier| gooidc
  cmd -. 仅用于 demo / 测试 .-> mockidp
  provider -->|构建 Flow| oauth

  oauth --> state
  oauth --> pkce
  oauth --> oidcverify
  oauth --> xoauth
  oauth -->|验证 id_token| gooidc
  oidcverify --> state
  clientcreds --> xoauth

  redirect -. 尚未接入,见 §4 .-> oauth
```

从 `redirect` 到引擎那条虚线,画得很诚实:这个白名单确实存在、也有测试,但引擎目前还没有调用它(§4)。

---

## 3. 设计决策

有两个决策塑造了整个系统的行为方式,值得单独说清楚,因为它们在一个真实的代码库里很容易被搞错。

### mock provider 让测试保持封闭

`internal/mockidp` 存在的意义在于:**让自动化测试套件完全不碰网络。** 一个依赖 `accounts.google.com` 的测试是缓慢的、不稳定的、需要在 CI 里配置密钥,而且会在"别人的服务出了点问题"的那天跟着挂掉——更糟的是,一次绿色的测试结果,反映的更多是 Google 那天服务是否稳定,而不是你自己代码写得对不对。

巧妙的地方在于,这个 mock 不是一个只会返回固定字符串的桩(stub)。它是一个*真正*会签名的 provider:它会铸造一个 RSA 密钥、签发真实的 JWT、并对外提供一个 JWKS 端点。这意味着端到端测试驱动的是**真正的** `coreos/go-oidc` verifier——和对付 Google 时跑的完全是同一份代码——走的是完全相同的签名与 claim 校验路径。对抗性测试可以借助 mock 暴露出来的 `SignIDToken` 去*伪造* token(错误的 audience、重放的 nonce、错误的 issuer),然后断言客户端会拒绝每一个。你因此得到了"对着一个真实 provider 测试"那种可信度,却没有它带来的脆弱性。唯一*没有*被自动化测试覆盖的,是真实的 Google 端点本身——这是刻意为之的,§4 会诚实地说明这一点。

### 处处 fail-closed(失败即拒绝)

当某个必需的东西缺失,或者看起来不对劲时,代码会**大声地失败,而不是带着一个降级的、不安全的状态勉强往下走。** 几个具体的例子:

- **凭据缺失。** 如果 `GOOGLE_OAUTH_CLIENT_ID` 或 `GOOGLE_OAUTH_CLIENT_SECRET` 没设置,`provider.Google` 会返回一个 error,而不是拼出一个半吊子的 flow 去发起一次未经身份验证的请求。
- **请求绑定所需的值缺失。** `oidcverify.CheckNonce` 和 `CheckIssuer` 会直接拒绝*空*值:一个缺失的 `nonce` 或 `iss` 意味着这项保护根本不存在,这是一次失败,而不是一次放行。
- **不安全的 token 文件。** `tokenstore.Load` 会拒绝读取权限比 `0600` 更松的 token 文件,而不是读了一个全世界都能读的密钥文件、然后祈祷不会出事。
- **任何一次验证失败都会中止整个流程。** 错误的签名、错误的 audience、过期的 token、不匹配的 state、失效的 refresh token,每一种都会让流程引擎返回一个 error——不存在"先凑合继续走"这条路径。

对安全相关的代码来说,fail-closed 才是正确的默认选择:"用户看到一个错误、重试一次"这种失败模式,远远好过"用户在毫不知情的情况下,以错误的身份被静默登录了"。

---

## 4. 路线图与诚实的局限性

这一节刻意写得直白。这个项目的整个前提,就是让 footgun *可见*,如果假装一个只做了一半的防护已经完整,那就违背了初衷。有三件事,和第一眼看到时可能会做出的假设不一样:

- **redirect 白名单还没有接入流程引擎。**
  `internal/redirect` 实现了一个精确匹配的白名单,并且有单元测试,但 `internal/oauth` **没有**调用它。目前 demo 用的是一个固定的 loopback redirect,实际的强制校验依赖的是*provider* 那一侧注册的 redirect_uri 匹配。把这个白名单接入引擎,是一个已知的、被记录在案的局限——`flow.go` 里的代码注释明确写了这一点,§2 那张图里的虚线也反映了这一点。看 README 防护表里"open redirect(开放重定向)"那一行时,请带着这个提醒去看。

- **token 落盘是一个 `0600` 文件,不是操作系统的密钥链(keychain)。** `internal/tokenstore` 把基于文件的这部分做得很仔细——原子写入、显式 `0600`、拒绝读取权限更松的文件——但一个 `0600` 文件终究还是磁盘上的一份明文密钥。生产代码应该使用操作系统自带的密钥链(macOS Keychain、Windows Credential Manager、Linux Secret Service)。密钥链后端是**计划中**的功能;目前这个存储方案,是为了让 demo 保持自成一体、跨平台可运行而做出的一个刻意的、写在文档里的权衡,这个包自己的文档注释里就是这么写的。

- **对接真实 Google 的部分,是一条写在文档里、需要手动走一遍的路径,不是一个自动化测试。** `internal/provider` 确实完整接好了 Google,README 也一步步带你跑一遍针对它的流程,但自动化测试套件**从不联系 Google**——这正是让测试保持封闭(§3)的关键。这条对接真实 provider 的路径,是靠人手动跑一遍来验证的。一个由环境变量开关控制的、可选启用的集成测试,是一个可能的后续方向,但目前它还没有跑在 CI 里。

以上这些都不会削弱这个项目*实际*展示出来的东西;它们是一个 MVP 诚实的边界——这个 MVP 的优先级,是把核心的"请求绑定"与"验证"相关的 footgun,做得具体、可测试。清楚地知道"完成的工作到哪里为止",本身就是读懂安全相关代码的一部分。

---

## 你现在的位置

现在你已经拿到了完整的地图:`cmd/oauthclient` 负责装配各个部件;`internal/oauth` 指挥整个流程;每个 `internal/*` 包恰好只负责一个决策,所以能被单独找到、单独测试;真正危险的加密运算被有意委托给 `coreos/go-oidc` 和 `x/oauth2`;只有客户端自己才能做的"请求绑定"检查是手写的;mock provider 让每一次测试都保持封闭;整个系统处处 fail-closed;还有三处局限被诚实地标注出来,而不是被文字掩盖过去。

从这里出发,[术语表](./glossary.md)可以用来快速查任何一个术语,而第 [1](./01-concepts.md) 章和第 [2](./02-footguns.md) 章,现在也值得重读一遍——你已经能看清每个概念具体活在代码的哪个位置了。

---

<!-- nav -->
[English](../en/03-architecture.md) · **简体中文** · [繁體中文](../zh-Hant/03-architecture.md)
[« 02-footguns](./02-footguns.md) · [index](../README.md) · [next: glossary »](./glossary.md)
