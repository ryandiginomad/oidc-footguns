<!-- nav -->
[English](../en/00-overview.md) · **简体中文** · [繁體中文](../zh-Hant/00-overview.md)
上一章：— · [index](../README.md) · [下一章：01-concepts »](./01-concepts.md)

# 第 0 章：先把它跑起来

OAuth 很难用读的学会。消息在四个角色之间来回传，其中有一半躲在你根本看不到的浏览器重导向里，而真正会出事的那些错误，一行错误消息都不会给你。所以先别读，在自己的机器上看一次：

```bash
go run ./cmd/oauthclient
```

前置作业就这些，没了。不用开账号，不用去哪个云端控制台申请 client ID，不用把 redirect URI 登记给谁，也没有设置要调。身分提供者就装在这个 repo 里（`internal/mockidp`），跟 client 跑在同一个进程。它每次启动都生一把新的 RSA 密钥来签 token，也照真 provider 的做法把 JWKS 公开出来，所以你接下来看到的验证，是拿真签章做的真验证。

那几秒钟里，这个指令做了这些事。它先把 provider 起起来，在一个随机的 loopback port 上开好 callback 监听，把 flow 需要的值都生出来，然后把你的浏览器送去 provider 的 `/authorize`。provider 收到就直接导回来，所以你唯一会看到的那个分页，内容是叫你把它关掉。接着 client 拿 authorization code 去换 token，验证换回来的 `id_token`，再把结果写进磁盘。每一步都边跑边印，秘密只留头四码跟末四码：

```text
→ mock OIDC provider at http://127.0.0.1:53178
→ generated state=kZ9x…4Qw2 nonce=7fTb…u1Kd pkce_verifier=Mn3p…zR7a (S256)
→ opening browser to authorize…
→ callback received: code=code…9bQ1 state=kZ9x…4Qw2 iss=http://127.0.0.1:53178
→ flow OK. subject=user-123 access_token=acce…Xm2v
→ tokens saved 0600 to demo.tokens.json
```

六行。这就是一趟完整的 Authorization Code flow 加 PKCE，从头到尾对着一台真的（虽然是 mock 的）authorization server 跑完。最后那一行做的事比它印出来的多。`demo.tokens.json` 是用 `0600` 权限原子性写进去的，而写它的那个 package 拒绝**读取**任何权限比这更松的 token 文件。跑一次 demo，不会在你的工作目录留下一份全世界都读得到的秘密，也不会默默相信它在那里捡到的一份。

这跟安全还不是同一件事。`0600` 的文件终究是躺在磁盘上的明文秘密，`internal/tokenstore` 自己的 doc comment 就写了：正式环境该放进操作系统的 keychain，而那目前还在 roadmap 上。这个 repo 里凡是防御已经写好、但还没接进实际 flow 的，这份文件都会直说，不拿来充数。

如果你按过上千次「使用 Google 登录」，却从来没动手做过那颗按钮的另一端，这份指南就是写给你的。用 OAuth 自己的词汇讲，你刚刚跑起来的东西叫 **client**，也叫 relying party：想让用户登录、或代表用户行事的那个应用程序。它不是浏览器，也不是身分提供者。这里没有任何东西是要给你当套件 import 的。它就是一份完整、默认即正确的 Go client，小到可以一行一行读完，而这份文件存在的理由，是讲清楚每一行为什么在那里。

跑一次只会让你看到协定长什么形状，不会告诉你哪几行是承重的。挑一行来看。

`internal/oauth` 里某个地方，client 在重导向之前生了一个随机的 `state`，等 callback 回来时再拿它跟收到的值比对。把那个比对删掉。重跑一次 demo。它照样会动。浏览器打开，code 收到，session 开好，红字一个都没有。

现在看攻击者怎么用这件事。他拿自己的账号，对你的 app 发起一次货真价实的登录，一路走到手上握着一张有效的 authorization code，然后停住，不去兑换。他改成让你的浏览器去打你的 callback 网址，并且带着他那张 code。你随手逛到的任何一页里塞一个 `<img>` 标签，就足够办到。

你的 client 看到一个格式完好的 callback，把 code 换掉，发给你一个绑着他账号的 session。你现在的身分是他。从这一刻起，你存进去的每一组卡号、每一个文件、每一则私人笔记，都落在一个他登得进去、可以慢慢翻的地方。登录是成功的。难就难在这里。

挡住他的，就是你刚刚删掉的那个比对。那 256 bit 的乱数是为你这个浏览器的这趟 flow 生的，而且从来没离开过它，他猜不到；所以他伪造的 callback 带着错的 `state` 进来，`Flow.Finish` 在还没碰到那张 code 之前，就用 `state mismatch: possible CSRF` 把它挡掉。这个比对跑的是常数时间，他也没办法一个 byte 一个 byte 慢慢试出来。

第三拍，让上面那句话站得住的那一拍。`internal/oauth/attack_test.go` 里一条 happy path 都没有，正常路径由另一支端到端测试负责。这个文件存在的目的就是攻击。它发出一次真正的 authorization request，把回来的 `state` 覆写成 `"tampered-state"`，然后断言兑换会失败。同一个文件、同一个形状，还有 mix-up 的 issuer、伪造的签章、重放的 `nonce`、错的 audience、错的 PKCE verifier，一次一种，每一种都断言被拒绝。

三拍是这样：你八成会写出来的那一版、打得穿它的那个攻击，还有一支拿同一个攻击去打出货版代码、并要求它拒绝的测试。

```mermaid
flowchart LR
  A["天真版<br/>（省略检查）"] -->|"攻击者输入"| B["攻击成功<br/>（只展示，不出货）"]
  C["修好的版本<br/>（本 repo 的代码）"] -->|"同样的攻击者输入"| D["attack_test.go 断言：<br/>REJECTED"]
```

少掉那个 `state` 检查所留下的洞，在这个 repo 里有个名字。**footgun** 指的是协定客客气气把枪递到你手上的那些地方：代码读起来很合理，编得过，跑起来不出错，你想得到要写的测试它全部通过，然后它就是不安全。OAuth 和 OIDC 这种地方多到不寻常，因为规格把太多检查留给调用端自己做，而漏掉一个，在有人真的动手之前不会让你付出任何代价。第 2 章会走过九个，每一个都配上天真版代码、修法，以及测试。

demo 还有第二个模式。`go run ./cmd/oauthclient -mode m2m` 对着同一台 mock provider 跑 Client Credentials grant，这回的身分设成一个握有 secret 的 confidential client。浏览器不会开。也不会有 `id_token` 回来，因为那整场交换里从头到尾没有用户出现，回传的 type 上根本没有字段让你读出一个 subject。这里不给你身分为什么是防御而不是缺漏，第 2 章会讲。

上面这些都默认那套词汇已经是你的了。`state`、PKCE、`nonce`、`id_token` 这些字，如果你只是眼熟，从来没有被迫替其中任何一个辩护过，那就往前一章开始读。第 1 章把每个零件从它当初要修的那个麻烦里长出来，开场是一张完全真实、正确签发、签章也对的 access token，而它完全没告诉你持有它的人是谁。第 3 章和词汇表排在这两章后面，接线细节和名词解释，你想查的时候再去。

**→ [第 1 章：OAuth 2.0 与 OIDC，从问题长出来的观念](./01-concepts.md)**

---

<!-- nav -->
[English](../en/00-overview.md) · **简体中文** · [繁體中文](../zh-Hant/00-overview.md)
上一章：— · [index](../README.md) · [下一章：01-concepts »](./01-concepts.md)
