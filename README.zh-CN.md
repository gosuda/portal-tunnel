<p align="center">
  <img src="./logo.png" alt="" width="150" />
</p>
<h1 align="center">Portal</h1>
<p align="center">
  <strong>随时随地访问你的 localhost。</strong><br/>
  支持 HTTP、TCP 和 UDP 的开源隧道。可以使用公共中继，也可以自建中继。<br/>
  无需注册、申请 API 密钥或设置端口转发。
</p>
<p align="center">
  <a href="https://github.com/gosuda/portal-tunnel/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/gosuda/portal-tunnel/actions/workflows/ci.yml/badge.svg" /></a>
  <a href="https://github.com/gosuda/portal-tunnel/releases/latest"><img alt="最新版本" src="https://img.shields.io/github/v/release/gosuda/portal-tunnel" /></a>
  <a href="./LICENSE"><img alt="MIT 许可证" src="https://img.shields.io/github/license/gosuda/portal-tunnel" /></a>
  <a href="https://github.com/anderspitman/awesome-tunneling"><img alt="已收录于 awesome-tunneling" src="https://img.shields.io/badge/awesome--tunneling-listed-blue" /></a>
</p>
<p align="center">
  <a href="#快速上手">快速上手</a> · <a href="#常用示例">常用示例</a> · <a href="#自建中继">自建中继</a> · <a href="https://gosuda.github.io/portal-tunnel/">文档</a> · <a href="./README.md">English</a>
</p>

```sh
portal http 3000 --name myapp
```

<p align="center"><code>localhost:3000</code> → <code>https://myapp.relay.example.com</code></p>

## 快速上手

按操作系统选择安装命令，也可以[直接下载可执行文件](https://github.com/gosuda/portal-tunnel/releases/latest)。

**macOS / Linux**

```sh
curl -fsSL https://github.com/gosuda/portal-tunnel/releases/latest/download/install.sh | bash
```

**Windows (PowerShell)**

```powershell
irm https://github.com/gosuda/portal-tunnel/releases/latest/download/install.ps1 | iex
```

**隧道默认对外公开。** 如果应用仅供特定人员使用，请在开启隧道前[限制允许登录的用户](https://gosuda.github.io/portal-tunnel/siwe-authentication)。

在本地 3000 端口启动应用，然后打开一个新终端，运行与 CLI 版本对应的命令：

| 版本 | 命令 |
| --- | --- |
| v2.9.2 及以上 | `portal http 3000` |
| [v2.9.1](https://github.com/gosuda/portal-tunnel/tree/v2.9.1#quick-start) | `portal expose 3000` |

在手机上打开终端输出的 **short URL**，或者把它发给同事。按 **Ctrl+C** 即可停止隧道。

下文示例使用 v2.9.2。运行 `portal version` 查看版本，也可以[从源码构建](./cmd/portal-tunnel/README.md#building-from-source)。

## 常用示例

| 使用场景 | 命令 |
| --- | --- |
| 预览静态网站，无需另启 Web 服务器 | `portal http --serve ./dist` |
| 在本地查看收到的 Webhook 请求 | `portal http 8080 --inspect` |
| 要求访客使用以太坊钱包登录 | `portal http 3000 --auth siwe` |
| 通过 [Local TLS 网址](https://gosuda.github.io/portal-tunnel/security-model#local-tls-service-namespace) 将原生 gRPC 请求转发到 h2c 服务器 | `portal http 50051 --tls-auto` |
| 分享 Minecraft Java 版服务器 | `portal tcp 25565` |
| 分享 UDP 游戏服务器 | `portal udp 19132` |

使用 [TCP 或 UDP](https://gosuda.github.io/portal-tunnel/tcp-udp-tunneling) 时，请分享中继主机名和分配到的端口。身份验证和加密由应用自行负责。

## 为什么选择 Portal？

- **身份由你保管。** Portal 在本机为注册请求签名。请妥善保管 `identity.json`，不要将它提交到代码仓库。新建 HTTP 隧道时默认随机生成名称。每次运行时指定 `--name myapp` 可以申请同一个名称，但离线期间不保留该名称。
- **自由选择中继。** 你可以从[公共中继列表](./registry.json)开始，指定信任的中继，也可以同时连接多个中继。如果一个中继离线，访客仍可通过其他中继各自的网址访问应用。
- **在本地处理 HTTP 路由。** 对于实时转发的 HTTPS 流量，本地隧道负责 TLS、路径匹配和访问控制。调整本地服务时无需修改中继配置。

## 工作原理

通过同一个 HTTPS 网址访问 5173 端口上的前端和 3001 端口上的 API：

```sh
portal http --route /api=3001 --route /=5173
```

![浏览器通过 HTTPS 连接中继。中继把密文转发到本机的 Portal，隧道将 / 转发到 5173 端口，将 /api 转发到 3001 端口。](./docs/http-routing.svg)

Portal **从本机主动连接**中继。访客发起请求时，中继读取主机名，通过已建立的连接转发加密数据。Portal 在本机完成 TLS 握手，转发请求时去掉匹配的路径前缀，因此 `/api/users` 会到达 `http://127.0.0.1:3001/users`。

## 使用 AI 编程助手

为 Codex、Claude Code 或 Cursor 安装 [Portal Tunnel 插件](./plugins/portal-tunnel/README.md)，也可以只安装用于发布服务的技能：

```sh
npx skills add gosuda/portal-tunnel --skill portal-expose
```

> 用 Portal 分享本机 3000 端口上的应用。打开公共网址，确认页面内容与本地一致。

对于需要长期运行的服务，[Portal Agent](https://gosuda.github.io/portal-tunnel/portal-agent) 可以独立于编程助手管理多条隧道。创建 Agent 配置文件后，运行 `portal agent run --config config.toml`。

## 自建中继

准备一台公网服务器和一个自己控制的域名，按照[自托管指南](https://gosuda.github.io/portal-tunnel/self-hosting)配置 DNS、证书和 Docker。建议团队中继先设置 `APPROVAL_MODE=manual`，审核通过后才允许发布者使用你的公网 IP 和带宽。

将示例域名换成自己的域名，并关闭公共中继发现，让隧道**只连接指定的中继**：

```sh
portal http 3000 --relays https://relay.example.com --discovery=false
```

参阅[部署指南](https://gosuda.github.io/portal-tunnel/deployment)或 [Portal Relay 插件](./plugins/portal-relay/README.md)。如需提供公共中继，欢迎提交 Pull Request 将中继网址添加到 `registry.json`。

## 高级功能

- **覆盖网络。** `portal http 3000 --overlay` 优先通过 IVNP 连接隧道和中继。若不允许回退到直连中继的方式，请使用 `--overlay-require`。
- **Direct Connect。** `portal http 3000 --direct` 为 [portal connect](https://gosuda.github.io/portal-tunnel/cli-reference#portal-connect) 客户端增加一条独立通道。普通浏览器仍通过 HTTPS 中继访问。
- **按路由收费。** [x402 支付](https://gosuda.github.io/portal-tunnel/concepts#in-flow-x402-payments)支持使用 Sui USDC、Casper wCSPR 或 Nano XNO 为不同路由设置价格。

## 方案对比

按照各项目的快速入门指南，首次分享本地 Web 应用时需要做哪些准备？

| 工具 | 公网入口 | 准备工作 |
| --- | --- | --- |
| [Portal](#快速上手) | 公共或自建中继 | 运行 CLI，自动在本机创建身份，无需账户。 |
| [ngrok](https://ngrok.com/docs/getting-started/) | ngrok | 使用控制台提供的 authtoken 配置客户端。 |
| [Cloudflare Quick Tunnels](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/) | 临时 `trycloudflare.com` 网址 | 运行 `cloudflared`，无需账户或域名。 |
| [frp](https://github.com/fatedier/frp#accessing-internal-web-services-with-custom-domains-in-lan) | 自建 `frps` 服务器 | 配置 `frps`、`frpc` 和 HTTP 域名的 DNS 解析。 |

## 安全与信任

对于未缓存的 HTTPS 流量，负责转发的中继能看到主机名，但不会收到会话密钥。使用 **Keyless TLS** 时，中继持有证书私钥，因此仍有能力冒充服务端。`--ban-mitm` 会在自探测发现拦截时封禁该中继，但自探测只是抽样检查，无法逐一验证所有访客连接。

[Local TLS](https://gosuda.github.io/portal-tunnel/security-model#local-tls-service-namespace) 提供绑定服务身份的网址，证书私钥由本地隧道保管。该网址永不使用中继缓存。为短网址启用 `--serve --cache` 则意味着允许中继存储文件并终止浏览器的 TLS 连接。

为敏感服务选择中继前，请阅读[安全模型](https://gosuda.github.io/portal-tunnel/security-model)和 [Keyless TLS 设计](https://gosuda.github.io/portal-tunnel/keyless-tls)。

## 文档

[快速入门](https://gosuda.github.io/portal-tunnel/getting-started) · [CLI 参考](https://gosuda.github.io/portal-tunnel/cli-reference) · [功能清单](https://gosuda.github.io/portal-tunnel/features) · [配置参考](https://gosuda.github.io/portal-tunnel/configuration) · [SDK API](https://gosuda.github.io/portal-tunnel/api-reference/sdk) · [架构](./docs/maintainer/architecture.md)

## 贡献与许可证

请参阅[贡献指南](./CONTRIBUTING.md)。隧道客户端和中继服务端均采用 [MIT 许可证](./LICENSE)。

[![Built with Depot](https://depot.dev/badges/built-with-depot.svg)](https://depot.dev?utm_source=gosuda)
