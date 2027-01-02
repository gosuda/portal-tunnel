<p align="center">
  <img src="./logo.png" alt="" width="150" />
</p>
<h1 align="center">Portal</h1>
<p align="center">
  <strong>Your localhost. Anywhere.</strong><br/>
  Open-source tunnels for HTTP, TCP, and UDP. Use a public relay or run your own.<br/>
  No signup, API key, or port forwarding required.
</p>
<p align="center">
  <a href="https://github.com/gosuda/portal-tunnel/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/gosuda/portal-tunnel/actions/workflows/ci.yml/badge.svg" /></a>
  <a href="https://github.com/gosuda/portal-tunnel/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/gosuda/portal-tunnel" /></a>
  <a href="./LICENSE"><img alt="MIT license" src="https://img.shields.io/github/license/gosuda/portal-tunnel" /></a>
  <a href="https://github.com/anderspitman/awesome-tunneling"><img alt="Listed on awesome-tunneling" src="https://img.shields.io/badge/awesome--tunneling-listed-blue" /></a>
</p>
<p align="center">
  <a href="#quick-start">Quick start</a> · <a href="#examples">Examples</a> · <a href="#run-your-own-relay">Self-hosting</a> · <a href="https://gosuda.github.io/portal-tunnel/">Docs</a> · <a href="./README.zh-CN.md">简体中文</a>
</p>

```sh
portal http 3000 --name myapp
```

<p align="center"><code>localhost:3000</code> → <code>https://myapp.relay.example.com</code></p>

## Quick start

Install the CLI for your platform, or [download a binary](https://github.com/gosuda/portal-tunnel/releases/latest).

**macOS / Linux**

```sh
curl -fsSL https://github.com/gosuda/portal-tunnel/releases/latest/download/install.sh | bash
```

**Windows (PowerShell)**

```powershell
irm https://github.com/gosuda/portal-tunnel/releases/latest/download/install.ps1 | iex
```

**The tunnel is public by default.** For a private app, [restrict who can sign in](https://gosuda.github.io/portal-tunnel/siwe-authentication) before opening the tunnel.

Start your app on port 3000. In a new terminal, run the command for your CLI version:

| Version | Command |
| --- | --- |
| v2.9.2 and later | `portal http 3000` |
| [v2.9.1](https://github.com/gosuda/portal-tunnel/tree/v2.9.1#quick-start) | `portal expose 3000` |

Open the **short URL** from your terminal on your phone or send it to a teammate. Press **Ctrl+C** to stop the tunnel.

The examples below use v2.9.2. Check your version with `portal version` or [build from source](./cmd/portal-tunnel/README.md#building-from-source).

## Examples

| What you want to do | Run |
| --- | --- |
| Preview a static build without a web server | `portal http --serve ./dist` |
| Inspect incoming webhooks locally | `portal http 8080 --inspect` |
| Require an Ethereum wallet sign-in | `portal http 3000 --auth siwe` |
| Serve native gRPC from an h2c backend on a [Local TLS URL](https://gosuda.github.io/portal-tunnel/security-model#local-tls-service-namespace) | `portal http 50051 --tls-auto` |
| Share a Minecraft Java server | `portal tcp 25565` |
| Share a UDP game server | `portal udp 19132` |

For [TCP and UDP](https://gosuda.github.io/portal-tunnel/tcp-udp-tunneling), share the relay host and assigned port. Your application supplies its own authentication and encryption.

## Why Portal?

- **Keep your identity on your machine.** Portal signs registrations locally. Keep `identity.json` private and out of source control. A new HTTP tunnel gets a random name by default. Repeat `--name myapp` to request the same name on future runs. A short name is not reserved while you're offline.
- **Choose who runs the relay.** Start with the [public registry](./registry.json), pin a relay you trust, or connect to several. If one goes down, the others can still serve the app through their own URLs.
- **Keep HTTP routing local.** The tunnel handles TLS, path matching, and access rules for live HTTPS traffic. You can change your local services without reconfiguring the relay.

## How it works

Serve a frontend on port 5173 and an API on port 3001 under one HTTPS URL:

```sh
portal http --route /api=3001 --route /=5173
```

![The browser connects over HTTPS. The relay forwards ciphertext to Portal on your machine, where the tunnel routes / to port 5173 and /api to port 3001.](./docs/http-routing.svg)

Portal opens an **outbound** connection to the relay. When a visitor connects, the relay reads the hostname and forwards the encrypted stream over that connection. Portal completes TLS locally and strips the matching route prefix, so `/api/users` reaches `http://127.0.0.1:3001/users`.

## Use a coding assistant

Install the [Portal Tunnel plugin](./plugins/portal-tunnel/README.md) for Codex, Claude Code, or Cursor, or install just the publishing skill:

```sh
npx skills add gosuda/portal-tunnel --skill portal-expose
```

> Expose the app on port 3000 with Portal. Open the public URL and check that it shows the same page as localhost.

For long-running services, [Portal Agent](https://gosuda.github.io/portal-tunnel/portal-agent) manages multiple tunnels independently of your coding assistant. Once you've created an agent config, run `portal agent run --config config.toml`.

## Run your own relay

You need a public server and a domain you control. Follow the [self-hosting guide](https://gosuda.github.io/portal-tunnel/self-hosting) to set up DNS, certificates, and Docker. For a team relay, start with `APPROVAL_MODE=manual` so you can approve publishers before they use your IP address and bandwidth.

Point your tunnel **only** at that relay by replacing the example domain and disabling public discovery:

```sh
portal http 3000 --relays https://relay.example.com --discovery=false
```

See the [deployment guide](https://gosuda.github.io/portal-tunnel/deployment) or the [Portal Relay plugin](./plugins/portal-relay/README.md). To offer a public relay, submit a pull request adding its URL to `registry.json`.

## Advanced features

- **Overlay routing.** `portal http 3000 --overlay` prefers an [IVNP](https://github.com/gosuda/IVNP) path between the tunnel and relay. Use `--overlay-require` to prevent fallback to a direct connection to the relay.
- **Direct Connect.** `portal http 3000 --direct` adds a separate path for [portal connect](https://gosuda.github.io/portal-tunnel/cli-reference#portal-connect) clients. Ordinary browsers still use the HTTPS relay.
- **Paid routes.** [x402 payments](https://gosuda.github.io/portal-tunnel/concepts#in-flow-x402-payments) let you charge per route using Sui USDC, Casper wCSPR, or Nano XNO.

## Comparison

What you need to share your first local web app, using each project's documented quick start:

| Tool | Public endpoint | Setup |
| --- | --- | --- |
| [Portal](#quick-start) | Public or self-hosted relay | Run the CLI. It creates a local identity; no account needed. |
| [ngrok](https://ngrok.com/docs/getting-started/) | ngrok | Configure the agent with an authtoken from the dashboard. |
| [Cloudflare Quick Tunnels](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/) | Temporary `trycloudflare.com` URL | Run `cloudflared` without an account or domain. |
| [frp](https://github.com/fatedier/frp#accessing-internal-web-services-with-custom-domains-in-lan) | Your `frps` server | Configure `frps`, `frpc`, and DNS for the HTTP hostname. |

## Security and trust

For uncached HTTPS, the forwarding relay sees the hostname but does not receive session keys. With **Keyless TLS**, the relay holds the certificate key and could impersonate the endpoint. `--ban-mitm` blocks a relay when a self-probe detects interception, but probes sample connections rather than checking every visitor.

[Local TLS](https://gosuda.github.io/portal-tunnel/security-model#local-tls-service-namespace) gives your service an identity-bound URL with a tunnel-held certificate key. That URL never uses relay caching. Opting into `--serve --cache` on a short URL lets the relay store files and terminate browser TLS.

Read the [security model](https://gosuda.github.io/portal-tunnel/security-model) and [Keyless TLS design](https://gosuda.github.io/portal-tunnel/keyless-tls) before choosing a relay for sensitive services.

## Documentation

[Getting started](https://gosuda.github.io/portal-tunnel/getting-started) · [CLI reference](https://gosuda.github.io/portal-tunnel/cli-reference) · [Feature inventory](https://gosuda.github.io/portal-tunnel/features) · [Configuration](https://gosuda.github.io/portal-tunnel/configuration) · [SDK API](https://gosuda.github.io/portal-tunnel/api-reference/sdk) · [Architecture](./docs/maintainer/architecture.md)

## Contributing and license

See the [contribution guide](./CONTRIBUTING.md). Both the tunnel client and relay are [MIT licensed](./LICENSE).

[![Built with Depot](https://depot.dev/badges/built-with-depot.svg)](https://depot.dev?utm_source=gosuda)
