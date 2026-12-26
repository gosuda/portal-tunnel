---
title: Feature Inventory
description: Canonical inventory of supported Portal product capabilities, interface support, trust boundaries, and reference guides.
---

# Feature Inventory

Each capability lists its supported interfaces (**CLI**, **Agent**, **SDK**, **Relay**, **Browser**, **Plugins**), its trust boundaries and key constraints, and links directly to its authoritative guide or reference. How well each one is proven and how fast it is stands on the [feature scoreboard](https://github.com/gosuda/portal-tunnel/blob/main/docs/maintainer/scoreboard.md).

---

## Capability Matrix

| Area | Capability | Interfaces | Boundaries & Constraints | Canonical Guide |
| :--- | :--- | :--- | :--- | :--- |
| **Exposure** | Public HTTPS localhost tunnel | CLI, Agent, SDK, Relay | Uncached stream path terminates TLS locally; relay routes by SNI | [Getting Started](/getting-started) |
| **Exposure** | Browser (WASM) tunnel | Browser, Relay | A Go WebAssembly page serves its own HTTP handler; not a bridge to a local port or file | [SDK Reference: Browser/WASM](/api-reference/sdk#browser-wasm-sdk-runtime) |
| **HTTP** | Multi-upstream routed HTTP | CLI, Agent, SDK | Managed locally in tunnel process; cannot mix with `--tcp` or `--udp` | [Concepts: Routed HTTP](/concepts#routed-http-mode) |
| **HTTP** | Local traffic inspector | CLI, Agent | Opt-in loopback UI for recent requests and replay; bodies need a separate opt-in; excludes TCP, UDP, and relay cache | [CLI Reference: Traffic Inspector](/cli-reference#local-http-traffic-inspector) |
| **Static** | Local static serving | CLI, Agent, SDK | Serves local files/SPA fallback; path traversal (`..`) refused, and a symlink pointing outside the root answers `404` | [CLI Reference: Static Site](/cli-reference#serve-a-static-site) |
| **Cache** | Opt-in relay static cache | CLI, SDK, Relay | Explicitly trusts selected relays with files and browser TLS; uncached on origin | [Security Model: Static Cache](/security-model#opt-in-static-cache) |
| **Transport** | Dedicated raw TCP | CLI, Agent, SDK, Relay | Requires relay port allocation; no TLS added by Portal | [TCP/UDP Tunneling](/tcp-udp-tunneling#dedicated-raw-tcp) |
| **Transport** | UDP relay | CLI, Agent, SDK, Relay | Carried over QUIC DATAGRAM backhaul; requires relay UDP support | [TCP/UDP Tunneling](/tcp-udp-tunneling#udp-relay) |
| **Transport** | IPv6-only and dual-stack connectivity | CLI, Agent, SDK, Relay | Managed A/AAAA publication and connection fallback; clients need a reachable relay family and matching firewall/container routing | [IPv4 and IPv6](/configuration#ipv4-and-ipv6) |
| **Transport** | Direct Connect | CLI, Agent, Relay | Opt-in IVNP path beside the HTTPS relay path; visitors use `portal connect`; the relay only publishes the signed statement; cannot be combined with `--cache` | [CLI Reference: `portal connect`](/cli-reference#portal-connect) |
| **Relays** | Public relay discovery | CLI, Agent, SDK, Relay | Expands via registry & peer announcements; bounded by active limits | [Concepts: Relay Selection](/concepts#multi-relay-selection) |
| **Relays** | Explicit and self-hosted relays | CLI, Agent, SDK, Relay | Always maintained independently of discovery pool; no call-home | [Self-Hosting](/self-hosting) |
| **Relays** | Public service directory | Relay | Browses public services on known relays; locations and readiness are relay reports, not proof | [API Reference: Service Locations](/api-reference#public-service-locations) |
| **Reliability** | Multi-relay failover | CLI, Agent, SDK | Simultaneous reverse backhauls survive single-relay failure | [Concepts: Relay Selection](/concepts#multi-relay-selection) |
| **Reliability** | HTTP replicas | CLI, Agent, SDK, Relay | Clients with one identity share a URL; excludes TCP/UDP ports, relay cache, overlay, email or SAML sign-in, and Nano payments | [SDK Reference: HTTP Replicas](/api-reference/sdk#http-replicas) |
| **Reliability** | Relay restart recovery | CLI, Agent, SDK, Relay | A tunnel registers again after its relay restarts, with the same URL unless another tunnel took the name; requests fail meanwhile | [Self-Hosting: Registration Capacity](/self-hosting#discovery-and-registration-capacity) |
| **Overlay** | IVNP-backed overlay networking | CLI, Agent, SDK, Relay | Portal selects endpoints; IVNP owns the network path | [Concepts: Overlay Networking](/concepts#ivnp-backed-overlay-networking) |
| **TLS** | Endpoint tenant TLS | CLI, Agent, SDK | TLS terminates in tunnel process; a forwarding relay sees only ciphertext, and `--cache` lets the relay terminate TLS | [Security Model: Tenant TLS](/security-model#tenant-tls) |
| **TLS** | Keyless certificate signing | CLI, Agent, SDK, Relay | Relay signs transcripts via `/v1/sign`; no private keys shared | [Security Model: Keyless Signing](/security-model#keyless-signing) |
| **TLS** | Local TLS service namespace | CLI, Agent, native SDK, Relay | Exact service/address hostname, tunnel-held key, automatic CSR or manual material; never relay cached | [Local TLS](/cli-reference#tunnel-owned-local-tls) |
| **HTTP** | Canonical HTTP/2 | CLI, Agent, native SDK HTTP handler | Local TLS h2 frontend with HTTP/1.1 backend translation; friendly paths retain h1 | [Security Model: Local TLS](/security-model#local-tls-service-namespace) |
| **Security** | CT/CAA observations | CLI, Agent, native SDK | Opt-in warning-only monitoring and public evidence; independent of TLS readiness | [Certificate Monitoring](/keyless-tls#certificate-monitoring) |
| **Security** | MITM self-probe | CLI, Agent, SDK | Compares exported TLS keying material; detects termination | [Security Model: MITM Probe](/security-model#mitm-self-probe) |
| **Identity** | Local secp256k1 identity | CLI, Agent, SDK | Persisted in `identity.json`; cryptographic lease proof without accounts | [Wallet & ENS: Identities](/wallet-and-ens#identity-surfaces) |
| **Auth** | Application authentication | CLI, Agent | Credential links, SIWE wallet login, OpenID Connect, SAML 2.0, or email links; allowlist and optional verified identity headers | [Application Access Authentication](/siwe-authentication) |
| **Payments** | x402 Sui payments | CLI, Agent | Gasless Sui USDC per-route pricing; in-browser wallet settlement | [Concepts: Payments](/concepts#in-flow-x402-payments) |
| **Payments** | x402 Casper payments | CLI, Agent | wCSPR CEP-18 token payments settled through Casper facilitators | [Configuration: x402 Networks](/configuration#x402-payment-networks) |
| **Payments** | x402 Nano payments | CLI, Agent | XNO send blocks confirmed on independent Nano RPC nodes; one use per block hash | [Configuration: x402 Networks](/configuration#x402-payment-networks) |
| **Operations** | Portal Agent | CLI, Agent | Multi-tunnel daemon from `config.toml`; service runner & TUI dashboard | [Portal Agent Guide](/portal-agent) |
| **Operations** | Scriptable CLI lifecycle | CLI | JSON relay events on output; an owning application can end the tunnel by closing its stdin | [CLI Reference: Relay Lifecycle](/cli-reference#machine-readable-relay-lifecycle) |
| **Operations** | Relay DNS | Relay | Embedded authoritative DNS that signs its answers, or a managed provider | [Configuration: Embedded DNS](/configuration#embedded-dns) |
| **Operations** | Relay certificates | Relay | ACME issuance and renewal for the relay domain | [Configuration: TLS](/configuration#tls) |
| **Automation** | AI coding assistant plugins | Plugins | `portal-expose` and `portal-connect` skills for Codex, Claude, Cursor | [Agent Plugin Guide](https://github.com/gosuda/portal-tunnel/blob/main/plugins/portal-tunnel/README.md) |
| **Naming** | Custom hostnames | CLI, Agent, Relay | One DNS label per service on the relay domain; if another identity holds the name, a plain HTTP tunnel is refused, and a Local TLS, TCP, or UDP tunnel runs without it | [CLI Reference: Identity Names](/cli-reference#identity-names) |
| **Naming** | ENS names | CLI, Agent, Relay | Opt-in; the relay publishes DNSSEC-signed `ENS1` records for its domain and the hostnames of its tunnels | [Wallet & ENS: ENS Import](/wallet-and-ens#ens-gasless-dns-import) |
| **Policy** | Lease approval | Relay | `manual` mode routes nothing before the operator approves the publisher key | [Self-Hosting: Private Relay](/self-hosting#private-relay) |
| **Policy** | Publisher access rules | Relay | Deny or ban a publisher identity in either approval mode | [Admin API: Lease Policy](/api-reference/admin#lease-policy) |
| **Policy** | Tunnel source networks | Relay | `TUNNEL_SOURCE_CIDRS` accepts tunnels only from named networks; visitors are not affected | [Self-Hosting: Your Networks](/self-hosting#accept-tunnels-only-from-your-networks) |
| **Policy** | Identity bandwidth limits | Relay | Default and per-identity stream budget; excludes UDP datagrams and cache responses | [Self-Hosting: Bandwidth](/self-hosting#identity-bandwidth-limits) |
| **Policy** | Registration budget | Relay | Per-source and relay-wide units for challenges, registrations, and discovery announces; refusals answer `429` | [Configuration: Pre-auth Admission](/configuration#pre-auth-admission) |
| **Policy** | Connection limits | Relay | Per-source and relay-wide bounds on pending connections, and on the share of a tunnel and of the relay that one visitor address holds | [Configuration: Relay Environment](/configuration#relay-server-environment-variables) |
