---
title: CLI Reference
description: Complete reference for Portal CLI commands, flags, and usage examples.
---

# CLI Reference

The `portal` CLI exposes local services through Portal relay servers. The relay
provides transport and routing, while explicit protocol subcommands (`portal http`,
`portal tcp`, and `portal udp`) select the tunnel runtime mode.

## Install

### macOS / Linux

```bash
curl -fsSL https://github.com/gosuda/portal-tunnel/releases/latest/download/install.sh | bash
```

### Windows PowerShell

```powershell
$ProgressPreference = 'SilentlyContinue';
irm https://github.com/gosuda/portal-tunnel/releases/latest/download/install.ps1 | iex;
```

### Verified relay mirrors

The release installer adds `portal` to your `PATH`. Its embedded release tag
selects the matching binary and SHA-256 sidecar from the publisher. Select the
relay for a tunnel afterwards with `portal expose 3000 --relays <relay-url>`.

To install both files from a mirror running `v2.10.0` or later, obtain
`install_from_relay.py` from that Portal release or a trusted checkout and
choose the release tag mirrored by the relay. Run this with Python 3.8 or later
(on Windows use `py -3`).

```sh
python3 install_from_relay.py --version <release-tag> https://relay.example.com
```

The launcher reads the exact tag from the `gosuda/portal-tunnel` GitHub Releases
API. It checks the filename, byte count and SHA-256 digest of the platform
installer and the native executable before running either. It passes the verified
local binary to the installer. A relay serving different bytes, including a
locally rebuilt binary or a customized script, fails verification.

For a private publisher or a disconnected machine, provision the launcher and
release metadata through a trusted channel. The release JSON contains
`tag_name` and an `assets` array with a `name`, byte `size` and
`sha256:<hex>` `digest` for each file. Use the same option with a relay URL or
a local directory containing the release assets under their published names.

```sh
python3 install_from_relay.py --version <release-tag> --metadata /trusted/release.json /media/portal
```

**Relays on `v2.9.1` and older.** Releases through `v2.9.1` do not ship
`install_from_relay.py`, and relays on `v2.9.1` and older insert relay-specific
defaults into `/api/install.sh` and `/api/install.ps1`, so the launcher rejects
their scripts. To mirror just the binary from a `v2.9.1` or older relay, use
the publisher's `v2.10.0` or later platform installer and pin it to the old tag.
For example, on Linux amd64, run the publisher's `install.sh` from a private
directory with these settings. A binary from a different build is rejected.

```sh
tag=v2.9.1
installer_tag=v2.10.0
release="https://github.com/gosuda/portal-tunnel/releases/download/$tag"
installer_release="https://github.com/gosuda/portal-tunnel/releases/download/$installer_tag"
curl -fsSL "$installer_release/install.sh" -o install.sh &&
  PORTAL_INSTALL_VERSION="$tag" \
  BIN_URL="https://relay.example.com/api/install/bin/linux-amd64?version=$tag" \
  CHECKSUM_URL="$release/portal-linux-amd64.sha256" sh ./install.sh
```

On Windows amd64 use the publisher's `v2.10.0` or later `install.ps1`, set
`$env:PORTAL_INSTALL_VERSION` to the tag, `$env:BIN_URL` to the relay's
`/api/install/bin/windows-amd64?version=<tag>`, and `$env:CHECKSUM_URL` to the
publisher's tagged `portal-windows-amd64.exe.sha256`.

Official `ghcr.io/gosuda/portal` container images for `v2.9.1` and older can
differ from the GitHub Release binaries, so verification rejects those
containers' embedded binaries with a checksum mismatch. Only an image built
from an immutable release tag can be verified. Do not use `:latest`: it is
rebuilt on every push to `main` while the version stays the same, so its
scripts and binaries can differ from the release. Verification passes when an
older relay redirects to GitHub Releases or serves binaries built from the
matching Git checkout, and matches official container relays starting in
`v2.10.0`.

For current native installers, `PORTAL_RELEASE_BASE_URL` selects an explicitly
trusted HTTPS publisher with the same `/download/<tag>/<asset>` layout.
`BASE_URL` and `BIN_URL` select the file source. `CHECKSUM_URL` accepts the
publisher's tagged sidecar or an independently provisioned local file URL ending
in `/<tag>/<asset>.sha256`.

## Command Overview

| Command | Purpose |
|---------|---------|
| `portal http` | Expose a local HTTP/WebSocket target, static site (`--serve`), or routed HTTP bundle (`--route`) |
| `portal tcp` | Allocate a dedicated raw TCP port on the relay and bridge it to a local TCP target |
| `portal udp` | Allocate a dedicated raw UDP port on the relay and bridge datagrams to a local UDP target |
| `portal connect` | Forward a local TCP and/or UDP port to an IVNP Direct Connect service |
| `portal auth issue` | Issue a Portal-native application access credential |
| `portal list` | Print relay URLs resolved for this invocation |
| `portal agent` | Run a durable local multi-tunnel agent |
| `portal update` | Replace the CLI with the latest release |
| `portal version` | Print the current version |

## `portal http`, `portal tcp`, and `portal udp`

Common workflows:

```bash
portal http 3000
portal http 3000 --auth siwe
portal http --serve ./dist
portal tcp localhost:25565
portal udp localhost:19132
```

Expose a local HTTP/WebSocket service with optional flags:

```bash
portal http [flags] <target>
```

Or run routed HTTP mode:

```bash
portal http [flags] --route "PATH=UPSTREAM [METHOD[,METHOD...]:PAYMENT_AMOUNT]" [...]
```

Or expose a dedicated raw TCP or UDP service:

```bash
portal tcp [flags] <port | host:port>
portal udp [flags] <port | host:port>
```

The payment suffix on `--route` is optional; omit it for free routes.

### Target Formats

| Format | Example | Resolves to |
|--------|---------|-------------|
| Bare port | `3000` | `http://127.0.0.1:3000` (`portal http`) or `127.0.0.1:3000` (`portal tcp`/`udp`) |
| Host and port | `localhost:8080` | `http://localhost:8080` (`portal http`) or `localhost:8080` (`portal tcp`/`udp`) |
| HTTP(S) URL (`portal http`) | `http://127.0.0.1:3000/api` | `http://127.0.0.1:3000/api` (preserves base path and query) |

A port is a number from 1 to 65535. A host without a port, such as `abc`,
resolves to port 80.

### Mode Selection

| Mode | Example | Notes |
|------|---------|-------|
| HTTP / WebSocket service | `portal http 3000` | Relay routes by SNI; tunnel terminates tenant TLS and runs the HTTP gateway |
| Static site | `portal http --serve ./dist` | Serves a directory or an HTML file with SPA fallback |
| Routed HTTP | `portal http --route /api=3001 --route /=5173` | Mounts multiple local HTTP services behind one public URL |
| Dedicated raw TCP | `portal tcp localhost:25565` | Relay allocates a public TCP port |
| Dedicated raw UDP | `portal udp localhost:19132` | Relay allocates a public UDP port |

### Flags

`portal http --help` (or `portal help http`) lists common flags first, then
advanced flags for metadata, provider settings, and operations. `portal tcp --help`
and `portal udp --help` register only shared relay, identity, Direct Connect,
liveness, and process-lifetime flags (`--overlay-require` is excluded on `portal udp`).

#### Common Flags

| Flag | Commands | Type | Default | Description |
|------|----------|------|---------|-------------|
| `--name` | `http`, `tcp`, `udp` | string | | Select this service under the signing identity and request its friendly alias; one normalized DNS label, at most 63 ASCII characters. Overrides a legacy saved name without rewriting the identity file |
| `--relays` | `http`, `tcp`, `udp` | string | registry | Additional relay API URLs, comma-separated |
| `--discovery` | `http`, `tcp`, `udp` | bool | `true` | Include registry relays, relay discovery expansion and public Direct Connect networks |
| `--overlay` | `http`, `tcp`, `udp` | bool | `false` | Prefer an [IVNP overlay path](/concepts#ivnp-backed-overlay-networking) for reverse streams when available; retains direct fallback and suppresses `ReportedIP` self-reporting; on `portal udp`, UDP uses the relay's QUIC backhaul |
| `--overlay-require` | `http`, `tcp` | bool | `false` | Require an IVNP overlay gateway and fail closed if unavailable; suppresses `ReportedIP` self-reporting (env: `OVERLAY_REQUIRE`); unavailable on `portal udp` because UDP backhauls connect directly to the relay |
| `--direct` | `http`, `tcp`, `udp` | bool | `false` | Enable the parallel IVNP Direct Connect listener alongside the untouched HTTPS/raw relay path and publish a signed `direct_statement` in lease metadata (env: `DIRECT_ENABLED`); cannot be combined with `--cache`; with `--discovery=false` and no `--relays`, the tunnel has no public relay endpoint |
| `--route` | `http` | string | | HTTP route mapping in `PATH=UPSTREAM [METHOD[,METHOD...]:PAYMENT_AMOUNT]` form; repeatable; route amounts require `--x402-pay-to` |
| `--serve` | `http` | string | | Serve a local directory or HTML file; unknown paths fall back to the entry HTML |
| `--replica` | `http` | bool | `false` | Join HTTP replicas sharing one service identity key and URL; requires a supporting relay; excludes relay cache, overlay, email/SAML authentication, and Nano payments; Keyless HTTP replicas need `--name` or a legacy saved name |
| `--auth` | `http` | string | | Protect HTTP application access with `siwe`, `credential`, `oidc`, `saml`, or `email`; cannot be combined with `--cache` |
| `--auth-allow` | `http` | string | | Principal allowed to sign in with `siwe` (Ethereum wallet) or `credential` (subject); repeat for multiple principals (empty allows any valid principal); `oidc` and `saml` also read it, as `--auth-email-list`; requires `--auth` |
| `--auth-email-list` | `http` | string | | Who may sign in with `oidc` or `saml` (verified email, `@example.com` domain, or `sub:<subject>`) or `email` (email or `@example.com` domain); repeat for multiple entries (at least one entry is required); requires `--auth` |
| `--auth-oidc-issuer` | `http` | string | | OIDC issuer URL for `--auth oidc` (env: `AUTH_OIDC_ISSUER`) |
| `--auth-oidc-client-id` | `http` | string | | OIDC client ID for `--auth oidc` (env: `AUTH_OIDC_CLIENT_ID`) |
| `--auth-oidc-client-secret` | `http` | string | | Optional OIDC client secret for `--auth oidc` (env: `AUTH_OIDC_CLIENT_SECRET`) |
| `--auth-saml-metadata-url` | `http` | string | | SAML identity provider metadata URL for `--auth saml` (env: `AUTH_SAML_METADATA_URL`) |
| `--auth-saml-metadata-file` | `http` | string | | SAML identity provider metadata file, instead of the URL, for `--auth saml` (env: `AUTH_SAML_METADATA_FILE`) |
| `--auth-saml-entity-id` | `http` | string | `https://<host>/_portal/auth/saml/metadata` | SAML service provider entity ID for `--auth saml` (env: `AUTH_SAML_ENTITY_ID`) |
| `--auth-saml-subject-attribute` | `http` | string | NameID | SAML attribute that names the visitor for `--auth saml`, such as `email` (env: `AUTH_SAML_SUBJECT_ATTRIBUTE`) |
| `--auth-smtp-addr` | `http` | string | | SMTP server `host:port` that sends the login links for `--auth email`; port 465 uses TLS from the start, any other port must offer STARTTLS, and only `localhost`, `127.0.0.1` or `::1` may use plaintext (env: `AUTH_SMTP_ADDR`) |
| `--auth-smtp-username` | `http` | string | | SMTP username for `--auth email`; set it together with the password, or leave both empty for a server that needs no login (env: `AUTH_SMTP_USERNAME`) |
| `--auth-smtp-password` | `http` | string | | SMTP password for `--auth email`, with spaces around it dropped; pass it by environment variable, because process lists show arguments (env: `AUTH_SMTP_PASSWORD`) |
| `--auth-smtp-from` | `http` | string | | The one sender address of every login link for `--auth email`, with an optional display name (env: `AUTH_SMTP_FROM`) |
| `--x402-pay-to` | `http` | string | | Payment recipient address for this tunnel |
| `--ban-mitm` | `http`, `tcp`, `udp` | bool | `false` | Ban relay when the MITM self-probe detects TLS termination |
| `--identity-path` | `http`, `tcp`, `udp` | string | `identity.json` | Identity JSON file path; created automatically when missing |

#### Advanced Flags

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--tls-auto` | bool | `false` | Obtain and renew exact canonical certificates through an approved relay; enables the Local TLS service namespace |
| `--tls-state-dir` | path | identity path plus `.tls` | Persistent automatic certificate/key storage; requires `--tls-auto`; must be explicit with `--identity-json` |
| `--tls-require-local` | bool | `false` | Require relay support for the Local TLS namespace. Requires automatic or manual Local TLS, which already refuse a relay without it. The tunnel does not wait for the canonical certificate |
| `--tls-cert` | path | | Manual certificate chain PEM; requires `--tls-key`; only the exact service canonical DNS SAN is allowed |
| `--tls-key` | path | | Matching manual private key PEM; requires `--tls-cert` |
| `--tls-monitor-state-dir` | path | disabled | Opt into evaluation-only, warning-only [certificate monitoring](/keyless-tls#certificate-monitoring); persist evidence and send hostname queries to independent DNS and CertSpotter |
| `--tls-monitor-baseline` | path | unconfigured | Operator-managed CAA/SPKI baseline JSON; requires `--tls-monitor-state-dir` |
| `--tls-monitor-dns-resolver` | IP:port | `1.1.1.1:53` when enabled | Resolver for monitoring; requires `--tls-monitor-state-dir`; bracket IPv6 addresses |
| `--max-active-relays` | int | `3` | Maximum auto-selected relays to keep connected; explicit relays are always included |
| `--identity-json` | string | | In-memory identity JSON; takes precedence over `--identity-path` without reading or writing that file |
| `--description` | string | | Service description metadata |
| `--tags` | string | | Service tags metadata, comma-separated |
| `--thumbnail` | string | | Service thumbnail URL metadata |
| `--owner` | string | | Service owner metadata |
| `--hide` | bool | `false` | Hide service from relay listing screens |
| `--auth-identity-headers` | bool | `false` | Send authenticated `X-Portal-User` and `X-Portal-Auth` headers to HTTP upstreams; requires `--auth` |
| `--auth-identity-proof` | string | | Secret sent as `X-Portal-Proof` with the identity headers so the upstream can verify they came from Portal; at least 16 visible ASCII characters; requires `--auth-identity-headers`; pass it by environment variable, not on the command line, because process lists show arguments (env: `AUTH_IDENTITY_PROOF`) |
| `--x402-testnet` | bool | `false` | Use Sui testnet when `--x402-network` is omitted |
| `--x402-network` | string | | Optional Sui, Casper, or Nano CAIP-2 network |
| `--x402-asset` | string | | wCSPR CEP-18 contract hash required by Casper |
| `--x402-endpoint` | string | | Optional Sui RPC, Casper facilitator, or Nano RPC endpoint; repeatable |
| `--x402-facilitator-token` | string | `CSPR_CLOUD_API_KEY` | Casper facilitator authorization token; prefer the environment variable so the secret is not exposed in the process arguments |
| `--x402-option` | string | | Network-specific option in `KEY=VALUE` form passed to the x402-facilitator paywall, such as `nano_claims_file=/var/lib/portal/claims.jsonl` or `nano_require_binding=true`; repeatable; an unsupported option is an error |
| `--strip-request-header` | string | | Client request header removed before proxied HTTP forwards it upstream (`portal http`); repeatable; case-insensitive; applies to HTTP and WebSocket upgrades; `Host` and `X-Forwarded-Proto` are rejected; the tunnel always replaces or removes `X-Forwarded-For`, `X-Forwarded-Host`, and `X-Forwarded-Prefix` itself; requires a positional HTTP target or `--route`; incompatible with `--serve` |
| `--cache` | bool | `false` | Opt in to relay storage and browser TLS termination for `--serve` (`portal http`) |
| `--cache-ttl` | duration | `0` | Requested offline cache lifetime (`portal http`); `0` uses relay policy; requires `--cache` |
| `--log-format` | string | `text` | Log output format; `json` sends application log records as one structured JSON record per line on stdout for machine integration; top-level command errors stay on stderr (see [Machine-Readable Relay Lifecycle](#machine-readable-relay-lifecycle)) |
| `--exit-on-stdin-eof` | bool | `false` | Bind the tunnel lifetime to a caller-owned stdin pipe or socket; closing its last writer requests normal shutdown |
| `--health-addr` | string | | Optional `host:port` for `GET /healthz`. Returns 200 while the process is live, even when waiting for relay approval. |
| `--inspect` | bool | `false` | Enable the local HTTP traffic inspector on an ephemeral `127.0.0.1` port (`portal http`); no body capture by default; excludes relay cache |
| `--inspect-bodies` | bool | `false` | Capture request/response body previews up to 8 KiB each; may expose secrets; requires `--inspect` |
| `--direct-relayed-only` | bool | `false` | Disable 0-hop direct and LAN shortcuts on Direct Connect; forces relayed IVNP hops (implies `--direct`, env: `DIRECT_RELAYED_ONLY`) |
| `--direct-lan` | bool | discovery setting | Enable 0-hop local LAN direct discovery for Direct Connect (ignored with `--direct-relayed-only`, env: `DIRECT_LAN`) |
| `--direct-listen` | string | | Optional IVNP transport bind address (`IP:port` or `:port`, not a host name) for Direct Connect (env: `DIRECT_LISTEN`) |
| `--direct-state-dir` | path | | Persistent state directory for Direct Connect IVNP identity and NetDB (env: `DIRECT_STATE_DIR`) |
| `--direct-participation` | string | `off` | Direct Connect IVNP transit participation: `off`, `light`, `warm`, or `contributor` (env: `DIRECT_PARTICIPATION`) |
| `--direct-mesh-config` | path | | Optional fail-closed dedicated IVNP mesh JSON file for Direct Connect (env: `DIRECT_MESH_CONFIG`) |

### Local HTTP traffic inspector

```bash
portal http 3000 --inspect
# The log's inspector_url points to http://127.0.0.1:<assigned-port>.

# Explicitly opt in to body previews when needed:
portal http 3000 --inspect --inspect-bodies
```

Open the logged `inspector_url` locally. The bundled UI refreshes every second
and shows the latest 100 completed requests: time, method, path/query, selected
headers, response status, duration, and optional body previews. Capture runs at
the local HTTP gateway after Portal's sign-in/payment gates; denied requests do
not reach this capture point. No relay protocol or TLS-decryption change is
needed. Inspection is independent of `--health-addr` and disabled by default.

Captures stay in memory and disappear when the tunnel stops or restarts. Header
values are retained only for `Accept`, `Accept-Encoding`, `Accept-Language`,
`Content-Type`, `Content-Length`, `Content-Encoding`, `User-Agent`, and
`X-Request-ID`, and the tunnel's trusted `X-Forwarded-Proto`. Other values,
including authorization, cookies, API keys, webhook signatures, and Portal
identity proofs, are redacted and omitted from replay.
Header storage is bounded to 8 KiB per side, at most 32 names and 16 values per
name; request URI storage is limited to
4 KiB. Credential-like query names are redacted and make that request ineligible
for replay. Paths and other query values may still contain private data.

Body capture requires a separate opt-in because payloads can contain secrets;
Portal does not sanitize body content. Each preview retains at most 8 KiB,
without buffering the entire request or response. Binary/compressed previews
are not decoded. Incomplete, uncaptured, or oversized request bodies cannot be
replayed. At most 16 transactions are captured concurrently; when busy, normal
traffic continues without capture. Streaming responses continue to flush, SSE
body previews are skipped, and upgrades/CONNECT, SSE and native gRPC calls cannot
be replayed. Long-lived transactions appear only after they finish.

Select a transaction and choose **Replay to local upstream**, then confirm.
Replay uses the saved method, path/query, eligible headers and complete captured
body through the same configured router, without returning through the public
relay or sign-in/payment gates. The API accepts no target URL or request edits,
does not follow upstream redirects, permits one replay at a time, and bounds it
to 10 seconds. The result appears as a new transaction linked to its original.
**Replay can repeat non-idempotent actions**, such as purchases, messages, and
data changes. Webhook signature/timestamp checks may reject it: redacted headers
are omitted and signed payloads/timestamps are not regenerated.

The UI/API binds only IPv4 loopback and rejects foreign Host/Origin requests;
replay additionally requires the exact local Origin and an explicit action
header. It is a local developer tool, not a multi-user access boundary against
other processes on the machine. Do not expose its listener as a tunnel target,
reverse-proxy it, or publish captures containing private data.

### IVNP-backed overlay networking

```bash
portal http 3000 --overlay
# Fail closed if no overlay gateway is available:
portal http 3000 --overlay-require
```

This asks the relay to prefer an available overlay gateway for reverse streams.
Portal selects and authorizes the endpoints; IVNP owns the gateway-to-ingress
path. Direct reverse transport remains the default and fallback for `--overlay`,
while `--overlay-require` fails closed and suppresses `ReportedIP` reporting.
With `--discovery=false`, a tunnel that has served over the overlay waits for it
to return after an outage instead of exiting.
See [the overlay networking concepts](/concepts#ivnp-backed-overlay-networking)
for why endpoint policy and network routing are separate, and
[the architecture](/architecture#ivnp-backed-overlay-networking) for the protocol.

## `portal connect`

`portal connect` opens an inbound IVNP listener by default and may request
router port mappings for hole punching. This does not enable transit or
floodfill service, even on a dedicated mesh. To relay other peers' traffic,
explicitly select `light`, `warm`, or `contributor` participation.

`--participation=client` and relayed-only connections (including a service's
signed restriction) run outbound-only without opening an inbound listener or
mapping ports. Outbound-only connections reject transit participation and
`--lan`, except that relayed-only connections ignore `--lan`.

For private Direct Connect, set `--discovery=false` on `portal http`, `tcp`, or `udp` and
`--default-relays=false` on `connect`. Each side independently excludes public
IVNP and I2P, including when connecting by URL or signed statement. Configure
an exclusive mesh (`--direct-mesh-config` / `--mesh-config`) or explicitly
enable LAN (`--direct-lan` / `--lan`). Without either, Direct Connect fails
instead of joining a public network. A nonexclusive mesh or public I2P fallback
is rejected. This does not hide the service from an explicitly selected relay
or change how that relay routes its own traffic.

Forward a local TCP and/or UDP port directly to a service exposed with
`--direct`:

```bash
portal connect https://my-app.gosunuts.xyz --listen 127.0.0.1:8080
portal connect https://game.gosunuts.xyz --udp --listen 127.0.0.1:19132
portal connect https://game.gosunuts.xyz --listen 127.0.0.1:25565 --udp-listen 127.0.0.1:19132
portal connect my-app:0x1234...abcd --listen 127.0.0.1:8080
portal connect portal-direct-v1.... --listen 127.0.0.1:8080
portal connect <destination>.b32.i2p --listen 127.0.0.1:25565
```

A service published with `--hide` cannot be found by URL, name, or address. Use
the `direct_statement` or `direct_destination` from the publisher's log instead.
A logged statement expires after 24 hours. The destination stays valid while that
tunnel runs.

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--listen` | string | `127.0.0.1:0` | Local listen address (TCP by default, or UDP with `--udp`) |
| `--udp` | bool | `false` | Forward UDP datagrams over Direct Connect UDP on `--listen` instead of TCP |
| `--udp-listen` | string | | Optional local UDP listen address in parallel with TCP `--listen` (cannot be combined with `--udp`) |
| `--relays` | string | | Additional Portal relay API URLs (comma-separated) for resolving Portal identities; ignored for a short URL target without `--expected-address` |
| `--default-relays` | bool | `true` | Include default Portal bootstrap relays for identity lookups and allow public Direct Connect networks for all targets |
| `--expected-address` | string | | Pin expected Portal `0x...` service identity address and verify against the signed `direct_statement` |
| `--relayed-only` | bool | `false` | Disable 0-hop direct and LAN shortcuts; use relayed IVNP hops only (env: `DIRECT_RELAYED_ONLY`) |
| `--lan` | bool | `false` | Enable 0-hop local LAN direct discovery (ignored with `--relayed-only`, env: `DIRECT_LAN`) |
| `--ivnp-listen` | string | | Optional IVNP transport bind address (`IP:port` or `:port`, not a host name; env: `DIRECT_LISTEN`) |
| `--state-dir` | path | | Optional persistent IVNP state directory (env: `DIRECT_STATE_DIR`) |
| `--participation` | string | `off` | IVNP participation: `client` (outbound only), `off` (no transit), `light`, `warm`, or `contributor` (env: `DIRECT_PARTICIPATION`). Applies to public IVNP, LAN and dedicated meshes. |
| `--hops` | int | `1` | IVNP hops per direction (`1..3`) |
| `--i2p-fallback` | bool | `false` | Enable public I2P (`netId=2`) as a non-contributing staggered fallback network |
| `--mesh-config` | path | | Optional dedicated IVNP mesh JSON configuration file (env: `DIRECT_MESH_CONFIG`) |
| `--log-format` | string | `text` | Log output format: `text` or `json` |

### Identity Names

The identity file supplies the reusable signing key. An explicit `--name`
selects a service without rewriting that file, including when the file already
exists or the key comes from `--identity-json`. New identity files store no
service name. When the option is omitted, a legacy file's saved name remains
the compatibility default; otherwise Keyless HTTP chooses a random service
name, while Local TLS and raw TCP/UDP remain unnamed. Use distinct
explicit names to serve independent targets under one signing key.

For example, repeat `--name blog` when restarting a service with a newly created
identity file:

```bash
portal http 3000 --identity-path ./identity.json --name blog
# On later runs, keep --name blog to select the same service.
portal http 3000 --identity-path ./identity.json --name blog
```

Omitting `--name` on a later Keyless HTTP run chooses a new random service name
because the new file stores only the key identity. This changes the URL even
though the signing key is unchanged.

| Endpoint | Hostname | TLS and cache policy |
|---|---|---|
| Friendly alias, if granted | `<name>.<relay-root>` | Live Keyless; explicit opt-in relay static cache |
| Default Keyless HTTP name | `<word>-<word>-<16 base32>.<relay-root>` | Ordinary friendly alias; name drawn at random per run |
| Local TLS canonical | `<service>.<40-lowercase-hex-address>.<relay-root>` | Exact tunnel-owned certificate; never relay cached |

Local TLS uses reserved `default` for an unnamed service. A canonical URL does
not depend on receiving an alias. Old one-label canonical URLs are removed;
there are no redirects. Without a service name or Local TLS flags, HTTP exposure
chooses an ordinary service name such as `sunny-otter-k7m2q6rt3vx5z4ab`, without
a tenant certificate order. The SDK generates an 80-bit random suffix once per
run and keeps the name across reconnects and listener recreation. Before first
readiness, a hostname conflict chooses a fresh name for all relays, up to four
draws; with `--direct` the name is drawn once, and a conflict fails that relay. After first readiness the name is fixed for the rest of the run, and a
conflict fails only that relay, even while other relays are offline. The name holds
no address and its shape can also be chosen explicitly. Use `--name` for a URL
that survives restarts. Unnamed Keyless HTTP replicas are rejected; replicas
must supply the same name and signing identity. Clients requiring
the removed URLs must upgrade; alias-capable older clients retain live aliases.

### Tunnel-owned Local TLS

```bash
portal http 3000 --name blog --identity-path identity.json \
  --tls-auto --tls-require-local
```

Automatic issuance needs a relay with tenant issuance enabled and, for public
CA orders, explicit approval for this service plus shared durable issuance
budget state. See [relay configuration](/configuration#public-tenant-issuance-admission).
Registration on a relay without Local TLS namespace support fails. A relay's
friendly alias can become ready while canonical issuance is pending, with or
without `--tls-require-local`. The new canonical hostname itself never falls back
to Keyless.

Certificate/key bundles persist per hostname in `--tls-state-dir`, defaulting
to the identity file path plus `.tls`. With `--identity-json`, supply this
directory explicitly. Renewals reuse the stored leaf key. Issuance failure
keeps a still-valid certificate; expiry withdraws canonical readiness and
rejects new canonical TLS handshakes. Friendly endpoints stay separate.

For manual material, replace `--tls-auto` with `--tls-cert chain.pem --tls-key
key.pem`. Files must form a currently valid pair with exactly the assigned
canonical hostname as the only DNS SAN, without wildcard or sibling identities.
Pin the intended relay with `--relays <url> --discovery=false`. Files reload
during lease certificate checks, at most hourly after a successful check;
restart for immediate reload. Invalid replacements retain the previous usable
pair. Manual mode does not obtain or automatically renew certificates.

Moving to a new canonical is an explicit origin migration: update links,
callbacks, allowed origins, cookies, and browser storage as appropriate.
There is no automatic redirect. Legacy canonical URLs have been removed without redirects. Local key ownership does not remove
the relay's DNS issuance authority or give ordinary browser JavaScript native
exporter verification; see the [security model](/security-model#local-tls-service-namespace).

### Constraints

- Automatic and manual Local TLS cannot be combined, and neither can be used
  with raw TCP or UDP in the CLI/agent HTTP path.
- `--tls-state-dir` requires `--tls-auto`. `--tls-require-local` requires
  `--tls-auto` or a complete manual certificate/key pair; manual mode already
  rejects legacy-only relays.
- Certificate monitoring requires `--tls-monitor-state-dir`; its baseline and
  resolver options alone are invalid. Monitoring cannot be used with raw TCP,
  relay static cache, or browser/WASM exposures.
- On `portal http`, choose one of `<target>`, `--serve`, or `--route`.
- `--cache` requires `--serve` and cannot be combined with `--ban-mitm`.
- `--cache-ttl` requires `--cache`; a nonzero value must be between `1s` and
  `8760h` and is clamped by the relay.
- `--strip-request-header` requires a positional HTTP target or `--route`; it applies to
  every proxied HTTP upstream, including WebSocket upgrades. `Host` and
  `X-Forwarded-Proto` are rejected. The tunnel always sets `X-Forwarded-For` and
  `X-Forwarded-Host` for the upstream, and `X-Forwarded-Prefix` on a route with a
  prefix, so a visitor's copy of these never arrives, listed or not. Any other
  header can be removed, including one such as `X-Forwarded-Custom`. Static sites
  do not proxy request headers, so `--serve` cannot be combined with this option.
- `portal tcp` and `portal udp` require matching transport support on the relay.
- Route payment amounts are part of `--route` and require a tunnel-owned
  `--x402-pay-to`.
- Tunnel paid routes use Sui mainnet by default. Casper requires an explicit
  `--x402-network casper:...` and `--x402-asset`; it uses the hosted facilitator
  by default or the first `--x402-endpoint` override. The default CSPR.cloud
  facilitator also requires `CSPR_CLOUD_API_KEY`. Nano requires
  `--x402-network nano:mainnet` and a `nano_` pay-to address; repeat
  `--x402-endpoint` for at least two RPC nodes or omit it for the public
  defaults. `--x402-option nano_claims_file=PATH` keeps spent blocks spent
  across restarts, and `--x402-option nano_require_binding=true` requires a
  payer signature.

### Application-Owned Tunnel Lifetime

Applications launching Portal as a subprocess can own its lifetime through a
stdin pipe:

```bash
portal http --route /=7317 --identity-path ./portal-identity.json \
  --exit-on-stdin-eof --log-format json
```

Create the child with piped stdin and keep its writer open while the tunnel is
desired. Pipes and Unix sockets are accepted, including the socketpair that
Node.js `child_process` uses for `stdio: 'pipe'`. Portal drains and ignores bytes; stdin is not a command protocol. A
terminal, regular file, or null device is rejected when this flag is enabled.
Without the flag, stdin does not control the tunnel's lifetime.

Closing the last writer requests the same cancellation and cleanup as a normal
shutdown signal, including best-effort relay unregister and listener closure.
This applies during startup, after readiness, and while reconnecting or failed.
Cancellation during startup exits successfully. An unexpected stdin read error
also requests shutdown and logs a warning. Existing shutdown timeouts apply;
unregister has a five-second timeout per relay, not a five-second process deadline.
Shutdown errors remain visible as a nonzero exit status. For example, if the relay
is offline, unregister may fail even though EOF successfully stops the tunnel.

Normal application exit or a forced kill closes its pipe handles. This stops
Portal only if no other process retains a writer: prevent writer inheritance
and close unused copies. This is pipe ownership, not universal parent-death
detection. Continue draining stdout and stderr and observing subprocess exit.
Use the existing JSON relay lifecycle records below for readiness, and retract
advertised URLs when the subprocess exits.

The application owns restart policy, authorization, and identity persistence
through the existing identity options. Its access checks and header filtering
remain its responsibility. Cleanup of older unmanaged processes may still be
needed during migration.

Use [`portal agent`](/portal-agent) for durable tunnels whose lifetime Portal
and the OS service manager own. Use this option when the calling application
owns the tunnel's lifetime; it adds no daemon or control API.

### Machine-Readable Relay Lifecycle

Integrations that launch `portal http`, `portal tcp`, or `portal udp` as a subprocess can track relay
readiness without parsing human-facing messages:

```bash
portal http 3000 --log-format json
```

| Guarantee | Behavior |
|-----------|----------|
| Records | One structured JSON log record per line on **stdout**; filter by `"event":"relay_status"` |
| Human output | Unchanged by default; `--log-format text` (default) keeps the human-readable console |
| State ownership | Records are emitted from the same authoritative SDK status paths the human logs derive from |
| Transitions | Records report readiness, readiness loss (`ready` → `connecting`), the relay refusing the lease, failures, and deselection; repeated unchanged statuses are omitted |

One ready record:

```json
{"level":"info","event":"relay_status","relay_url":"https://relay.example.com","state":"ready","public_url":"https://myapp.relay.example.com:443","deselected":false,"alias_url":"https://myapp.relay.example.com:443","address":"0x...","time":"2026-01-01T00:00:00Z","message":"service ready at https://myapp.relay.example.com:443 (short URL: https://myapp.relay.example.com:443)"}
```

Fields on `event=relay_status` records:

| Field | Meaning |
|-------|---------|
| `event` | Always `relay_status` |
| `relay_url` | Relay API URL this status describes |
| `state` | `connecting`, `ready`, or `failed` |
| `failure` | Present when `state` is `failed`: `runtime` (recoverable), `terminal`, or `mitm` (TLS termination detected; requires `--ban-mitm`) |
| `approval` | Present while the relay refuses this lease: `pending` (not approved yet) or `refused` (denied or banned). `public_url` is empty. `state` is `connecting` while the tunnel waits for approval, and `failed` with `failure` `terminal` when the relay refused the registration. Its absence does not mean approved |
| `public_url` | Granted short URL, or the canonical URL with Local TLS; includes the port, such as `:443`; usable only when nonempty and `state` is `ready`. Local TLS keeps it empty before usable material exists and withdraws it on expiry |
| `alias_url` | Short `<name>.<relay-domain>` URL without an Ethereum address, equal to `public_url` without Local TLS; prefer this for sharing when present. Present **only while `state` is `ready` and granted**: a relay that failed, was deselected, or granted no short URL never reports one |
| `address` | Ethereum address of the tunnel's identity; absent on the `deselected` notification |
| `deselected` | `true` on the removal notification for a relay that left the membership set; a previously advertised relay URL must be retracted |

Records never carry access tokens, private identities, or other secrets;
other log levels and messages on the same stream are not part of this
contract. A consumer needing an authoritative complete membership
snapshot should use the SDK's `Relays()`, not the lossy event stream.

A `connecting` record retracts readiness until a subsequent `ready`
record, and never reports an `alias_url`.
For Local TLS, a `ready` record may have an empty `public_url` and a usable
`alias_url`. Retract a previously advertised canonical when a
later record empties `public_url`, even if `state` remains `ready` for the
separate alias.

On a `manual` relay, a waiting tunnel logs `waiting for relay approval` once,
not on every retry, and needs no restart after approval:

```json
{"level":"warn","event":"relay_status","relay_url":"https://relay.example.com","state":"connecting","public_url":"","deselected":false,"approval":"pending","address":"0x...","time":"2026-01-01T00:00:00Z","message":"waiting for relay approval"}
```

Raw TCP and UDP tunnels log `raw transport endpoints allocated` once a reverse
stream opens, so the line also means that the relay accepts the lease.

### Examples

Expose a local web app:

```bash
portal http 3000
```

Protect the app with tunnel-local SIWE login:

```bash
portal http 3000 --auth siwe
# Restrict login and pass the verified identity to the upstream.
portal http 3000 --auth siwe --auth-allow 0x1234... --auth-identity-headers
```

Protect it without requiring a browser wallet, then issue a host-scoped
credential from the tunnel identity:

```bash
portal http 3000 --name myapp --auth credential
portal auth issue myapp.example.com --subject alice --expires 720h
```

Protect it with a standard OpenID Connect provider (see
[OpenID Connect](/siwe-authentication#openid-connect-oidc)):

```bash
portal http 3000 --auth oidc \
  --auth-oidc-issuer https://accounts.google.com \
  --auth-oidc-client-id <client-id> \
  --auth-email-list alice@example.com
```

`--auth-email-list` is required with `--auth oidc`. The `AUTH_OIDC_*` variables
are read only with `--auth oidc`, so exporting them for one service does not affect
another `portal http`. An `--auth-oidc-*` flag given on the command line
without `--auth oidc` is rejected.

Protect it with a SAML 2.0 identity provider (see
[SAML 2.0](/siwe-authentication#saml-20)):

```bash
portal http 3000 --auth saml \
  --auth-saml-metadata-url https://idp.example.com/realms/main/protocol/saml/descriptor \
  --auth-email-list @example.com
```

`--auth-email-list` is required with `--auth saml`. The `AUTH_SAML_*` variables
follow the `AUTH_OIDC_*` rule: Portal reads them only with `--auth saml`, and
it rejects an `--auth-saml-*` flag on the command line without `--auth saml`.

Protect it with one-time sign-in links that Portal sends through your own SMTP
account (see [Email links](/siwe-authentication#email-links)):

```bash
# AUTH_SMTP_PASSWORD is set in this shell first, at a prompt
portal http 3000 --auth email \
  --auth-smtp-addr smtp.gmail.com:587 \
  --auth-smtp-username you@gmail.com \
  --auth-smtp-from you@gmail.com \
  --auth-email-list alice@example.com
```

`--auth-email-list` is required with `--auth email`. The `AUTH_SMTP_*` variables
follow the `AUTH_OIDC_*` rule: Portal reads them only with `--auth email`, and
it rejects an `--auth-smtp-*` flag on the command line without `--auth email`.

`--auth-allow` is the list for `siwe` and `credential`. `--auth-email-list` is
the list for `oidc`, `saml`, and `email`: a tunnel runs one provider, so the one
list serves all three. `oidc` and `saml` still read `--auth-allow`, so existing
configs keep working. Setting both is refused. `email` takes only
`--auth-email-list`.

Portal protects the complete HTTP gateway, including routed, static, and x402
paths. It always strips inbound Portal identity headers. The auth gate cannot be
combined with relay cache mode or raw TCP/UDP exposure.

Use a custom name and relay:

```bash
portal http localhost:8080 \
  --name myapp \
  --relays https://portal.example.com \
  --discovery=false
```

Run routed HTTP mode:

```bash
portal http --name myapp \
  --route /api=http://127.0.0.1:3001 \
  --route /=http://127.0.0.1:5173
```

Route matching is longest-prefix-first. `/api` matches `/api/*` and strips the
`/api` prefix before proxying to the upstream.

Expose a Minecraft server:

```bash
portal tcp localhost:25565 --name minecraft
```

Expose a UDP game or datagram service:

```bash
portal udp localhost:19132 --name game
```

Ban relays on MITM probe detection:

```bash
portal http 3000 --ban-mitm
```

Publish a paid HTTP route:

```bash
portal http --name paid-app \
  --route "/paid=http://127.0.0.1:3001 GET:0.01" \
  --route /=http://127.0.0.1:5173 \
  --x402-pay-to 0x...
```

The optional method list limits which methods require payment; without it, every
method on that route prefix is paid.

The routed HTTP handler also serves `/x402/client.js` and `/x402/prepare` on the
public tunnel origin. Frontends served by one of the routes can use the shared
browser-only Sui wallet client for an in-page payment flow:

```js
import { getSuiWallets, x402Fetch } from '/x402/client.js';

const [wallet] = getSuiWallets();
if (!wallet) {
  throw new Error('Install a Sui wallet');
}

const [account] = await wallet.accounts();
if (!account) {
  throw new Error('Connect a Sui account');
}

const response = await x402Fetch('/paid/photo', { method: 'GET' }, {
  wallet,
  account,
  onEvent: (event) => console.log(event.type, event.message),
});
```

`x402Fetch()` is a convenience wrapper: it asks `/x402/prepare` for the payment
transaction, asks the wallet to sign it, then retries the protected request with
an `X-PAYMENT` header. `onEvent` receives structured progress events; the older
`onStatus(message)` callback is still accepted for simple UIs. Routed HTTP
payments use Sui mainnet by default; pass `--x402-testnet` when exposing the
tunnel and use `network: 'sui:testnet'` in wallet clients that need an explicit
network. For mainnet, omit `network` or pass `sui:mainnet`.

Native clients should not load `/x402/client.js`. Call `POST /x402/prepare` with
`{ "sender": "...", "method": "GET", "path": "/paid/photo" }`, execute
`prepareTransaction.transaction` first when present, sign
`paymentTransaction.transaction`, and send the resulting x402 payload as the
`X-PAYMENT` header on the protected request:

```js
const payload = {
  x402Version: prepared.x402Version,
  payload: {
    signature,
    transaction: prepared.paymentTransaction.transaction,
  },
  accepted: prepared.paymentRequirements,
  resource: prepared.resource,
};
const header = base64(JSON.stringify(payload));
```

The frontend integration is optional. Requests without a valid `X-PAYMENT`
header still receive x402 payment-required responses from the tunnel.

### Serve A Static Site

```bash
portal http --serve ./dist
# An HTML file serves its containing folder with that file as the SPA entry.
portal http --serve ./site/index.html
```

Unknown paths fall back to the entry HTML file. Keep private files outside the
served directory. Path traversal (`..`) is refused, and a symlink whose target is
outside the folder answers `404`; a symlink inside the folder is followed. Static serving
is available in both `portal http` and agent TOML; the agent format supports `serve` but
not relay cache options (`cache` or `cache_ttl`).

To opt in to storage and TLS termination at one selected relay:

```bash
portal http --serve ./dist --cache --cache-ttl 1h \
  --relays https://gosunuts.xyz --discovery=false
```

The selected relay must advertise cache support and admit the snapshot.
Otherwise the live origin tunnel remains in use. A cached connection trusts
the relay with the files and HTTP traffic, even if it falls back to the live
origin. Only the granted friendly alias is cached; the canonical
hostname continues to require a live origin. The requested TTL is an upper request subject to relay policy, not a
hosting guarantee; cached files may be evicted or lost on relay restart.
See [cache configuration](/configuration#static-relay-cache) and
[the TLS boundary](/security-model#opt-in-static-cache).

## `portal auth issue`

Issue a host-scoped credential using an existing tunnel identity:

```bash
portal auth issue [flags] <host>
portal auth issue myapp.example.com --subject alice --expires 720h
```

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--subject` | string | required | Subject placed in the credential and optional upstream identity header |
| `--expires` | duration | `720h` | Credential lifetime |
| `--identity-path` | string | `identity.json` | Existing tunnel identity; no identity is created by this command |
| `--identity-json` | string | | In-memory existing tunnel identity; `IDENTITY_JSON` environment variable; takes precedence over the path |

The command prints a bearer credential and an HTTPS redeem URL. `<host>` is the
published hostname, or an `https://` URL of it; the default port `:443` is
ignored, and a relay on another port must include it (`myapp.example.com:8443`).
Use it with a tunnel started via `portal http ... --auth credential`. API
clients can send the credential in `X-Portal-Access-Credential`; Portal
validates and removes that header before forwarding the request upstream.

## `portal list`

Print relay URLs resolved for the current invocation:

```bash
portal list [flags]
```

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--relays` | string | registry | Additional relay URLs |
| `--default-relays` | bool | `true` | Include public registry relays |

`portal list` does not run the runtime relay discovery expansion loop. It only
resolves the registry seed list plus explicit relay URLs.

## `portal agent`

Run a durable local agent that owns multiple tunnels from one config file:

```bash
portal agent run
portal agent dashboard
portal agent stop
portal agent restart
```

| Command | Description |
|---------|-------------|
| `portal agent run` | Install or update and start the managed agent service |
| `portal agent run --config config.toml --foreground` | Run the agent in the current terminal |
| `portal agent dashboard` | Open the local TUI for tunnels, relays, and settings |
| `portal agent stop` | Gracefully stop the agent and disable or stop the OS service |
| `portal agent restart` | Stop the current agent if present, install or update the service, and start it again |

The local control API binds only to loopback and uses a token in the agent state
directory. See [Portal Agent](/portal-agent) for the workflow and
[Configuration Reference](/configuration#configtoml) for the `config.toml`
format.

Agent flags:

| Command | Flag | Default | Description |
|---------|------|---------|-------------|
| `portal agent run` | `--config` | platform default | Agent TOML config path |
| `portal agent run` | `--foreground` | `false` | Run in the current process without installing the OS service |
| `portal agent run` | `--service` | `false` | Internal service entrypoint used by the installed OS service |
| `portal agent run` | `--theme` | `amber` | Dashboard color theme with `--foreground`: `amber` or `green` (env: `PORTAL_TUI_THEME`) |
| `portal agent dashboard` | `--config` | platform default | Config path used for display and state-dir discovery |
| `portal agent dashboard` | `--state-dir` | config/default | Agent state directory to attach to |
| `portal agent dashboard` | `--theme` | `amber` | Color theme: `amber` or `green` (env: `PORTAL_TUI_THEME`) |
| `portal agent stop` | `--config` | platform default | Config path used to resolve state dir and service name |
| `portal agent stop` | `--state-dir` | config/default | Agent state directory to stop |
| `portal agent restart` | `--config` | platform default | Config path used to reinstall and restart the service |

## `portal update`

Update the CLI binary:

```bash
portal update
```

The updater downloads the matching asset of the latest GitHub release, verifies
its SHA256 checksum, and replaces the current executable. Use `--version` to
install a specific release, such as `portal update --version v2.9.0`.

## `portal version`

```bash
portal version
```

Prints the installed version string and exits.

## Behavior Notes

- `portal http`, `portal tcp`, `portal udp`, and `portal list` check the latest
  published GitHub Release in the background. A `main` merge or branch artifact
  is not offered to installed clients until the release is created with matching
  binary and checksum assets.
- Tunnel commands load or create a signing identity at `identity.json` or
  `--identity-path`.
- Multiple relay URLs are registered independently. A failed relay does not stop
  healthy relays from serving.
- With `--discovery=false`, nothing replaces a failed relay, so the tunnel
  command logs each relay's error and exits with a nonzero status once every
  relay has failed, for example when each relay rejects the registration. With
  discovery enabled, it keeps running while discovery selects other relays.
- With discovery enabled, the tunnel consumes relay `/discovery` results and
  reconciles its relay pool.
- MITM self-probing logs suspected termination by default; relay banning requires `--ban-mitm`.
- When the local HTTP target is unreachable, `portal http` returns an HTTP 502/503
  response to browser-style clients.
- `portal http` keeps the browser's `Host` for every upstream and sends
  `X-Forwarded-Proto: https`; a local dev server that checks `Host` (such as
  Vite's `server.allowedHosts`) must allow the public hostname.
- `portal tcp` requires relay TCP port transport, a valid `MIN_PORT`/`MAX_PORT`
  range, and TCP port transport enabled in the admin panel.
- `portal udp` requires relay UDP transport, a valid `MIN_PORT`/`MAX_PORT` range, UDP
  enabled in the admin panel, and the public `PORTAL_URL` port reachable over
  UDP for the QUIC backhaul.
- Bare `portal [flags]` is not accepted; use `portal http`, `portal tcp`, or
  `portal udp` explicitly.
- Runtime `APP_*`, `RELAYS`, and `DEFAULT_RELAYS` environment variable fallbacks
  are not used.
- An invalid boolean or integer in an environment variable that the command reads,
  such as `OVERLAY_ENABLED=yes` for `portal http` or `DIRECT_LAN=yes` for
  `portal connect`, stops it with `invalid environment values`, even when
  the flag is also given.

## Next Steps

- [Getting Started](/getting-started): run your first tunnel
- [Portal Agent](/portal-agent): run durable multi-tunnel services
- [Wallet and ENS](/wallet-and-ens): understand admin tokens, wallet auth, and ENS gasless DNS
- [Concepts](/concepts): understand the relay and transport model
- [TCP and UDP Tunneling](/tcp-udp-tunneling): raw TCP and UDP setup
- [Deployment](/deployment): run your own relay server
