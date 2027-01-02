# Portal CLI reference for app deployment

This reference follows the repository's current CLI and agent contracts. Check the installed Portal version's help before using newer options. The full references are `docs/src/routes/cli-reference/+page.md` and `docs/src/routes/portal-agent/+page.md`.

## Installation

Check first:

```sh
command -v portal
portal version
```

Official Unix installer:

```sh
curl -fsSL https://github.com/gosuda/portal-tunnel/releases/latest/download/install.sh | bash
```

Official PowerShell installer:

```powershell
$ProgressPreference = 'SilentlyContinue';
irm https://github.com/gosuda/portal-tunnel/releases/latest/download/install.ps1 | iex;
```

Installation changes user or system paths. Obtain approval before running it. A relay also serves an installer at `<relay>/api/install.sh` and `<relay>/api/install.ps1`, which is what its website's quick start shows. Prefer the official GitHub installer. If the user insists on the relay-hosted one, verify the installed binary against the `checksums.txt` or `.sha256` asset of the matching GitHub release, fetched from github.com, because the relay serves the script, the binary, and the checksum together and a relay-provided checksum authenticates nothing on its own.

## Temporary exposure

`portal expose` defaults `--identity-path` to `identity.json` in the process working directory. That file is created automatically and contains private key material. Always pass an absolute path outside the repository. The `IDENTITY_PATH` environment variable sets the same flag, and the same variable name means the identity directory for `relay-server`; on a host that runs both, prefer the explicit flag.

An existing identity file supplies the signing key. Explicit `--name` selects a service without rewriting that file; omitting it keeps a legacy saved name, draws a random service name for Keyless HTTP, or uses the unnamed service for Local TLS and raw TCP/UDP. Distinct explicit service names may share a signing key while retaining independent leases and targets.

Web app:

```sh
portal expose 3000 --identity-path "$HOME/Library/Application Support/Portal Tunnel/identities/preview.json"
portal expose 127.0.0.1:3000 --name my-app --identity-path /absolute/path/to/identity.json
```

On Linux, prefer `$XDG_CONFIG_HOME/portal-tunnel/identities/` or `~/.config/portal-tunnel/identities/`. Create the parent directory if needed.

Trusted static site or HTML entry:

```sh
portal expose --serve ./site --name my-app --identity-path /absolute/path/to/identity.json
portal expose --serve ./site/index.html --name my-app --identity-path /absolute/path/to/identity.json
```

Static serving follows a symlink only when its target stays inside the selected directory; a symlink that points outside it answers `404`. Expose only a directory whose complete contents are intended to be public.

Isolated `gvx` container or Linux ELF64 workload (`portal expose` only):

```sh
portal expose 80 --gvx nginx:alpine --name my-app --identity-path /absolute/path/to/identity.json
portal expose 8000 --gvx python:3.12-alpine --gvx-egress deny --name my-app --identity-path /absolute/path/to/identity.json -- python3 -m http.server 8000
```

Portal includes gvx and runs it in a separate child process. Do not install `rungvx` for `--gvx`. Host lockdown is still required (`whpx` on Windows, `hvf` on Apple Silicon with a hypervisor-entitled Portal binary, `systrap` or `kvm` with `seccomp` on Linux). Portal runs the workload unprivileged without host mounts, scrubs Portal secrets from the child environment and waits for guest HTTP on `127.0.0.1` before publishing.

Multiple HTTP services:

```sh
portal expose --name my-app \
  --identity-path /absolute/path/to/identity.json \
  --http-route /api=http://127.0.0.1:3001 \
  --http-route /=http://127.0.0.1:5173
```

Specific relay only:

```sh
portal expose 3000 \
  --identity-path /absolute/path/to/identity.json \
  --relays https://portal.example.com \
  --discovery=false
```

Unlisted on relay screens:

```sh
portal expose 3000 --hide --identity-path /absolute/path/to/identity.json
```

Fail-closed MITM handling:

```sh
portal expose 3000 --ban-mitm --identity-path /absolute/path/to/identity.json
```

Raw transport, only on explicit request:

```sh
portal expose 127.0.0.1:25565 --name game --tcp --identity-path /absolute/path/to/identity.json
portal expose 127.0.0.1:19132 --name game --udp --identity-path /absolute/path/to/identity.json
```

`--udp` adds a UDP relay on the default stream lease for the positional target. For a UDP-only request, the positional target must be that UDP service. `--udp-addr` is only for an explicit combined stream-plus-UDP request, for example `portal expose 127.0.0.1:8080 --udp --udp-addr 127.0.0.1:19132`. Do not point the positional target at an unrelated HTTP app just to attach UDP.

`--tcp` and `--udp` require relay-side support. `--http-route` cannot be combined with `--tcp` or `--udp`; `--serve` cannot be combined with a target, HTTP routes, TCP, or UDP. `--cache` requires `--serve` and cannot be combined with `--ban-mitm` or `--auth`; `--cache-ttl` requires `--cache` and must be `0` or between `1s` and `8760h`.

### Flags

The flag is `--description`, not `--desc`. Environment variables in the third column set the same value.

| Flag | Default | Env | Meaning |
|------|---------|-----|---------|
| `--relays` | | | Additional relay API URLs, comma-separated; a missing scheme means https |
| `--discovery` | `true` | | Include bootstrap relays and discover more |
| `--overlay` | `false` | `OVERLAY_ENABLED` | Prefer IVNP overlay transport when available |
| `--overlay-require` | `false` | `OVERLAY_REQUIRE` | Use only relays with an IVNP overlay path; never fall back to direct transport. Not with `--udp` |
| `--direct` | `false` | `DIRECT_ENABLED` | Add an IVNP Direct Connect listener for `portal connect`; the HTTPS relay path stays the same. Not with `--cache` |
| `--direct-relayed-only` | `false` | `DIRECT_RELAYED_ONLY` | Use only relayed IVNP paths for Direct Connect; turns on `--direct` |
| `--direct-lan` | `true` | `DIRECT_LAN` | Let Direct Connect find peers on the local network; ignored with `--direct-relayed-only` |
| `--direct-listen` | | `DIRECT_LISTEN` | Bind address for Direct Connect, `IP:port` |
| `--direct-state-dir` | | `DIRECT_STATE_DIR` | Directory that keeps the Direct Connect IVNP identity between runs |
| `--direct-participation` | `off` | `DIRECT_PARTICIPATION` | Transit traffic Direct Connect carries for others: `off`, `light`, `warm`, or `contributor` |
| `--direct-mesh-config` | | `DIRECT_MESH_CONFIG` | JSON file of a dedicated IVNP mesh for Direct Connect |
| `--ban-mitm` | `false` | `BAN_MITM` | Ban a relay when the self-probe detects TLS termination |
| `--identity-path` | `identity.json` | `IDENTITY_PATH` | Identity file, created when missing |
| `--identity-json` | | `IDENTITY_JSON` | In-memory identity JSON; wins over the file |
| `--name` | none | | Select a service and request `<name>.<relay-host>`; up to 63 normalized ASCII characters. Overrides a legacy saved name without changing the key file. Without it, a default HTTPS tunnel uses a legacy saved name or a random name that changes on every run; a Local TLS, TCP, or UDP tunnel is the unnamed service. When another identity holds the name, a default HTTPS tunnel fails with `hostname_conflict`; a Local TLS tunnel only loses the short URL |
| `--replica` | `false` | | Join other `portal expose` processes that serve one HTTP service; all need the same `--name` and identity. Not with `--tcp`, `--udp`, `--cache`, overlay, `--auth email`, `--auth saml`, or Nano payments |
| `--tls-auto` | `false` | | Local TLS: also serve `https://<name>.<address>.<relay-host>` with a certificate whose key stays on this machine. Needs a relay that issues certificates for this service. HTTP only |
| `--tls-state-dir` | the identity path plus `.tls` | | Certificate and key directory for `--tls-auto`; required with `--identity-json` |
| `--tls-require-local` | `false` | | Require relay support for Local TLS; needs `--tls-auto` or `--tls-cert`, which already refuse a relay without it |
| `--tls-cert` | | | Certificate chain PEM file for Local TLS; needs `--tls-key`, not with `--tls-auto` |
| `--tls-key` | | | Private key PEM file for `--tls-cert` |
| `--tls-monitor-state-dir` | | | Turn on certificate monitoring and keep its evidence here; findings are only logged. Sends hostname queries to a public DNS resolver and CertSpotter |
| `--tls-monitor-baseline` | | | CAA and key baseline JSON file for certificate monitoring |
| `--tls-monitor-dns-resolver` | `1.1.1.1:53` | | DNS resolver for certificate monitoring, `IP:port` |
| `--description`, `--tags`, `--owner`, `--thumbnail` | | | Public listing metadata; `--tags` is comma-separated |
| `--hide` | `false` | | Keep the service out of relay listings |
| `--strip-request-header` | | | Client request header to remove before the app sees it, repeatable. HTTP only (`<target>`, `--gvx`, or `--http-route`); not with `--serve`, and not for `Host` or `X-Forwarded-Proto` |
| `--http-route` | | | `PATH=UPSTREAM [METHOD[,METHOD...]:AMOUNT]`, repeatable |
| `--serve` | | | Serve a directory, or an HTML file as the SPA entry of its folder |
| `--gvx` | | | Run an OCI image or Linux ELF64 binary in `rungvx` and expose guest HTTP `<port>` (`1..65535`) on `127.0.0.1`; optional guest command follows `--`. Not with `host:port`/URL targets, `--serve`, `--http-route`, `--cache`, `--tcp`, `--udp`, or `portal agent` |
| `--gvx-egress` | `nat` | | Guest outbound policy for `--gvx`: `nat` (`-net=nat,isolate-lan`, public internet egress and DNS allowed) or `deny` (host-NAT firewall denying all guest outbound traffic and virtual DNS while preserving the `127.0.0.1` forward) |
| `--cache` | `false` | | Let selected relays store `--serve` content on the granted friendly alias `<name>.<relay-host>` and terminate browser TLS |
| `--cache-ttl` | `0` | | Requested offline cache lifetime; `0` uses relay policy |
| `--udp` | `false` | `UDP_ENABLED` | Add a public UDP relay |
| `--udp-addr` | the target | `UDP_ADDR` | Local UDP target when it differs from the positional target |
| `--tcp` | `false` | `TCP_ENABLED` | Request a dedicated raw TCP port, no TLS |
| `--max-active-relays` | `3` | `MAX_ACTIVE_RELAYS` | Cap on auto-selected relays kept connected |
| `--health-addr` | | | Serve process liveness at `GET /healthz` on `host:port`, independent of relay readiness |
| `--inspect` | `false` | | Show HTTP traffic in a local web UI on a random `127.0.0.1` port; the log's `inspector_url` has the address. Not with `--tcp`, `--udp`, or `--cache` |
| `--inspect-bodies` | `false` | | Also keep up to 8 KiB of each request and response body in memory; bodies may hold secrets. Needs `--inspect` |
| `--log-format` | `text` | | `json` writes one JSON record per line on stdout; an integration reads relay readiness from the `"event":"relay_status"` records (`state`, `public_url`, `alias_url`, `approval`) instead of parsing log text |
| `--exit-on-stdin-eof` | `false` | | Stop the tunnel when the stdin pipe closes; stdin must be a pipe or socket |
| `--x402-pay-to`, `--x402-network`, `--x402-asset`, `--x402-endpoint`, `--x402-testnet`, `--x402-facilitator-token` | | `CSPR_CLOUD_API_KEY` for the token | Paid routes; see `x402.md` |
| `--x402-option` | | | Network-specific payment option as `KEY=VALUE`, repeatable, such as `nano_claims_file=<path>`; an option the network does not support is an error |
| `--auth`, `--auth-allow`, `--auth-email-list`, `--auth-identity-headers`, `--auth-identity-proof`, `--auth-oidc-issuer`, `--auth-oidc-client-id`, `--auth-oidc-client-secret`, `--auth-saml-metadata-url`, `--auth-saml-metadata-file`, `--auth-saml-entity-id`, `--auth-saml-subject-attribute`, `--auth-smtp-addr`, `--auth-smtp-username`, `--auth-smtp-password`, `--auth-smtp-from` | | `AUTH_IDENTITY_PROOF` for `--auth-identity-proof`; `AUTH_OIDC_ISSUER`, `AUTH_OIDC_CLIENT_ID`, `AUTH_OIDC_CLIENT_SECRET` for the `--auth-oidc-*` flags; `AUTH_SAML_*` for the `--auth-saml-*` flags; `AUTH_SMTP_ADDR`, `AUTH_SMTP_USERNAME`, `AUTH_SMTP_PASSWORD`, `AUTH_SMTP_FROM` for the `--auth-smtp-*` flags | Visitor sign-in; see `application-auth.md` |

`portal auth issue <host> --subject <name> [--expires 720h] [--identity-path <file>]` mints a credential link for `--auth credential`; see `application-auth.md`.

`portal list` accepts `--relays` and `--default-relays` (default `true`) and prints one `RELAY  VERSION` row per resolved relay. It never lists services.

`portal connect <target> [--listen 127.0.0.1:8080]` forwards a local TCP port to a service that runs `portal expose --direct`. The target is the public URL, `<name>:<0x address>`, `<0x address>`, a `portal-direct-v1...` statement, or a `.b32.i2p` address. The default `--listen` is a random loopback port. `--udp` forwards UDP on `--listen` instead, `--udp-listen` adds a UDP port beside TCP, and `--expected-address <0x address>` pins the service identity. `portal connect --help` lists the other flags.

`portal update [--version <version>]` replaces the installed binary with the latest or the given release. Obtain approval before running it.

## Persistent agent

`portal agent run` without `--foreground` installs and starts an OS service: a launchd LaunchAgent or a systemd user unit for a normal user, a LaunchDaemon or a unit in `/etc/systemd/system` as root, and on Windows a service that runs as LocalSystem. Obtain approval before that path. `--foreground` keeps the agent in the current process and skips service installation.

`run`, `restart`, and `stop` are service-wide. They apply to every `[[tunnels]]` entry owned by that `service_name`. Do not point a second config at the default `portal-agent` service if an existing agent already has unrelated tunnels. An isolated agent also needs its own `state_dir` and loopback `control_addr`; those otherwise default to the shared data directory and `127.0.0.1:4018`.

`--foreground` skips OS-service installation, but if stdin and stdout are TTYs it then opens `portal agent dashboard`. Run it from a non-TTY session when the agent should stay in the background and emit logs.

`portal agent run` does not accept `--relays` or `--discovery`. Put those values on the tunnel entry. A tunnel entry is one of three modes: `target`, `http_routes`, or `serve` for a static site. Omit `identity_path` unless you have an absolute path outside the repository; an empty value stores identity under the agent state directory.

`portal agent dashboard` is an interactive TUI that owns the terminal until Ctrl+C. Do not run it from an agent session. Give the user the command.

Minimal config:

```toml
[agent]
control_addr = "127.0.0.1:4018"
service_name = "portal-agent"

[[tunnels]]
id = "web"
name = "my-app"
target = "127.0.0.1:3000"
discovery = true
description = "Managed web tunnel"
tags = ["web"]
```

Isolated second agent:

```toml
[agent]
control_addr = "127.0.0.1:4019"
service_name = "portal-agent-my-app"
state_dir = "/absolute/path/to/portal-agent-my-app"

[[tunnels]]
id = "web"
name = "my-app"
target = "127.0.0.1:3000"
```

User-selected relay, unlisted, fail-closed MITM:

```toml
[[tunnels]]
id = "web"
name = "my-app"
target = "127.0.0.1:3000"
relays = ["https://portal.example.com"]
discovery = false
hide = true
ban_mitm = true
```

Commands:

```sh
portal agent run --config /absolute/path/to/config.toml
portal agent run --foreground --config /absolute/path/to/config.toml
portal agent restart --config /absolute/path/to/config.toml
portal agent stop --config /absolute/path/to/config.toml
```

Handoff-only, do not execute in the agent session:

```sh
portal agent dashboard --state-dir /absolute/path/to/state
```

Keep `control_addr` on loopback.

Default config locations:

- Linux: `$XDG_CONFIG_HOME/portal-tunnel/agent/config.toml` or `~/.config/portal-tunnel/agent/config.toml`; as root, `/etc/portal-tunnel/agent/config.toml`
- macOS: `~/Library/Application Support/Portal Tunnel/Agent/config.toml`; as root, `/Library/Application Support/Portal Tunnel/Agent/config.toml`
- Windows: `%ProgramData%\Portal Tunnel\Agent\config.toml`

### Config keys

`[agent]`: `state_dir` (defaults to the platform data directory), `control_addr` (default `127.0.0.1:4018`), `service_name` (default `portal-agent`), `allowed_wallets` (wallet addresses that may sign in to the loopback control API; empty allows any wallet, and such a session can only read `/agent/status`. Config and tunnel changes, and the dashboard, use the bearer token in `agent-endpoint.json`).

`[[tunnels]]`: `id`, `name`, `target`, `serve` (static site directory or HTML file, relative to the config file's directory; cannot be combined with `target`, `http_routes`, `tcp`, or `udp`; the relay cache options have no TOML equivalent), `http_routes` (entries with `prefix`, `upstream`, `methods`, `amount`), `relays`, `discovery`, `overlay`, `overlay_require`, `direct`, `direct_relayed_only`, `direct_lan`, `direct_listen`, `direct_state_dir`, `direct_participation`, `direct_mesh_config`, `identity_path`, `identity_json`, `udp`, `udp_addr`, `tcp`, `replica`, `tls_auto`, `tls_state_dir`, `tls_require_local`, `tls_cert`, `tls_key`, `tls_monitor_state_dir`, `tls_monitor_baseline`, `tls_monitor_dns_resolver`, `inspect`, `inspect_bodies`, `ban_mitm`, `max_active_relays` (default `3`), `description`, `tags`, `owner`, `thumbnail`, `hide`, `x402_pay_to`, `x402_testnet`, `x402_network`, `x402_asset`, `x402_endpoints`, `x402_facilitator_token`, `x402_options` (a table of strings), `auth`, `auth_allowed_wallets`, `auth_email_list`, `auth_identity_headers`, `auth_oidc_issuer`, `auth_oidc_client_id`, `auth_oidc_client_secret`, `auth_saml_metadata_url`, `auth_saml_metadata_file`, `auth_saml_entity_id`, `auth_saml_subject_attribute`, `auth_smtp_addr`, `auth_smtp_username`, `auth_smtp_password`, `auth_smtp_from`, `strip_request_headers`. Apart from `id`, each key stands for a `portal expose` argument or flag (`target` is the positional target, `auth_allowed_wallets` is `--auth-allow`, `auth_email_list` is `--auth-email-list`, `strip_request_headers` is `--strip-request-header`). Some flags have no key, for example the relay cache options, `--health-addr`, `--log-format`, `--exit-on-stdin-eof` and `--auth-identity-proof`, and the agent does not read `AUTH_IDENTITY_PROOF`, so an agent tunnel cannot send the identity proof.

## Output and readiness

- A Portal process can start while relay discovery, lease registration, and reconnects continue in the background.
- HTTP readiness log: `service ready at <URL>`, followed by ` (short URL: <alias_url>)` when the relay granted a friendly alias. Keyless HTTP serves only the friendly `<name>.<relay-host>` (`--cache` also serves only that friendly alias, never a canonical Local TLS host). When `local-tls-v1` Local TLS is negotiated and its local certificate is ready, `<URL>` is the canonical `https://<name>.<address>.<relay-host>`, which never uses relay static cache. Hand off the granted `alias_url` when present, falling back to `public_url` on `local-tls-v1` leases without an alias.
- Raw TCP/UDP readiness log: `raw transport endpoints allocated` with `tcp_addr` and/or `udp_addr`. Do not wait for an HTTPS URL in that mode.
- `waiting for relay approval` and `refused by relay`: the relay does not route this tunnel. Neither is a readiness log. An approved tunnel becomes ready without a restart.
- Multiple relays can produce multiple public URLs. Report and verify each URL or raw endpoint that is handed off.
- Tenant TLS terminates locally through a keyless TLS 1.3 server: the relay signs each handshake with its certificate key but never receives the session keys. The hostname is still publicly reachable. Without `--hide`, anyone can enumerate the lease through `GET <relay>/api/state`, and relays that enable their directory page show it there as well. Portal adds no application authentication unless the tunnel is started with `--auth` (`application-auth.md`).
- The MITM self-probe runs in the background for HTTP tunnels. `--ban-mitm` defaults to false. Without it, a mismatch is a warning and the tunnel keeps serving. With it, Portal bans the relay and closes that listener. `--cache` lets the relay terminate TLS on the short URL, so that URL is not probed; with Local TLS the address-bound URL still is. `--cache` and `--ban-mitm` cannot be combined. A `self-probe timed out` or `self-probe failed` line is not a detection.
- A later log line starting `relay no longer active for <url>` retracts a previously ready URL.
