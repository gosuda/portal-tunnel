---
title: Unprivileged Sandboxes (gvx)
description: Expose sandboxed services through Portal while keeping publisher identities outside untrusted workloads.
---

# Unprivileged Sandboxes (gvx)

> **Maintainer note:** Update this page together with `plugins/portal-tunnel/skills/portal-expose/references/unprivileged-sandboxes.md`. Both describe the same commands and trust boundaries.

[gvx](https://github.com/gfire-sigs/gvx) runs Linux workloads through a user-space gVisor runtime. Portal can expose a service in that sandbox through an outbound connection to a relay, without a public listener or an inbound firewall rule on the publishing host.

## Choose Where Portal Runs

| Workload | Preferred pattern | Identity location |
| --- | --- | --- |
| Untrusted or AI-generated code | Host-Side Portal with a loopback port forward | Trusted host, outside every guest mount |
| Trusted application | Either pattern | Outside the application's served directory |
| Disposable CI with a trusted workload | In-Sandbox Portal is an option | A new disposable identity for each run |

A Portal process in the same guest shares the workload's security boundary. A separate directory prevents accidental HTTP publication, but does not protect keys or signing authority from malicious code in that guest. Keep persistent identities, visitor authentication configuration and other secrets on the trusted host for untrusted workloads. Do not mount them into the guest or inject them through `IDENTITY_JSON`.

## Share an app in a running CohotFS workspace

If your app already runs in [CohotFS](https://github.com/gosuda/cohotfs), use its port forward instead of starting another sandbox. Run both commands on the machine where you normally use the CohotFS CLI, even for a remote workspace. This shares one HTTP service, not the workspace filesystem or shell.

**Terminal 1:** Forward port 3000 in workspace `api` to an unused loopback port. Leave the command running.

```bash
cohotfs port-forward api 127.0.0.1:13000:3000
```

**Terminal 2:** Check that the response belongs to your app before publishing. If the forward failed to bind, do not publish whatever else is listening there.

```bash
curl --max-time 5 -i http://127.0.0.1:13000/
```

For a private review, set `RELAY` to your chosen HTTPS relay URL and leave `IDENTITY_JSON` unset. Keep the identity outside the repository and the guest.

```bash
umask 077
mkdir -p "$HOME/.config/portal-tunnel/identities"
portal expose 127.0.0.1:13000 --relays "$RELAY" --discovery=false \
  --ban-mitm --hide --auth credential --auth-allow alice \
  --identity-path "$HOME/.config/portal-tunnel/identities/api-review.json"
```

**Terminal 3:** Set `HOST` to the exact hostname Portal printed, without `https://` or a path. Confirm anonymous access redirects to Portal login, then issue a short-lived [reviewer link](/siwe-authentication#portal-credentials) in a private terminal.

```bash
curl --max-time 10 -I "https://$HOST/"
portal auth issue "$HOST" --subject alice --expires 1h \
  --identity-path "$HOME/.config/portal-tunnel/identities/api-review.json"
```

Send only the redeem URL privately to Alice. Anyone with the link can reuse it until expiry. `--hide` only removes the public listing; authentication controls access.

Stop Portal first (Ctrl+C in terminal 2), then the forward (Ctrl+C in terminal 1). The workspace keeps running. If the forward exits unexpectedly, stop Portal immediately: it still targets the same local port, which another process could reuse.

## Prerequisites

- `portal expose --gvx` runs the embedded gvx runtime in a separate copy of the Portal process. No `rungvx` installation is needed. Only the manual examples that call `rungvx` directly need the [standalone CLI](https://github.com/gfire-sigs/gvx#install). Follow the [gvx security model](https://github.com/gfire-sigs/gvx/blob/main/SECURITY.md) for host requirements:
  - **Windows (`amd64`, `arm64`)**: Requires Windows Hypervisor Platform (`whpx`) and host self-lockdown (`restricted-token+job-object+file-broker`). Windows `systrap` lacks hardware or kernel syscall isolation and is rejected for `portal expose --gvx`.
  - **macOS (`darwin/arm64`)**: Requires Apple Silicon `Hypervisor.framework` (`hvf`) and Seatbelt lockdown. The **Portal executable** must be signed with the [gvx hypervisor entitlements](https://github.com/gfire-sigs/gvx/blob/v0.46.10032026123100/entitlements.plist). For a local build use `codesign --sign - --entitlements entitlements.plist --force ./portal`. Intel Mac builds do not include gvx.
  - **Linux (`amd64`, `arm64`)**: Uses `systrap` (or `kvm`) with `seccomp` (and Landlock where the host kernel provides it).
- These examples use Bash. The host-side example assumes `portal` is installed on the host; see [Getting Started](/getting-started). The installer prints its actual destination. It may update a shell profile, but cannot update the calling shell's PATH. If it installed to a user bin directory, run `export PATH="$HOME/.local/bin:$HOME/bin:$PATH"` in the current shell.
- Allow DNS resolution and outbound HTTPS to the selected relays from the machine running Portal. Image pulls and package installation also need access to their registries and repositories before guest entry.
- The examples assume `IDENTITY_JSON` is unset: it takes precedence over `--identity-path`.

## Pattern 1: Host-Side Portal for Untrusted Workloads

Run only the application in gvx. Keep Portal and its identity on the trusted host:

```text
Visitor -> Relay -> established outbound tunnel -> Portal on trusted host
                                                   |
                                          127.0.0.1:<ephemeral-port>
                                                   |
                                          rungvx port forward
                                                   |
                                          sandbox application :80
```

### Single-Command Lifecycle (`portal expose --gvx`)

For AI-generated previews and disposable CI jobs that need no host directory mounts, let one `portal expose` command supervise both `rungvx` and the tunnel:

```bash
umask 077
mkdir -p "$HOME/.local/state/portal/sandbox-preview"
portal expose 80 --gvx nginx:alpine --name my-app-preview \
  --identity-path "$HOME/.local/state/portal/sandbox-preview/identity.json"
```

Pass custom guest command arguments after `--`, and add `--gvx-egress deny` when the guest needs no outbound internet or DNS access after image pull:

```bash
portal expose 8000 --gvx python:3.12-alpine --gvx-egress deny \
  --name my-app-preview \
  --auth credential --hide \
  --identity-path "$HOME/.local/state/portal/sandbox-preview/identity.json" \
  -- python3 -m http.server 8000
```

`portal expose <port> --gvx <image>` enforces these boundaries:

- Probes the embedded runtime before publishing and fails closed if host lockdown is disabled or the platform lacks required isolation. It never searches `PATH` for `rungvx`.
- Runs `rungvx` with `--backend=auto --privileged=false`, mounts no host directories or volumes, scrubs Portal identity, authentication, and payment secrets (`IDENTITY_JSON`, `IDENTITY_PATH`, `AUTH_*`, `CSPR_CLOUD_API_KEY`) from the `rungvx` environment, and binds `-p 127.0.0.1:0:<port>/tcp` on host loopback only.
- Waits for an HTTP response from the forwarded guest service before registering the tunnel, stops publishing if the guest exits, and terminates the `rungvx` process tree on startup failure, relay failure, `SIGINT`/`SIGTERM`, or `--exit-on-stdin-eof`.
- Keeps inbound access control separate from guest outbound policy: exposure is unauthenticated and publicly listed on discovered relays by default unless `--auth`, `--hide`, or `--relays <url> --discovery=false` is configured.
- `--gvx-egress nat` (default) uses `-net=nat,isolate-lan`, which blocks private/LAN ranges, loopback, link-local, multicast, and host interface addresses while **still allowing public internet egress and DNS**. `--gvx-egress deny` adds a host-NAT firewall (`-net=nat,isolate-lan,policy=<file>`) that denies all guest outbound IPv4/IPv6 connections and virtual DNS (`10.0.2.3:53`) while allowing only `127.0.0.1/32` TCP to the forwarded guest `<port>` (`gvx` rejects TCP `-p` forwards under `-net=none`).

### Two-Terminal Manual Lifecycle

When a workload needs explicit read-only volume mounts or custom `rungvx` flags, run `rungvx` and `portal expose` separately.

**Host terminal 1:** Run the application in the foreground, forwarding only to host loopback:

```bash
rungvx run \
  -net=nat,isolate-lan \
  --privileged=false \
  -p 127.0.0.1:8080:80 \
  nginx:alpine
```

`rungvx` has no background daemon and does not support `run -d`. Keep this terminal running. The sample does not mount host directories or pass host secrets to the guest.

`--privileged=false` disables guest raw sockets, packet socket writes and SUID handling; it does not describe host root access. `isolate-lan` restricts private-network and loopback destinations in NAT mode, while the explicit application port forward remains available. It is not a complete egress allowlist. For arbitrary code execution, enforce `-net=nat,isolate-lan,policy=<file>` for the destinations the workload needs; host loopback binding alone is not an egress policy.

**Host terminal 2:** Verify the local application, then start Portal with an identity outside the repository and guest mounts:

```bash
curl --fail --max-time 5 http://127.0.0.1:8080/
umask 077
mkdir -p "$HOME/.local/state/portal/sandbox-preview"
portal expose 127.0.0.1:8080 --name my-app-preview \
  --identity-path "$HOME/.local/state/portal/sandbox-preview/identity.json"
```

This pattern has a host loopback listener, not a public host port. The guest application can still return arbitrary content through the forwarded service; keeping keys on the host does not make that content trusted.

## Pattern 2: In-Sandbox Portal for Trusted Workloads

Use this pattern when the workload is trusted and outbound relay access is available inside the guest. It needs no host port mapping. For ephemeral CI, use a fresh disposable identity and do not reuse a production publisher identity.

Start an Ubuntu guest:

```bash
rungvx run -it --rm -net=nat ubuntu:24.04 bash
```

The following commands run **inside the guest**. The Ubuntu shell uses guest root for package installation; no host `sudo` is used. A non-root or read-only CI image should provide these dependencies in its image instead.

```bash
set -euo pipefail
apt-get update
apt-get install -y --no-install-recommends curl ca-certificates python3
curl -fsSL https://github.com/gosuda/portal-tunnel/releases/latest/download/install.sh | bash
export PATH="$HOME/.local/bin:$HOME/bin:$PATH"
portal version

# Serve only public content, never the working directory or the guest home.
mkdir -p /srv/preview/public
printf '%s\n' '<h1>Sandbox preview</h1>' > /srv/preview/public/index.html
python3 -m http.server 8080 --bind 127.0.0.1 --directory /srv/preview/public &
app_pid=$!
trap 'kill "$app_pid" 2>/dev/null || true' EXIT
curl --fail --max-time 5 --retry 5 --retry-connrefused --retry-delay 1 http://127.0.0.1:8080/

# Use a new private identity directory outside the public document root.
unset IDENTITY_JSON
umask 077
identity_dir="$(mktemp -d /tmp/portal-preview.XXXXXX)"
portal expose 127.0.0.1:8080 --name my-sandbox-preview \
  --identity-path "$identity_dir/identity.json"
```

The default CLI identity path is `identity.json` in the current working directory, not an automatically disposable in-memory identity. Never run a directory-serving HTTP server against a directory containing that file. This example explicitly serves `/srv/preview/public` and puts the identity under a separate private temporary directory. Discard the guest filesystem after the run; exclude identity files from CI artifacts, caches and logs. File separation does not isolate the key from other code in the guest.

## Use the URL Actually Granted

Read the actual `service ready at ...` output or the `public_url` and `alias_url` fields in JSON logs. Use and verify the granted alias when present, otherwise use the ready public URL. `--name` selects the service and requests a short alias; it does not reserve that alias or guarantee readiness. If the name is occupied, a supported Local TLS setup may provide a canonical URL; an alias-only registration may fail instead. Do not construct a URL from the requested name.

For a relay you explicitly selected, add `--relays <https-relay-url> --discovery=false`. A manual relay may require operator approval before the tunnel becomes ready.

## Identity Lifetime and Visitor Access

For a persistent publisher identity, reuse its private host-side identity file. `IDENTITY_JSON` is an alternative only in a trusted Portal process environment; it is not a way to hide a key from untrusted code in the same sandbox. Reusing a key preserves service identity, not availability or ownership of a short alias.

The samples publish a plain demo page. Protect administrative interfaces, interactive shells and code execution APIs with a deliberate visitor authentication policy; see [Application Authentication](/siwe-authentication). For untrusted workloads, run Portal's authentication on the trusted host. Visitor sign-in controls public access and does not isolate co-resident guest processes from signing keys.

Keep both the application and Portal processes running (or let `portal expose <port> --gvx <image>` supervise both in one foreground command). Stop the foreground Portal command and any manual `rungvx` run when the preview is finished. For CI, retain process handles (or use `--exit-on-stdin-eof`) and clean them up on job completion or cancellation.
