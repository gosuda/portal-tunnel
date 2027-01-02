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

- For a new sandbox, install [standalone `rungvx`](https://github.com/gfire-sigs/gvx#install) separately from Portal. Check `rungvx system info --format json` before running untrusted code. Require host lockdown and an available isolation backend: Linux `systrap` or `kvm` with seccomp, Windows `whpx` (not `systrap`), or Apple Silicon `hvf` with Seatbelt. If unavailable, stop and follow the [gvx security guide](https://github.com/gfire-sigs/gvx/blob/main/SECURITY.md).
- These examples use Bash. The host-side example assumes `portal` is installed on the host; see [Getting Started](/getting-started). The installer prints its actual destination. It may update a shell profile, but cannot update the calling shell's PATH. If it installed to a user bin directory, run `export PATH="$HOME/.local/bin:$HOME/bin:$PATH"` in the current shell.
- Allow DNS resolution and outbound HTTPS to the selected relays from the machine running Portal. Image pulls and package installation also need access to their registries and repositories.
- The examples assume `IDENTITY_JSON` is unset: it takes precedence over `--identity-path`.

## Pattern 1: Host-Side Portal for Untrusted Workloads

Run only the application in gvx. Keep Portal and its identity on the trusted host:

```text
Visitor -> Relay -> established outbound tunnel -> Portal on trusted host
                                                   |
                                          127.0.0.1:8080
                                                   |
                                          rungvx port forward
                                                   |
                                          sandbox application :80
```

**Host terminal 1:** This nginx preview needs no outbound connections. Deny guest egress (including DNS) and allow only the loopback forward to guest TCP port 80. The host still needs network access to pull the image. No host directory or credential is mounted.

```bash
(
  set -eu
  dir=$(mktemp -d)
  policy="$dir/policy.json"
  trap 'rm -f "$policy"; rmdir "$dir"' EXIT
  cat >"$policy" <<'JSON'
{
  "egress": {"default": "deny"},
  "ingress": {"default": "deny", "rules": [
    {"action": "allow", "cidr": "127.0.0.1/32", "protocol": "tcp", "ports": "80"}
  ]}
}
JSON
  rungvx run --backend=auto --privileged=false \
    "-net=nat,isolate-lan,policy=$policy" \
    -p 127.0.0.1:8080:80/tcp -- nginx:alpine
)
```

Keep this terminal running. If the app needs internet access, review its destinations before adjusting the policy. `-net=nat,isolate-lan` alone still allows public internet access and DNS.

**Host terminal 2:** Check that the forward is still running and the response is your nginx page. If the bind failed, another service may own port 8080. Do not publish it.

```bash
curl --fail --max-time 5 http://127.0.0.1:8080/
```

For a private preview, agree on the reviewer and review window, then set `RELAY` to the approved HTTPS relay URL. This example creates a fresh identity and service name for each review so a previous reviewer's unexpired link cannot grant access to the next app. Keep the identity directory outside the repository, document root and guest mounts.

```bash
(
  set -eu
  : "${RELAY:?Set RELAY to the approved HTTPS relay URL}"
  unset IDENTITY_JSON
  umask 077
  mkdir -p "$HOME/.local/state/portal"
  dir=$(mktemp -d "$HOME/.local/state/portal/review-XXXXXXXXXX")
  name=$(printf '%s' "${dir##*/}" | LC_ALL=C tr 'A-Z' 'a-z')
  printf 'Preview identity path: %s\n' "$dir/identity.json"
  portal expose 127.0.0.1:8080 --name "$name" --relays "$RELAY" --discovery=false \
    --ban-mitm --hide --auth credential --auth-allow alice-review \
    --identity-path "$dir/identity.json"
)
```

**Host terminal 3:** Once Portal is ready, follow [Private Agent Preview](/siwe-authentication#private-agent-preview) in a private terminal with `IDENTITY_JSON` unset. Use the exact granted hostname and the identity path printed in terminal 2. Require anonymous GET and HEAD to redirect to Portal login (`303`) and POST to return `401`. Stop Portal if any check fails.

Issue the link for `alice-review` with an explicit lifetime within the remaining review window (for example, `--expires 1h`). Verify authorized access to the intended app and share only the redeem URL privately. The guest still controls the content visitors receive. After stopping Portal, discard the disposable identity created for this review.

## Pattern 2: In-Sandbox Portal for Trusted Workloads

Use this pattern when the workload is trusted and outbound relay access is available inside the guest. It needs no host port mapping. For ephemeral CI, use a fresh disposable identity and do not reuse a production publisher identity.

Start an Ubuntu guest:

```bash
rungvx run -it -net=nat -- ubuntu:24.04 bash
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

Stop Portal first, then `rungvx`. They run independently: if the sandbox exits, stop Portal immediately to prevent another service reusing the port from being published. In CI, retain both process handles and clean them up on failure or cancellation.
