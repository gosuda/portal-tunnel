# Unprivileged Sandboxes and gvx Workloads

Use this reference for services in [gvx](https://github.com/gfire-sigs/gvx), rootless containers or restricted CI runners. The human-facing source is `docs/src/routes/unprivileged-sandboxes/+page.md`; update both copies together.

## Share an app in a running CohotFS workspace

Use the existing CohotFS CLI on the caller's machine for local and SSH-backed workspaces. Confirm the workspace, guest HTTP port, expected app response and intended audience. Sharing an app does not authorize publishing an IDE, shell, broker or workspace control socket.

1. For workspace `api` serving on guest port 3000, run `cohotfs port-forward api 127.0.0.1:13000:3000` in a tracked foreground session. Choose an unused loopback port. Confirm the forward is running and `curl --max-time 5 -i http://127.0.0.1:13000/` reaches the intended app. A response after a bind failure may belong to an unrelated service. Stop before publishing on any mismatch.
2. For a private review, follow the main skill's private preview workflow and `application-auth.md`. With the approved HTTPS relay in `RELAY`, `IDENTITY_JSON` unset and a private identity directory outside the project and guest, run:

   ```bash
   portal expose 127.0.0.1:13000 --relays "$RELAY" --discovery=false \
     --ban-mitm --hide --auth credential --auth-allow alice \
     --identity-path "$HOME/.config/portal-tunnel/identities/api-review.json"
   ```

3. Verify anonymous requests are gated. Use the actual granted hostname in `HOST`, the approved reviewer and expiry, and the same identity: `portal auth issue "$HOST" --subject alice --expires 1h --identity-path "$HOME/.config/portal-tunnel/identities/api-review.json"`. Keep the reusable redeem link private.
4. Track both sessions. Stop Portal immediately if the forward exits, since its port can be reused. On shutdown stop the owned Portal tunnel first, then the owned forward. Leave the workspace and existing app running.

## Choose the Trust Boundary First

- **Untrusted or AI-generated code:** Prefer Host-Side Portal. Keep its identity, authentication configuration and secrets outside every guest mount. Do not inject persistent `IDENTITY_JSON` or expose host credential directories to the guest.
- **Trusted workload:** Either pattern is possible. Separate the public content directory from the identity directory.
- **Trusted ephemeral CI:** In-Sandbox Portal may use a new disposable identity. Never reuse a production publisher identity there or include keys in artifacts, logs or caches.

An application and Portal in the same guest share a security boundary. Different directories prevent accidental HTTP disclosure, but do not keep keys or signing authority safe from malicious guest code. Visitor authentication protects public access, not secrets from another process in the guest.

Use the [standalone gvx CLI](https://github.com/gfire-sigs/gvx#install), not a Portal flag. Ask before installing missing tools. Inspect `rungvx system info --format json` before guest entry. Require host lockdown and Linux `systrap` or `kvm` with seccomp, Windows `whpx` (never `systrap` for untrusted code), or Apple Silicon `hvf` with Seatbelt. Stop on missing protection; do not bypass the [gvx security requirements](https://github.com/gfire-sigs/gvx/blob/main/SECURITY.md) or run the workload directly on the host.

## Pattern 1: Host-Side Portal (Default for Untrusted Code)

Host session 1 (Bash): use the requested image and guest port in both the ingress rule and forward. Choose an unused loopback port. Do not mount host directories or pass host secrets. For a preview needing no outbound traffic, deny guest egress including DNS. Image pulls still use the host network.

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

Keep the foreground handle. Do not silently drop the policy: `-net=nat,isolate-lan` alone permits public internet and DNS. Confirm required outbound access before relaxing it.

Host session 2: verify the sandbox is still running and `curl --fail --max-time 5 http://127.0.0.1:8080/` returns the intended app. Never expose a stale listener after a bind failure. For a private review, confirm the review window, set `RELAY` to the approved HTTPS relay URL and replace `alice-review` with the agreed subject. Use a fresh identity and service name per review. Keep the identity outside the repository, document root and guest mounts.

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

In a separate session with `IDENTITY_JSON` unset, follow [Private Agent Preview](application-auth.md#private-agent-preview) with the printed identity path and exact granted hostname. Require anonymous GET/HEAD to redirect to Portal login (`303`) and POST to return `401`. Stop Portal on failure. Issue a credential for the same subject with an explicit lifetime within the remaining review window (for example, `--expires 1h`). Verify the authorized response and hand off only the redeem URL privately. After stopping Portal, discard only this review's disposable identity.

## Pattern 2: In-Sandbox Portal (Trusted Workloads Only)

With guest outbound egress, run Portal beside the trusted application without a host port mapping. Use a disposable identity for CI.

```bash
rungvx run -it -net=nat -- ubuntu:24.04 bash
```

Inside the guest, install dependencies explicitly. These commands use guest root, not host `sudo`; a non-root/read-only CI image must provide the dependencies beforehand.

```bash
set -euo pipefail
apt-get update
apt-get install -y --no-install-recommends curl ca-certificates python3
curl -fsSL https://github.com/gosuda/portal-tunnel/releases/latest/download/install.sh | bash
export PATH="$HOME/.local/bin:$HOME/bin:$PATH"
portal version

mkdir -p /srv/preview/public
printf '%s\n' '<h1>Sandbox preview</h1>' > /srv/preview/public/index.html
python3 -m http.server 8080 --bind 127.0.0.1 --directory /srv/preview/public &
app_pid=$!
trap 'kill "$app_pid" 2>/dev/null || true' EXIT
curl --fail --max-time 5 --retry 5 --retry-connrefused --retry-delay 1 http://127.0.0.1:8080/

unset IDENTITY_JSON
umask 077
identity_dir="$(mktemp -d /tmp/portal-preview.XXXXXX)"
portal expose 127.0.0.1:8080 --name my-sandbox-preview \
  --identity-path "$identity_dir/identity.json"
```

The installer prints its destination and may update a profile, but does not change the current shell's PATH. Use the printed directory if it differs from the user bin directories above. The CLI defaults to `./identity.json`; omitting `--identity-path` does not make an identity ephemeral or memory-only. Always pass an absolute path outside the served directory. Never serve the whole current directory or guest home containing identity material. Discard this guest filesystem after the run; the private temporary directory is not an isolation boundary from other guest code.

## Identity, Readiness and Handoff

- The examples assume `IDENTITY_JSON` is unset; it overrides `--identity-path`. Persistent injected identity JSON belongs only in a trusted Portal environment, not alongside untrusted code.
- Read the actual ready output or JSON `public_url` and `alias_url`. Prefer a granted alias, otherwise the ready public URL, and verify that endpoint as the main skill requires. Never invent a hostname from `--name`: aliases are optional. A supported Local TLS setup may obtain a canonical URL when an alias is taken; alias-only registration may fail.
- For a user-selected relay, append `--relays <https-relay-url> --discovery=false`. Pending approval is not readiness.
- Before exposing an interactive console, administrative interface or code execution API, follow `application-auth.md` and the main skill's sensitive-service rules. With untrusted workloads, keep Portal authentication on the trusted host.
- Monitor both sessions. If the sandbox exits, stop Portal immediately to prevent port reuse. On failure, completion or cancellation stop the owned tunnel first, then the owned sandbox. Preserve pre-existing workloads. Report both handles and stop instructions.
