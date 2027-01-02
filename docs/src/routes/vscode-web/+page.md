---
title: Browser VS Code
description: Reach a local Visual Studio Code Web server (code serve-web) through Portal without SSH, with password or visitor sign-in, Gzip bundle caching, and local settings sync.
---

# Browser VS Code

> **Maintainer note**: the rules and commands on this page are mirrored in the agent skill reference at `plugins/portal-tunnel/skills/portal-expose/references/vscode-web.md` (with the local proxy source in `plugins/portal-tunnel/skills/portal-expose/references/vscode-gate.md`). When either changes, update both files. This page is the human-facing source; the reference is the agent-facing copy.

Visual Studio Code ships a local browser server (`code serve-web`) that opens your folders and integrated terminals in any web browser without SSH or port forwarding. Because anyone who passes its login gets full filesystem and shell access as your OS user, expose it with stricter controls than an ordinary web preview.

## Rules

- **Keep everything on loopback.** Both `code serve-web` (`--host 127.0.0.1`) and any local gate proxy bind only to `127.0.0.1`, never `0.0.0.0`.
- **Require authentication in front and on loopback.** Always require visitor authentication before requests reach `code serve-web`, and keep a random alphanumeric `--connection-token-file` between your local proxy and `code serve-web`.
- **Keep secrets out of argv, scripts, and git.** `code serve-web --connection-token` accepts only `[0-9a-zA-Z_-]` and serves a plain `403` instead of a login page. When you want a password login prompt (including special characters), initialize `vscode-gate --init-stdin` over stdin so only an iterated salted SHA-256 hash is stored on disk. Keep Portal `--identity-path`, `state.json`, and helper scripts in an owner-only folder outside every repository.
- **Use `portal http` and `--hide`.** `portal http 127.0.0.1:18443` (or `--route /=http://127.0.0.1:18443`) sets `X-Forwarded-For` and `X-Forwarded-Proto: https` and forwards WebSocket upgrades. Add `--hide` and a hard-to-guess `--name` so the hostname is omitted from `GET /api/state` and public relay directories.
- **Pin low-RTT relays and exclude `portal` from full-tunnel VPNs.** Measure TCP RTT to `auto`-approval relays from `portal list` and pin the fastest relays with `--relays <csv> --discovery=false`. If a full-tunnel VPN (such as ProtonVPN or WireGuard) runs on the host, add the `portal` binary to the VPN's Split Tunneling exclusion list so domestic relay traffic does not detour overseas.

## Adapting `code serve-web` for remote tunnels

`code serve-web` assumes localhost bandwidth and HTTP defaults that cause slow loads or false errors over internet relays unless fronted by a lightweight local proxy (see [`vscode-gate.md`](https://github.com/gosuda/portal-tunnel/blob/main/plugins/portal-tunnel/skills/portal-expose/references/vscode-gate.md)):

1. **Avoiding `"The editor failed to load"`**: `code serve-web` serves `workbench.js` (~27 MB), `workbench.css` (~2.4 MB), and `nls.messages.js` (~1.6 MB) uncompressed and without `immutable` or `ETag`. Over rate-limited relays or VPN paths, downloading 27 MB uncompressed exceeds VS Code's hardcoded 10-second `#vscode-startup-fallback` CSS timer (`The editor failed to load`) and re-downloads on `F5`. Pre-compressing static assets from `~/.vscode/cli/serve-web/<commit>/` in RAM with Gzip (~30.8 MB drops to ~7.7 MB), serving `Cache-Control: private, max-age=31536000, immutable` with `ETag` (`304 Not Modified`), and extending the fallback timer to `90s` eliminates the timeout.
2. **Avoiding 5-second idle Keyless TLS stalls**: `code serve-web` sends `Keep-Alive: timeout=5`, causing browsers to close HTTPS connections after 5 seconds of reading code and pay a ~0.5-1.0 s Keyless TLS `/v1/sign` handshake on the next grammar or icon fetch. Stripping `Keep-Alive` and sending a 25-second visible-tab `/_portal_vscode_ping` (`204`) heartbeat keeps the TLS connection warm.
3. **Fixing HTTPS Mixed Content**: Rewriting `http://<host>` to `https://<host>` in `Content-Security-Policy` headers and `resourceUrlTemplate` prevents Mixed Content blocks under HTTPS.
4. **Sharing one backend across multiple workspace URLs**: One `code serve-web` backend (`127.0.0.1:18444`) can sit behind multiple loopback gate listeners (`127.0.0.1:18443` for `/workspace`, `127.0.0.1:18453` for `/workspace/subproject`) and support `?folder=<path>` query switching without duplicating server memory.

## Expose with Portal

After building and starting `vscode-gate` on `127.0.0.1:18443` (or pairing it with Portal's [application authentication](/siwe-authentication)), publish the gate through Portal. Choose the random part of the name once, for example with `openssl rand -hex 4`, and reuse the same name on every run, because a new name is a new URL:

```sh
portal http 127.0.0.1:18443 \
  --relays https://portal.example.com \
  --discovery=false \
  --hide \
  --name vscode-<8hex> \
  --identity-path ~/.config/portal-tunnel/identities/vscode-web.json
```

Before using the tunnel, confirm from outside that `GET <relay>/api/state` omits the hostname and an unauthenticated `GET https://<host>/` returns `401` (or `303` to `/_portal/auth/login`).

## Settings and extension sync

- **Settings, keybindings, and snippets without cloud login**: VS Code Web reads backend settings from `~/.vscode-server/data/Machine/settings.json` and UI settings/shortcuts from browser IndexedDB (`vscode-web-db`, store `vscode-userdata-store`). `vscode-gate` mirrors Desktop VS Code's `User/settings.json`, `keybindings.json`, and `snippets/*` into both scopes automatically whenever the Desktop file hash changes (or when `?resync=1` is opened), and applies web-only guardrails (`"git.autoRepositoryDetection": "openEditors"`, `"git.autofetch": false`) so large multi-repository parent folders do not spawn dozens of concurrent `git` processes.
- **Extensions**: Do not symlink `~/.vscode-server/extensions` to `~/.vscode/extensions`, as concurrent writes corrupt `extensions.json`. Either enable **Accounts -> Backup and Sync Settings** in Web VS Code, or install your Desktop extension list locally into `~/.vscode/cli/serve-web/<commit>/bin/code-server --install-extension <id>` (skipping `ms-vscode-remote.*`).
