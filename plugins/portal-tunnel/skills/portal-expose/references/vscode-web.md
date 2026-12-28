# Browser Visual Studio Code (`code serve-web`)

Use this reference when the user asks to open or share a local Visual Studio Code instance in a web browser (`code serve-web`) through Portal instead of SSH, set or switch workspace root folders, protect browser VS Code with a password or Portal sign-in, sync Desktop VS Code settings or extensions to web mode, or fix slow loading or `"The editor failed to load"` over a tunnel. The human-facing copy is the docs page `docs/src/routes/vscode-web/+page.md`; when either changes, update both. For the self-contained cross-platform Go password-gate, Gzip/RAM static cache, multi-workspace, and settings-sync proxy (`vscode-gate`), open `references/vscode-gate.md`.

Browser VS Code grants whoever passes its gate full filesystem and integrated-terminal shell access as the local OS user. Treat every exposure as the high-risk case in `safety-and-verification.md`.

## Rules for every browser VS Code tunnel

- **Bind strictly to loopback.** Both `code serve-web` (`--host 127.0.0.1`) and any local gate proxy (`127.0.0.1:<port>`) listen on loopback only. Never bind either process to `0.0.0.0`.
- **Keep authentication mandatory.** Always require visitor authentication before any request reaches `code serve-web`, and keep an internal random alphanumeric `--connection-token-file` on `code serve-web` itself so other local processes cannot open it unauthenticated. Verify anonymous `GET /` returns `401` (or `303` to Portal sign-in) on every public URL before handoff.
- **Keep secrets out of argv, scripts, and git.** `code serve-web --connection-token` accepts only `[0-9a-zA-Z_-]` and renders a bare `403` text response instead of a password form. When the user requests a password (including special characters such as `!`), initialize `vscode-gate --init-stdin` over stdin so only an iterated salted SHA-256 hash is stored on disk. Keep Portal `--identity-path`, `state.json`, token files, and helper scripts in an owner-only directory outside every repository (`0700`/`0600` on Linux and macOS; inheritance-disabled user-only `icacls` ACL on Windows).
- **Use routed HTTP and hide the listing.** Expose through `--http-route /=http://127.0.0.1:<gate-port>` (which sets `X-Forwarded-For` and `X-Forwarded-Proto: https` and forwards WebSocket upgrades) with `--hide` and a hard-to-guess `--name` (such as `vscode-<8hex>`). Tell the user `--hide` omits the lease from `GET <relay>/api/state` and relay directory pages, while anyone who learns both the hostname and the credential gets editor and shell access.
- **Verify relay protocol compatibility and RTT.** Check `portal version` and `GET <relay>/sdk/domain` (`supported_protocol_versions`). If an older installed `portal` binary fails lease registration with `relay sdk protocol version mismatch`, run `portal update` (with user approval) or build `./cmd/portal-tunnel` into the outside-repo state directory. Measure TCP connect RTT to port `443` across `auto`-approval relays and pin the 2-3 fastest relays with `--relays <csv> --discovery=false`.
- **Detect active VPN detours without modifying host routing.** Inspect local network interfaces (`ip addr` / `ifconfig` / `Get-NetIPAddress`). When a full-tunnel VPN (such as ProtonVPN `10.2.0.x`, WireGuard, or corporate `tun`/`utun`) is active, traffic between the host and a nearby domestic relay detours through the VPN exit (and hair-pins 4 times when tested from a browser on the same machine, adding 100-250 ms per round-trip). Report the observed detour and recommend adding the `portal` binary to the VPN's Split Tunneling exclusion list; never alter VPN or routing rules directly.

## Deployment with `vscode-gate`

`code serve-web` assumes localhost bandwidth and HTTP behavior that breaks or stalls over remote tunnels unless adapted by a local proxy (`references/vscode-gate.md`):

1. **Preventing `"The editor failed to load"` (30+ MB uncompressed bundle vs 10s CSS timer)**:
   - `code serve-web` serves `workbench.js` (~27 MB), `workbench.css` (~2.4 MB), and `nls.messages.js` (~1.6 MB) **without Gzip compression**, and omits `immutable` and `ETag`. Over a rate-limited relay or VPN path, 27 MB uncompressed takes 25-45 seconds, tripping VS Code's hardcoded 10-second `#vscode-startup-fallback` CSS animation (`The editor failed to load`) while scripts are still downloading, and forcing Chromium to re-download all bundles on every `F5` reload.
   - `vscode-gate` pre-warms `gzip.BestCompression` assets in RAM from `~/.vscode/cli/serve-web/<commit>/` (~30.8 MB shrinks to ~7.7 MB), serves `Cache-Control: private, max-age=31536000, immutable` plus `ETag` (`304 Not Modified`, `0` bytes on `F5`), Gzip-compresses dynamic responses, and extends the fallback timer from `10s` to `90s`.
2. **Preventing 5-second idle Keyless TLS stalls**:
   - `code serve-web` sends `Keep-Alive: timeout=5`, causing browsers to drop the HTTPS connection after 5 seconds of reading code and pay a fresh Keyless TLS `/v1/sign` handshake (~0.5-1.0 s) on the next grammar, icon, or `vscode-remote-resource` fetch.
   - `vscode-gate` strips upstream `Keep-Alive` headers, keeps an upstream pool (`MaxIdleConnsPerHost: 128`, `TCP_NODELAY`, `FlushInterval: -1`), and injects a 25-second visible-tab `fetch("/_portal_vscode_ping")` (`204`) heartbeat to keep the browser's TLS connection warm.
3. **Fixing HTTPS Mixed Content and CSP**:
   - Even with `X-Forwarded-Proto: https`, `code serve-web` emits `http://<host>` in `Content-Security-Policy` and `resourceUrlTemplate`. `vscode-gate` rewrites `http://<host>` to `https://<host>` in both headers and index HTML.
4. **Multiple workspace tunnels and dynamic `?folder=` switching on one backend**:
   - Running multiple `code serve-web` processes wastes memory and risks `~/.vscode-server` lock contention. Instead, `vscode-gate` supervises **one** `code serve-web` instance (`127.0.0.1:18444`) and binds one or more loopback gate ports (`127.0.0.1:18443` for `/workspace`, `127.0.0.1:18453` for `/workspace/subproject` via `extra_listeners` in `state.json`), rewriting `folderUri.path` per listener and supporting `?folder=<subpath-or-abs-path>` on any tunnel URL (in addition to **File -> Open Folder...** inside the UI).

Start `vscode-gate` first, confirm local health on `127.0.0.1:18443`, then expose each listener with `portal expose`. Choose the random part of the name once, for example with `openssl rand -hex 4`, and reuse the same name on every run, because a new name is a new URL:

```sh
portal expose \
  --http-route /=http://127.0.0.1:18443 \
  --relays https://<low-rtt-relay-1>,https://<low-rtt-relay-2> \
  --discovery=false \
  --hide \
  --name vscode-<8hex> \
  --identity-path /absolute/path/outside/repo/vscode-web.json
```

When the user also wants Portal's built-in credential link, wallet, OIDC, SAML, or email sign-in (`references/application-auth.md`), pass `--auth <provider>` on `portal expose`. `vscode-gate` still asks for its password after that sign-in, because it has no option that turns the prompt off. Keep it in front of `code serve-web` for Gzip caching, `Keep-Alive` stripping, HTTPS CSP rewriting, and `vscode-tkn` injection.

## Settings, workspace guardrails, and extension sync

### Settings, keybindings, and snippets (no cloud login required)

VS Code Web splits configuration across two scopes:

- **Machine / Remote scope** (`~/.vscode-server/data/Machine/settings.json`): backend tools and extensions (`gopls`, `go.*`, `git.*`, `terminal.integrated.*`).
- **Browser User scope** (IndexedDB `vscode-web-db` v3, store `vscode-userdata-store`, keys `/User/settings.json`, `/User/keybindings.json`, `/User/snippets/*`, plus `configurationDefaults` in `meta#vscode-workbench-web-configuration`): UI theme, font, minimap, and shortcuts.

`vscode-gate` automatically reads Desktop VS Code's user folder (`~/.config/Code/User` on Linux, `~/Library/Application Support/Code/User` on macOS, `%APPDATA%\Code\User` on Windows), strips JSONC comments and trailing commas, mirrors `Machine/settings.json`, and seeds browser IndexedDB via a CSP-nonce inline script whenever the Desktop SHA-256 hash changes (or when `?resync=1` is opened).

When exposing a parent directory containing dozens of nested repositories, `vscode-gate` keeps the user's Desktop `settings.json` untouched and applies web-only guardrails (`"git.autoRepositoryDetection": "openEditors"`, `"git.autofetch": false`, and `files.watcherExclude` for `**/target/**` and `**/node_modules/**`) so opening the root workspace does not spawn dozens of concurrent `git status` and `git fetch` processes.

### Extensions

Do not symlink or junction `~/.vscode-server/extensions` to `~/.vscode/extensions`: both write absolute paths into `extensions.json` and corrupt each other when Desktop VS Code and `code serve-web` run concurrently. Offer two safe paths:

1. **Built-in Settings Sync**: Sign into the same GitHub or Microsoft account from **Accounts -> Backup and Sync Settings** in Web VS Code.
2. **Local CLI bulk install (no account required)**: Install Desktop extensions into `code serve-web`'s server CLI, skipping desktop-only `ms-vscode-remote.*` extensions:

   Linux / macOS:
   ```sh
   SRV="$(ls -td "$HOME"/.vscode/cli/serve-web/*/bin/code-server 2>/dev/null | head -n 1)"
   INSTALLED="$("$SRV" --list-extensions)"
   code --list-extensions | while IFS= read -r ext; do
     case "$ext" in ms-vscode-remote.*) continue ;; esac
     printf '%s\n' "$INSTALLED" | grep -qxF "$ext" || "$SRV" --install-extension "$ext"
   done
   ```

   Windows PowerShell:
   ```powershell
   $srv = (Get-ChildItem "$env:USERPROFILE\.vscode\cli\serve-web\*\bin\code-server.cmd" |
     Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
   $installed = & $srv --list-extensions
   code --list-extensions | Where-Object {
     $_ -notlike "ms-vscode-remote.*" -and ($installed -notcontains $_)
   } | ForEach-Object { & $srv --install-extension $_ }
   ```

## Verification before handoff

On every handed-off public HTTPS host:

1. `GET <relay>/api/state` must omit the service when `--hide` is set.
2. Anonymous `GET https://<host>/` must return `401` (or `303` to `/_portal/auth/login` when using `--auth`). Stop the tunnel immediately if it returns `200`.
3. Authenticated `GET https://<host>/` must return `200`, embed the expected `folderUri.path`, contain no `http://<host>` Mixed Content URLs, and omit `Keep-Alive: timeout=5`.
4. Authenticated `GET /stable-<commit>/static/out/vs/code/browser/workbench.js` with `Accept-Encoding: gzip` must return `200` with `Content-Encoding: gzip` and `Cache-Control: private, max-age=31536000, immutable`, and `304` (`0` bytes) when `If-None-Match` matches.
5. Authenticated `GET /_vscode-cli/mint-key` must return `200`, and a WebSocket upgrade to `/stable-<commit>?reconnectionToken=...&reconnection=false&skipWebSocketFrames=false` must return `101 Switching Protocols`.
