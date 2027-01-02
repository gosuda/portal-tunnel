# AI agent web UIs and backends

Use this reference when the service to expose controls coding agents or a shell: an Orca runtime server (`orca serve` / `orca-ide serve`), a herdr web client such as Ovis, another agent dashboard, a terminal in the browser, or an agent's HTTP or WebSocket API. The human-facing copy is the docs page `docs/src/routes/agent-backends/+page.md`; when either changes, update both.

These services give whoever reaches them a shell as the user, so treat every one as the high-risk case in `safety-and-verification.md`: expose it only when the user asks, name the risk, and get approval for the exact command.

## Rules for every agent backend

- **The app keeps its own gate.** Portal's `--auth` sign-in (see `application-auth.md`) can stand in front of browser web UIs, but it does not replace the app's pairing or token, and native WebSocket clients (such as Orca Mobile or Orca Desktop) cannot follow Portal's `303` browser login redirect. Confirm the app enforces its own token or pairing through the public URL before handing the URL off.
- **Bind to loopback.** The app listens on `127.0.0.1` only; Portal connects to it there. Never change or widen the app to `0.0.0.0` to make Portal work.
- **Routed HTTP, not the plain target.** Use `--http-route /=<port>`. It sets `X-Forwarded-For` and `X-Forwarded-Proto: https`, which web apps use to tell a remote visitor from the local user and to accept their own same-origin requests, and it carries WebSocket upgrades.
- **Strip trust headers the app believes.** When the app trusts a header from a local proxy (a Tailscale login, a forwarded user), add `--strip-request-header <name>` so a visitor cannot send their own copy.
- **Keep the address private and stable.**
  - Use `--hide` so the lease stays off the relay's public listing.
  - Use a hard-to-guess `--name` and one absolute `--identity-path` outside the repository, both reused on every run. The name sets the address, and paired devices, cookies, installed web apps, and push alerts are tied to it.
  - Pin one relay with `--relays <url> --discovery=false`, and only a relay the user trusts: the relay holds the certificate for its domain.
  - Hand off the `https://<name>.<relay-host>` URL. Another identity can claim that name while this tunnel is stopped. For an address that only this identity can hold, add `--tls-auto` on a relay that issues Local TLS certificates for your service and hand off the `https://<name>.<address>.<relay-host>` URL from the `service ready at` line.
- **Secrets stay out of arguments and logs.** The app's token, pairing offers, OIDC client secrets, and `AUTH_IDENTITY_PROOF` never go into committed files, public logs, or unapproved channels. Generate secrets on the user's machine, for example `openssl rand -hex 32`.

## Orca

[Orca](https://github.com/stablyai/orca) runs coding agents across Git worktrees and exposes an HTTP/WebSocket runtime server (`orca serve`, or `orca-ide serve` on Linux) on port `6768` by default for Orca Mobile, another Orca Desktop, and (when the desktop app's web client bundle is installed; a Linux server-only `orcad` tarball omits the web bundle) a paired browser web client. Exposing port `6768` through Portal replaces Orca Relay without an Orca Cloud login.

- **Defaults and loopback pin:** Start or verify `orca serve --bind 127.0.0.1 --port 6768 --no-pairing` (`orca-ide serve` on Linux). Both flags are required: creating a network pairing against the Orca desktop GUI or an unpinned server widens its listener to `0.0.0.0`, and omitting `--port` lets Orca move to another port when `6768` is occupied.
- **Portal `--auth` boundary:** Do **not** add Portal's `--auth` when the user will connect **Orca Mobile** or **Orca Desktop** — native clients dial `wss://<public host>` directly and fail on Portal's `303` redirect to `/_portal/auth/login`. Add `--auth` only when every client uses the browser web UI.
- **Command:** choose the random part of the name once, for example with `openssl rand -hex 8`, and reuse the same name and identity file on every run so paired devices keep the same endpoint:

  ```sh
  portal expose --http-route /=6768 \
    --name orca-<random-hex> \
    --identity-path /absolute/path/outside/repo/orca.json \
    --relays <relay> --discovery=false --hide
  ```

- **Pair against the published URL:** once Portal logs `service ready at`, pass the handed-off `https://<public host>` URL (`alias_url` when granted, or Local TLS `public_url`) to `orca pair` (`orca-ide pair` on Linux). Orca normalizes `https://` to `wss://<public host>` on port `443`:

  ```sh
  orca pair --mobile --address https://<public host>
  orca pair --address https://<public host>
  ```

  `--mobile` prints a QR code and pairing link for Orca Mobile; omitting `--mobile` prints an access link for another Orca Desktop (and an embedded browser URL when the web bundle is present). Never paste raw pairing codes or access links into commits, issues, PRs, or public logs.
- **Verify:**
  1. Confirm the local Orca listener is still bound to `127.0.0.1:6768` (never `0.0.0.0:6768`). If it widened, stop the tunnel immediately and report it.
  2. From outside, `curl -sS --max-time 10 -o /dev/null -w '%{http_code}\n' https://<public host>/` must return `200` (static web client shell; all runtime RPC stays gated by WebSocket device pairing) or `404` (headless `orcad` server-only install without the web bundle). Treat `5xx`, TLS errors, or a Portal error page as a failure.
- **Hand off:** the public URL, how the user generates or scans the pairing offer (`orca pair --mobile --address https://<public host>` or `orca pair --address https://<public host>`), how to inspect and revoke devices (`orca pair devices`, `orca pair revoke <id>`), and the stop command.

## Ovis (herdr web client)

[Ovis](https://github.com/ovis-sh/ovis) is a browser and phone client for [herdr](https://github.com/herdrdev/herdr) and `herdr-core` panes running Claude Code, Codex, OpenCode, and other agents. Facts below follow the Ovis user guide's "Behind a reverse proxy" section; check the installed version's guide when they disagree.

- **Defaults:** `HOST=127.0.0.1`, `PORT=7317`.
- **Requirements:** Portal v2.6.1 or later on the client and the relay (for `--http-route` with `--strip-request-header`), and `OVIS_TOKEN` set before exposing. With a public address and no token, anyone who reaches it gets in until the first device pairs. Plain `portal expose 7317` sends no `X-Forwarded-Proto`, and the app refuses its own requests with `invalid_origin`.
- **Never** set `OVIS_TAILSCALE_SERVE_ONLY=1` while Portal reaches the port.
- **Command:** choose the random part of the name once, for example with `openssl rand -hex 8`, and reuse the same name on every run.

  ```sh
  portal expose --http-route /=7317 \
    --strip-request-header Tailscale-User-Login \
    --name ovis-<random-hex> \
    --identity-path /absolute/path/outside/repo/ovis.json \
    --relays <relay> --discovery=false --hide
  ```

- **Verify:** from outside, `curl -sS --max-time 10 -o /dev/null -w '%{http_code}\n' https://<public host>/api/session` must return `401`. A `200` without a token means the app is open: stop the tunnel and report it.
- **Hand off:** the public URL, that the user signs in with `OVIS_TOKEN` or pairs the phone from **Settings → PCs & devices → Connect**, and the stop command.

## Other agent UIs and APIs

The same rules apply to other agent dashboards, browser terminals, and agent HTTP APIs. Before exposing one, read its documentation for:

1. its own authentication, and set it up first;
2. which forwarding headers it needs and which headers it trusts;
3. whether it needs WebSocket or Server-Sent Events.

If the app has no authentication of its own, do not expose it with only Portal's sign-in in front unless the user accepts that every person who passes the sign-in gets a shell; say so in the approval request.
