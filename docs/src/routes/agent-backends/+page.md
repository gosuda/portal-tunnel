---
title: AI Agent Web UIs
description: Reach Orca, Ovis, or another coding-agent runtime and web UI through Portal without opening it to everyone.
---

# AI Agent Web UIs

> **Maintainer note**: the rules and commands on this page are mirrored in the agent skill reference at `plugins/portal-tunnel/skills/portal-expose/references/agent-backends.md`. When either changes, update both files. This page is the human-facing source; the reference is the agent-facing copy.

Agent runtimes and web UIs let you drive Claude Code, Codex, and other coding agents from a phone, browser, or second computer. Whoever reaches one can type into your terminals, so it needs more care than a normal preview.

## Rules

- **Keep the app's own login or pairing on.** Set the app's pairing or token before you expose it. Portal's [application authentication](/siwe-authentication) can add a browser sign-in in front of web UIs, but it does not replace the app's own gate, and native WebSocket clients (such as Orca Mobile or Orca Desktop) cannot follow an interactive browser login redirect.
- **Keep the app on loopback.** Bind it to `127.0.0.1`; Portal connects to it there.
- **Use routed HTTP.** `--http-route /=<port>` sends `X-Forwarded-For` and `X-Forwarded-Proto: https` and carries WebSocket upgrades, which these apps need.
- **Hide and pin the address.** Use `--hide`, a hard-to-guess `--name`, one identity file outside your repository, and one relay you trust with `--relays <relay> --discovery=false`.
- **Know who can hold the URL.** `service ready at` prints the short `<name>.<relay>` URL, which another identity can claim while your tunnel is stopped. For an address-bound URL that only your identity can hold, add `--tls-auto` on a relay that issues [Local TLS](/cli-reference#tunnel-owned-local-tls) certificates for your service.
- **Keep secrets out of the command line.** Tokens, pairing links, and client secrets stay out of shell arguments and version control.

## Orca

[Orca](https://github.com/stablyai/orca) runs coding agents across Git worktrees and exposes a runtime server (`orca serve`, or `orca-ide serve` on Linux) on port `6768` by default for Orca Mobile, another Orca Desktop, and (when the desktop app's web client bundle is installed) a paired browser web client. Routing through Portal replaces Orca Relay without signing in to an Orca Cloud account.

1. Start the Orca runtime pinned to loopback and a fixed port (`orca-ide serve` on Linux):

   ```sh
   orca serve --bind 127.0.0.1 --port 6768 --no-pairing
   ```

   Pinning `--bind 127.0.0.1` is required: network pairing from the Orca desktop window (or `orca serve` without `--bind`) widens the listener to all interfaces (`0.0.0.0`), and `--port 6768` keeps Orca from moving to a fallback port.
2. Start Portal. Choose the random part of the name once, for example with `openssl rand -hex 8`, and reuse the same name on every run so paired devices keep the same endpoint:

   ```sh
   portal expose --http-route /=6768 \
     --name orca-<random-hex> \
     --identity-path ~/.config/portal/orca.json \
     --relays <relay> --discovery=false --hide
   ```

   Do not add Portal's `--auth` flag when connecting Orca Mobile or Orca Desktop: native clients dial `wss://<published host>` directly and cannot complete Portal's browser sign-in redirect. Use `--auth` only when every client uses the browser web UI.
3. Once Portal prints `service ready at`, mint a pairing offer aimed at the published `https://` URL (`orca-ide pair` on Linux). Orca normalizes `https://` to `wss://<published host>` on port `443`:

   ```sh
   # QR code and link for Orca Mobile (iOS / Android)
   orca pair --mobile --address https://<published host>

   # Access link for another Orca Desktop (and browser URL when the web bundle is installed)
   orca pair --address https://<published host>
   ```

4. Confirm the local listener is still bound only to `127.0.0.1:6768`, and check that `https://<published host>/` answers `200` (static web client shell; workspace RPC still requires a paired device token over WebSocket) or `404` (Linux server-only `orcad` install without the web bundle), never `5xx`.
5. Scan the QR code or paste the access link in Orca Mobile or Orca Desktop. Manage or revoke paired devices anytime with `orca pair devices` and `orca pair revoke <id>`.

## Ovis (herdr web client)

[Ovis](https://github.com/ovis-sh/ovis) is a browser and phone client for [herdr](https://github.com/herdrdev/herdr) and `herdr-core`. It listens on `127.0.0.1:7317` by default.

1. Set `OVIS_TOKEN` to a long random value (for example `openssl rand -hex 32`) where Ovis reads its settings, and restart it. Do not set `OVIS_TAILSCALE_SERVE_ONLY=1` while Portal runs.
2. Start Portal with routed HTTP (plain `portal expose 7317` sends no `X-Forwarded-Proto`, which Ovis refuses with `invalid_origin`) and strip `Tailscale-User-Login` so visitors cannot spoof a local Tailscale login:

   ```sh
   portal expose --http-route /=7317 \
     --strip-request-header Tailscale-User-Login \
     --name ovis-<random-hex> \
     --identity-path ~/.config/portal/ovis.json \
     --relays <relay> --discovery=false --hide
   ```

3. From another device, `https://<published host>/api/session` must answer `401` without a token. Open the address and sign in with `OVIS_TOKEN`, or pair a device from **Settings → PCs & devices → Connect**. See the Ovis guide's [Behind a reverse proxy](https://github.com/ovis-sh/ovis/blob/main/docs/guide.md#behind-a-reverse-proxy) section for details.

## Other agent UIs

For any other agent dashboard, browser terminal, or agent API, check its documentation for its own authentication, the forwarding headers it needs or trusts, and whether it uses WebSocket or Server-Sent Events. If it has no login of its own, everyone who passes Portal's sign-in gets a shell on your machine.
