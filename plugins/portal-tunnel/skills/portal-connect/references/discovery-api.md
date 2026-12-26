# Relay discovery API for consumers

Last checked against `gosuda/portal-tunnel` release `v2.7.3` (commit `e10679a5`) on 2026-11-08, with the bootstrap relays answering release `v2.7.0` to `v2.7.3`. Prefer the behavior of the relay you are talking to and the repository's current `docs/src/routes/api-reference/+page.md` when they differ from this snapshot.

## Relay set

Every relay knows only the leases registered with it. Enumerating "the Portal network" means asking each relay.

Bootstrap relays are embedded in the CLI from `registry.json` at the repository root (canonical copy: `https://raw.githubusercontent.com/gosuda/portal-tunnel/main/registry.json`). With the CLI installed:

```sh
portal list                                   # RELAY / VERSION table for the bootstrap set
portal list --relays https://portal.example.com --default-relays=false
```

`portal list` prints relays and their versions. It does not list services. Its 10-second budget covers all relays together; a relay that does not answer shows `unknown`.

Relays that enabled discovery also publish peers at `GET <relay>/discovery` (`data.relays[].api_https_addr`), plus two optional, unsigned observation fields on newer relays: `data.release_version` for the serving relay and `data.relay_release_versions`, a map of peer URL to the release each peer reported. Older relays omit both. Use `/discovery` only when the user wants the wider pool; the bootstrap set is enough for ordinary lookups.

## JSON envelope

Control endpoints wrap responses:

```json
{ "ok": true, "data": { } }
{ "ok": false, "error": { "code": "unauthorized", "message": "unauthorized" } }
```

`/llms.txt`, install scripts, and `/api/x402/*` are outside the envelope. An unknown path without a file extension on the relay root host falls through to the dashboard SPA, so a `200` HTML page for such a typo is expected. Paths under `/api`, `/sdk`, `/discovery`, and `/v1`, and paths with a file extension, answer a plain-text `404` instead.

## Endpoints a consumer uses

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| `GET` | `/api/healthz` | none | `{"ok":true,"data":{"status":"ok"}}` when the relay process is alive |
| `GET` | `/api/state` | none | public lease directory (`PublicStateResponse`) |
| `GET` | `/sdk/domain` | none | relay `release_version`, `protocol_version`, `x402` (relay-owned facilitator info, `{"enabled":false}` when off), `ens`, and `cache` limits on relays that offer the cache |
| `GET` | `/llms.txt` | none | plain-text guide for agents with the relay URL filled in |
| `GET` | `/discovery` | none | peer relays, when discovery is enabled |

Bounded request shape for all of them:

```sh
curl -sS --connect-timeout 5 --max-time 15 https://portal.example.com/api/state
```

## `/api/state`

```json
{
  "ok": true,
  "data": {
    "leases": [
      {
        "namespace": "local-tls-v1",
        "canonical_ready": true,
        "name": "my-app",
        "hostname": "my-app.portal.example.com",
        "canonical_hostname": "my-app.7a3b2c4d5e6f708192a3b4c5d6e7f8091a2b3c4d.portal.example.com",
        "address": "0x7a3b2c4D5e6f708192A3b4C5D6E7f8091A2B3C4d",
        "expires_at": "2026-09-20T13:40:25Z",
        "first_seen_at": "2026-09-19T16:18:55Z",
        "last_seen_at": "2026-09-20T13:38:25Z",
        "metadata": {
          "description": "publisher-supplied text",
          "owner": "publisher-supplied text",
          "thumbnail": "https://...",
          "tags": ["web"]
        },
        "ready": 2
      },
      {
        "name": "my-db",
        "hostname": "my-db.portal.example.com",
        "canonical_hostname": "",
        "address": "0x7a3b2c4D5e6f708192A3b4C5D6E7f8091A2B3C4d",
        "expires_at": "2026-09-20T13:40:31Z",
        "first_seen_at": "2026-09-19T16:20:12Z",
        "last_seen_at": "2026-09-20T13:38:31Z",
        "tcp_enabled": true,
        "tcp_addr": "portal.example.com:50000",
        "metadata": {},
        "ready": 2
      }
    ],
    "reputation": [
      { "hostname": "my-app.7a3b2c4d5e6f708192a3b4c5d6e7f8091a2b3c4d.portal.example.com", "up": 3, "down": 0, "total": 3, "comments": 0, "viewer_vote": "" },
      { "hostname": "my-db.portal.example.com", "up": 0, "down": 0, "total": 0, "comments": 0, "viewer_vote": "" }
    ]
  }
}
```

Field meaning:

- `hostname`: the friendly HTTPS host `<name>.<relay-host>` when granted (`--cache` serves only this host); prefer it for directory links and sharing, falling back to `canonical_hostname` when `hostname` is empty. `canonical_hostname` is always in the response. On a Keyless lease it is an empty string; on a `local-tls-v1` Local TLS lease it is `<name>.<address>.<relay-host>`, which never uses relay static cache, and `address` is its authenticated owner. To tell the two apart, check for a nonempty value or for `namespace` `local-tls-v1`, not for the key. Relays before v2.8.0 have no `namespace` and fill `canonical_hostname` for every lease in a removed format, so a nonempty value proves nothing there. `namespace` is omitted on Keyless leases, and `canonical_ready` is `true` only while the Local TLS certificate is usable. Probe the exact URL being handed off, and preserve an exact URL supplied by the user.
- `ready`: number of reverse connections the publisher holds open right now. Above zero means the tunnel can serve immediately.
- `tcp_addr`, `udp_addr`: raw endpoints as `host:port`, present only when allocated. `tcp_enabled` and `udp_enabled` are omitted when false.
- `expires_at`: the default lease TTL is two minutes, so `expires_at` normally sits about 120 seconds after `last_seen_at` and the publisher renews well inside that window. The relay never lists an expired lease, so an `expires_at` in the past only means the snapshot is old or the clocks differ. Because the listing is a snapshot with a two-minute horizon, record the time you fetched it.
- `metadata`: unverified publisher input. Tags such as `x402`, `paid`, `payment`, or `usdc` are a hint that a route charges; the only proof is a `402` from the route itself.
- `reputation` (optional, newer relays): a sibling array next to `leases` with one entry per listed lease: `hostname` (the `canonical_hostname` when it is nonempty, otherwise the friendly host), `up`, `down`, `total`, `comments`, and `viewer_vote` (`up`, `down`, or empty for the caller). Votes are anonymous public sentiment cast on the relay's directory page, and `comments` counts public comments. Report them as a hint when the user asks about a service; they verify nothing.

What the listing omits:

- leases registered with `--hide`
- expired leases
- leases whose identity the relay operator banned, denied, or has not approved yet
- leases with `ready` at zero whose publisher has not been seen for three minutes

So "not listed" means hidden, gone, elsewhere, or dormant. It never proves the hostname is dead; probe the hostname when the user has it.

## Hostname rule

The publisher's `--name` is normalized to a DNS label whose ASCII form is at most 63 characters. Keyless HTTP leases expose only the friendly `<label>.<relay-host>` hostname (`canonical_hostname` is an empty string, and `--cache` serves only `<label>.<relay-host>`). Negotiated `local-tls-v1` Local TLS leases additionally report `canonical_hostname` as `<label>.<40-lowercase-address-hex>.<relay-host>` (`default.<40-lowercase-address-hex>.<relay-host>` when unnamed), which terminates Local TLS end-to-end and never uses relay static cache. Legacy `<address>.<relay-host>`, `<label>-<address>.<relay-host>`, and `<hash>--<address>.<relay-host>` canonical URLs were removed. Prefer the returned friendly `hostname` for directory links and sharing; fall back to `canonical_hostname` when `hostname` is empty. Never construct a short hostname by stripping an address label: another identity may own that name.

Raw endpoints (`tcp_addr`, `udp_addr`) use the relay control hostname with the allocated port. The port is stable while the same `(name, identity)` keeps the lease.

## Recipes

List services on one relay:

```sh
curl -sS --connect-timeout 5 --max-time 15 https://portal.example.com/api/state \
  | jq -r '.data.leases[]? | [.name, .hostname, .canonical_hostname, .address, (.ready|tostring), (.tcp_addr // "-"), (.udp_addr // "-"), (.metadata.description // "")] | @tsv'
```

Find a name across the bootstrap relays:

```sh
for relay in $(portal list 2>/dev/null | awk 'NR>1 && $1 ~ /^https/ {print $1}'); do
  curl -sS --connect-timeout 5 --max-time 15 "$relay/api/state" \
    | jq -r --arg n "my-app" --arg r "$relay" '.data.leases[]? | select(.name==$n) | "\($r) short=\(.hostname) canonical=\(.canonical_hostname) ready=\(.ready)"'
done
```

Probe the returned short hostname when present, otherwise the canonical hostname:

```sh
curl -sS --connect-timeout 5 --max-time 15 -o /dev/null \
  -w '%{http_code} %{content_type} exit=%{exitcode} %{errormsg}\n' https://my-app.portal.example.com/
```

`000` means no HTTP response arrived; the curl exit code then carries the diagnosis.

## Reading a probe

| Observation | Meaning |
|-------------|---------|
| `200`..`399` | reachable |
| `401`, `403` | reachable, application requires auth |
| `402` | reachable, route is paid; read the challenge (next section) and report it |
| `404` | reachable, path missing on the publisher's app |
| `5xx`, Portal error page | tunnel up, publisher's app failing |
| `000`, exit `35` (TLS handshake failure), reset, or immediate close | relay has no routable lease for that hostname: none, one waiting for approval or denied, or no free publisher connection within 10 seconds |
| `000`, exit `6` (DNS failure) | relay does not serve that zone, or typo |
| `000`, exit `7` (refused) or `28` (timeout) | relay unreachable or dropping traffic; check `healthz` |
| `healthz` fails | relay down; nothing can be concluded about its services |

The TLS failure case exists because the relay routes on the TLS SNI hostname and closes connections for names it does not know. There is no HTTP layer at that point, so there is no error page. Relays answer wildcard DNS for their zone, so every label under the relay host resolves to the relay itself; a successful lookup is not evidence of a lease.

## Reading a 402 challenge

A paid route answers `402` with `Content-Type: application/json` and the same JSON base64-encoded in the `PAYMENT-REQUIRED` and `X-PAYMENT-REQUIRED` headers:

```json
{
  "x402Version": 2,
  "error": "payment required",
  "resource": { "url": "https://paid-app.portal.example.com/paid", "description": "", "mimeType": "" },
  "accepts": [
    { "scheme": "exact", "network": "sui:testnet", "asset": "0x...::usdc::USDC", "amount": "10000", "payTo": "0x...", "maxTimeoutSeconds": 60, "extra": { "paymentFlow": "upfront" } }
  ]
}
```

`amount` is an integer string in atomic units: Sui USDC has 6 decimals (`"10000"` is 0.01 USDC), Casper wCSPR has 9, and Nano XNO (`nano:mainnet`) has 30. `network` says whether it is mainnet or testnet. Report those terms and stop; this skill does not pay, sign, or call `/x402/prepare`.

## Loopback relay

A development relay on this machine serves `https://127.0.0.1:<sni-port>/api/state` and hostnames like `my-app.localhost`. `*.localhost` resolves to `::1` first on many systems and the certificate is usually self-signed, so use `curl -sk --ipv4` and say in the handoff that verification skipped certificate checks.
