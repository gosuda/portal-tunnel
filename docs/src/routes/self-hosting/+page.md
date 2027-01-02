---
title: Self-Hosting
description: Run your own Portal relay for private tunneling.
---

# Self-Hosting Guide

This guide is for developers who want their own relay for a single project or
team. The `portal` image serves the dashboard, relay APIs, and tunnel ingress
from one public HTTPS origin.

To run the relay on Kubernetes instead, see [Kubernetes](/kubernetes).

## Run a relay. Stay in control.

A relay exposes a public endpoint on your IP and domain. Budget for egress and finite compute and ports, plan for outages, and be prepared to handle abuse complaints and IP, domain or CA reputation damage. Approved publishers and their visitors can still generate costs. A stream rate limit in bytes/second cannot guarantee a monthly traffic bill or remove legal liability.

Choose **Public (`auto`)** to accept registrations by default, or **Approval Required (`manual`)** to review authenticated service identities before allocating resources. For a first or capacity-constrained relay, start with manual approval. Check the effective mode in `/admin` or the relay’s public `/sdk/domain` report. A saved `policy.json` overrides the startup setting.

## Prerequisites

- Docker installed on your server
- A Linux server with a reachable public IPv4 address, IPv6 address, or both
- A domain name you control (e.g. `relay.example.com`)
- Inbound `443/tcp` open for the dashboard, relay APIs, and SNI tunnel traffic
- Inbound `53/tcp` + `53/udp` open for the embedded authoritative DNS

## Quick Start

Run the relay with a single Docker command:

```bash
mkdir -p ./relay-data
# For a new bind-mount directory on Linux, allow the nonroot container to write.
# Preserve the ownership policy of existing deployments.
sudo chown 65532:65532 ./relay-data
# Optional: place valid fullchain.pem/privatekey.pem in ./relay-data to use a
# manual certificate, only if neither acme-account.key nor acme-registration.json
# is present. Embedded DNS management still runs.
ADMIN_TOKEN=$(openssl rand -hex 32)
# Save ADMIN_TOKEN in your password manager before starting the container.
docker run -d \
  --name portal-relay \
  --restart unless-stopped \
  --cap-add NET_BIND_SERVICE \
  -p 443:443 \
  -p 53:53/tcp \
  -p 53:53/udp \
  -e PORTAL_URL=https://relay.example.com \
  -e IDENTITY_PATH=/portal-certs \
  -e ADMIN_TOKEN="$ADMIN_TOKEN" \
  -v $(pwd)/relay-data:/portal-certs \
  ghcr.io/gosuda/portal:2
```

Replace `relay.example.com` with your domain. Keep the generated
`ADMIN_TOKEN`; it is required for relay admin and policy access.

With a manual certificate and embedded DNS, startup continues when neither
public address family can be discovered. Missing tunnel names return REFUSED
until an address is initialized, and pending discovery retries use an early
backoff before the regular retry interval. After initialization, normal
apex/wildcard refreshes run every three hours. IPv4 and IPv6 are discovered independently; a successful
family updates its records while a failed probe leaves existing records intact.
Errors applying A/AAAA updates still propagate; only discovery failure is deferred.

## Docker Compose Setup

For a more maintainable setup, use Docker Compose:

```yaml
# compose.yml
services:
  relay:
    image: ghcr.io/gosuda/portal:2
    restart: unless-stopped
    # Binding the default embedded DNS port 53 as a nonroot container.
    cap_add:
      - NET_BIND_SERVICE
    ports:
      - "443:443"
      - "53:53/tcp"
      - "53:53/udp"
    environment:
      PORTAL_URL: https://relay.example.com
      SNI_PORT: "443"
      IDENTITY_PATH: /portal-certs
      ADMIN_TOKEN: ${ADMIN_TOKEN}
    volumes:
      - ./relay-data:/portal-certs
```

Prepare a new bind-mount directory and provide the saved admin token through
`.env` or an exported `ADMIN_TOKEN`. On Linux, the nonroot container needs write
access to the directory:

```bash
mkdir -p ./relay-data
# For a new directory; preserve existing deployments' ownership policy.
sudo chown 65532:65532 ./relay-data
docker compose up -d
```

### Key Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PORTAL_URL` | `https://localhost` | Canonical public HTTPS origin, including its externally reachable port. |
| `SNI_PORT` | `PORTAL_URL` port, else `443` | Local TCP SNI router listen port; public metadata uses the port from `PORTAL_URL`. |
| `IDENTITY_PATH` | `./.portal-certs` | Relay state directory containing `identity.json`, `policy.json`, and TLS materials. |
| `ADMIN_TOKEN` | | Bearer token source for relay admin and policy APIs. |
| `EMBEDDED_DNS_PORT` | `53` | Embedded authoritative DNS listen port; requires `53/tcp` + `53/udp` and `CAP_NET_BIND_SERVICE` in containers. |

## Optional: Enable Relay-Owned Sui x402 Facilitator

To reserve relay-side x402 support for future control-plane resources, enable
the relay-owned facilitator. This is intended for relay-owned charges such as
tunnel registration, lease renewal, raw TCP/UDP port allocation, or premium
capacity if an operator decides to require them. Payments use Sui mainnet by
default; set `X402_TESTNET=true` for Sui testnet.

```yaml
environment:
  X402_ENABLED: "true"
  X402_TESTNET: "false"
  X402_PAY_TO: "0x..."
```

This serves `/api/x402/supported`, `/api/x402/verify`, and `/api/x402/settle`.
These relay-owned payments support only Sui mainnet/testnet USDC through the
gasless stablecoin address-balance flow.

## Tenant payments

To settle payments for tunnels, set `--x402-tenants /etc/portal/tenants.json`
or `X402_TENANTS=/etc/portal/tenants.json` on the relay. This is independent of
`X402_ENABLED`, `X402_TESTNET` and `X402_PAY_TO`. Without a file, tenant
support is off. Mount the file read-only, readable only by the relay account.
For example, to charge 0.01 USDC on Sui testnet:

```json
[
  {
    "token": "REPLACE_WITH_A_RANDOM_TOKEN",
    "config": {
      "Network": "sui:testnet",
      "PayTo": "0x82bf73a2f9b44be3220fd59bd6b93538dfcf80ec4a684652319fcad648fe20aa"
    },
    "routes": [{"Prefix": "/paid", "Amount": "0.01"}]
  }
]
```

Replace the example recipient with the tenant's canonical address (for Sui,
`0x` followed by 64 lowercase hex digits). Generate a unique
secret per tenant (for example `openssl rand -hex 32`, minimum 32 characters)
and deliver it privately. Do not repeat a network/recipient pair. Set
`Network` explicitly and list only paid prefixes, each with a human `Amount`
and no `Methods`. The tunnel chooses which methods to charge.

Restart the relay and serve `/api/x402/tenant/` over HTTPS. Give the tenant
the origin, not the API path. With `PORTAL_X402_FACILITATOR_TOKEN` set to
that secret, the matching tunnel runs:

```sh
portal expose --http-route "/paid=http://127.0.0.1:3001 GET:0.01" \
  --x402-option relay_url=https://trusted.example \
  --x402-network sui:testnet \
  --x402-pay-to 0x82bf73a2f9b44be3220fd59bd6b93538dfcf80ec4a684652319fcad648fe20aa
```

Verify an unpaid GET returns `402` with the intended recipient and amount.
The tenant trusts this operator to report settlement correctly. Forwarding
relay discovery does not grant that trust or move TLS termination.

### Moving existing backends to the relay

- Put custom RPC URLs in `config.Endpoints` (a JSON array), not in tunnel
  flags. For Casper set `config.Asset` to the canonical wCSPR contract hash, use
  `config.Endpoints` for the hosted facilitator URL and provision its API
  key as `config.FacilitatorToken`. This provider key is **not** `token`.
- For Nano use a dedicated recipient, at least two independent RPC nodes
  when overriding defaults, and durable writable storage. For example,
  set `config.Options` to
  `{"nano_claims_file":"/var/lib/portal/nano-claims.jsonl","nano_require_binding":"true"}`.
  The claims path is required. Binding requires the payer to sign the nonce
  and resource in the challenge (`nano-block-sig/1`); preserve existing
  binding requirements.
- Stop the old payment handler before moving its complete claims log.
  Back it up, copy it to the configured path with restrictive permissions,
  and keep one active writer per recipient. Never start replicas with
  separate claim histories or reset the log on restart. If the old history
  was in memory only or is incomplete, switch to a fresh recipient rather
  than accepting previously spent hashes again.

## Connecting Your Tunnel

Point the `portal` CLI at your relay with the `--relays` flag:

```bash
portal expose --relays https://relay.example.com --discovery=false localhost:3000
```

The `--relays` flag accepts a comma-separated list of relay API URLs. If you omit the scheme, `https` is assumed.

To avoid typing `--relays` every time, use a shell alias:

```bash
alias portal-relay='portal expose --relays https://relay.example.com --discovery=false'
portal-relay localhost:3000
```

## DNS Configuration

> The [Configuration Reference](/configuration#embedded-dns) is the canonical source for embedded DNS settings. This section summarizes the delegation step only.

The relay serves DNS for its own subdomains from the embedded authoritative
server (`relay.example.com` and every name under it, including tunnel
hostnames). Delegate the zone to the relay once from your existing DNS
management UI:

| Type | Name | Value |
|---|---|---|
| `NS` | `relay.example.com` | `ns.relay.example.com` |
| `A` | `ns.relay.example.com` | `<your server IPv4>` (glue, when IPv4 is reachable) |
| `AAAA` | `ns.relay.example.com` | `<your server IPv6>` (glue, when IPv6 is reachable) |

No wildcard record is needed: the relay synthesizes answers for every tunnel
hostname. The nameserver name is fixed to `ns.<your relay domain>`; publish the
matching glue for each reachable family at the parent zone as shown above. After verifying the delegation, publish the DS exported in the startup log at the parent zone to establish DNSSEC trust. Preserve `IDENTITY_PATH/dnssec-csk.json` in the persistent identity volume; see the [DNSSEC configuration reference](/configuration#embedded-dns) for key permissions, parent setup, and recovery requirements.

IPv6-only deployments publish AAAA glue; dual-stack deployments publish both.
Allow TCP and UDP port 53, the public relay ports, and enabled raw TCP/UDP ranges
through the host, container network, and upstream firewall for every published
family. Discovering a public address does not verify inbound reachability.
When clients reach the relay on another address than its outbound one, such
as a load balancer, a floating IP, or a DNAT rule, set `PUBLIC_IPS` to that
address.
A client needs a reachable relay address in a family it can use; see
[IPv4 and IPv6 configuration](/configuration#ipv4-and-ipv6).

## TLS with ACME

Certificates are issued automatically via ACME DNS-01 against the embedded
authoritative DNS server — no DNS provider credentials are required once the
delegation above is in place. External managed backends are supported first-class alternatives to embedded DNS. Operators may retain any vendor for the parent zone and delegate only the relay namespace. For an existing external-backend deployment, the retained settings are:

```yaml
environment:
  ACME_DNS_PROVIDER: cloudflare   # or: gcloud, hetzner, njalla, route53, vultr
  CLOUDFLARE_TOKEN: <your-token>
```

See the [Deployment Guide](/deployment) for full ACME configuration options, credential setup per provider, and managed DNS automation.

## Identity bandwidth limits

The relay defaults to **1 MiB/s (1,048,576 bytes/second)** per service identity,
shared across that identity's HTTP/SNI and raw TCP connections in both
directions. Set the initial default in the relay environment or with
`--default-identity-bps`:

```yaml
environment:
  DEFAULT_IDENTITY_BPS: "1048576"
```

Raise an individual identity's limit in the admin dashboard's BPS settings.
Individual settings persist in `policy.json` and override the relay default
after reconnects and restarts. Setting an identity to `0` explicitly permits
unlimited traffic; identities without a saved override inherit the current
startup default. Setting `DEFAULT_IDENTITY_BPS=0` makes that default unlimited.
Choose **Use relay default** in BPS settings to remove an individual override
and resume inheritance. The admin API exposes the same operation with
`{"identity_key":"name:address","reset_bps":true}` at `/api/policy/leases`.

This limits forwarded streams, not UDP datagrams, cache responses, total relay
bandwidth, or cumulative traffic volume. Programs embedding `portal.Server`
set `ServerConfig.DefaultIdentityBPS` explicitly; its zero value is unlimited.

## Private relay

To serve only tunnels you approve, start the relay in `manual` mode:

```yaml
environment:
  APPROVAL_MODE: "manual"
```

The publisher signs a challenge. The relay retains the verified public `name:address` key, source and timestamps in memory. It assigns no alias, port, lease token, cache allocation or reverse connection. The dashboard lists these requests separately from leases. Select a request, or enter a known public key before its first connection, then choose **Pre-approve** and **Apply**. A waiting publisher retries automatically.

Pending identities share a global limit of 256 and a per-source limit of `UNAPPROVED_LEASES_PER_SOURCE` (default 64). Source budgets group IPv4 by address and IPv6 by `/64`, including pre-auth requests and unapproved leases. A repeat request refreshes the existing entry. Entries expire after 15 minutes without an authenticated refresh. Restart clears pending requests and retains saved decisions. A saturated queue asks the publisher to retry later.

Pre-approve the keys you want to keep before switching from auto to manual. Explicitly approved leases continue using their endpoints. Other leases lose their aliases, port reservations and offline cache eligibility. Revoking manual approval has the same effect. A running publisher can request approval again. Denied or banned publishers receive a terminal registration refusal. After lifting that decision, approve the public key and start the exposure again. Switching back to auto clears pending requests and lets waiting clients register on their next attempt, subject to existing bans and budgets.

Any admin change can save the mode in `policy.json`. A saved auto mode overrides a new `APPROVAL_MODE=manual` on restart. Check the effective mode in the startup log or dashboard and use the dashboard to change it.

Inspect active leases, connections and UDP flows at the authenticated `/api/admin/metrics` endpoint. Treat publisher-reported IPs and remote discovery observations as self-reported. Per-identity BPS controls limit forwarded stream bytes per second across connections. UDP, cache traffic and cumulative monthly usage fall outside that limit.

### Accept tunnels only from your networks

On an `auto` relay, anyone who can reach it can register a tunnel and serve under
your domain. Keeping the relay's URL to yourself does not hide it: its ACME
certificate puts the hostname in public Certificate Transparency logs. To accept
tunnels only from networks you name, list them in `TUNNEL_SOURCE_CIDRS`:

```yaml
environment:
  TUNNEL_SOURCE_CIDRS: "203.0.113.7/32,10.0.0.0/8"
```

A tunnel from any other address gets `403 source_not_allowed` when it registers
or renews, with a message that names the address the relay saw, such as
`this relay does not accept tunnels from 198.51.100.7`. The tunnel reports that
relay as failed and does not retry it. Visitors are not affected. The list works
with either approval mode, so a relay on `auto` serves new tunnels from your
networks at once, including every identity an embedder creates, and refuses the
rest. Empty, the default, accepts every network, and a value that names no
network, such as `,`, stops the relay at startup. The relay reads the list at
startup and prints it as `tunnel_source_cidrs` in its `starting relay server`
log line, so an empty value there means a misspelled or missing variable left
the relay open. The relay does not warn about a misspelled name when it starts,
but `relay-server config --env-file .env` names it beforehand.

- Write each entry as a CIDR, such as `/32` for one IPv4 address and `/128` for
  one IPv6 address.
- The relay matches the client address it resolves for its pre-auth budget.
  Behind a reverse proxy, set `TRUST_PROXY_HEADERS` and `TRUSTED_PROXY_CIDRS`
  (see the [trust boundary](/deployment#client-addresses-and-the-trust-boundary)),
  or every tunnel appears to come from the proxy. Listing the proxy's address
  instead accepts everyone. The proxy must write `X-Forwarded-For` and
  `X-Real-IP` itself, replacing what the client sent. A header it appends to or
  passes on lets a client put a listed address in it and get in.
- A home connection's address can change, and the list has to follow it. A shared
  address, such as a NAT or a cloud gateway, accepts everyone behind it.
- A tunnel on the relay's own host connects from the address the relay sees, which
  can be `::1` rather than `127.0.0.1`, or a Docker bridge address. The refusal
  names it.
- A relay from before this setting ignores it and accepts every network, so
  recheck the version after a downgrade.

### Discovery and registration capacity

For a relay that accepts tunnels only from your networks, keep `DISCOVERY=false`
(the default) unless you also need relay discovery. `TUNNEL_SOURCE_CIDRS` does
not restrict `POST /discovery/announce`: other relays may announce from outside
your tunnel networks.

With discovery enabled, announces and tunnel registration share the global
pre-auth budget, although each source address has its own source bucket.
Outside announces can exhaust that global budget and make an allowed tunnel's
challenge or registration receive `429` with `Retry-After`. The SDK retries,
but new registrations and re-registrations after a restart can be delayed.
The source allowlist still rejects unauthorized registration; it does not
reserve registration capacity. Lease renewal does not consume this pre-auth
budget, so exhaustion alone does not interrupt already registered tunnels.

If you need both features, monitor pre-auth rejections and size
`PREAUTH_GLOBAL_PER_MINUTE` and `PREAUTH_GLOBAL_BURST` for the combined work.
Higher limits increase the work the relay accepts; they do not isolate
discovery traffic or guarantee registration capacity under sustained load.
Separate discovery and registration budgets are not currently provided.

## Optional: Enable TCP/UDP Tunneling

To relay raw TCP or UDP traffic (game servers, databases, etc.), enable the transports and set a port range:

```yaml
environment:
  TCP_ENABLED: "true"
  UDP_ENABLED: "true"
  MIN_PORT: "10000"
  MAX_PORT: "10100"
ports:
  - "443:443/udp" # QUIC backhaul; match the public PORTAL_URL port
  - "10000-10100:10000-10100/tcp"
  - "10000-10100:10000-10100/udp"
```

Allow both the public QUIC backhaul UDP port and the allocated UDP range
through the firewall. The TCP dashboard/SNI mapping remains required.

Publish only a small range. Docker writes NAT rules one port at a time, so a
large published range keeps the relay down for many minutes at each start. For
a large range, run the relay on the host network. It then needs root with only
`NET_BIND_SERVICE`, a state folder that root owns, a free port 53, and a
reserved lease range. See
[TCP/UDP Tunneling](/tcp-udp-tunneling#run-the-relay-on-the-host-network) for
these steps and for usage details.

## Troubleshooting

**Port already in use**

Port `443` is commonly taken by another process. Check what's listening:

```bash
sudo ss -tlnp | grep ':443'
```

Stop or reconfigure the conflicting service. The bundled public deployment
uses TCP `443` by default. A different public port must be included in
`PORTAL_URL`, published by Docker, and reachable by clients; configure
`SNI_PORT` separately only when the local bind port differs.

**The relay logs `public ingress source reached INSPECTIONS_PER_SOURCE`**

The relay lets one IPv4 address or IPv6 /64 hold `INSPECTIONS_PER_SOURCE`
(default `32`) sockets while it reads their TLS ClientHello. Tunnel clients on
the relay's own network often connect to its public address. The router then
sends their traffic back in through hairpin NAT, and the relay sees the
router's address for all of these clients. After each relay restart, the
clients reconnect at the same time, and the relay closes the connections over
the limit. The clients retry, and they log `reverse session connect` errors
until they are ready again.

If the `source` in the warning is your router's address, set a higher limit in
`.env`, for example `INSPECTIONS_PER_SOURCE=64`, and run `docker compose up -d`.
`docker compose restart` does not read `.env` again. A higher limit lets one
source hold more of the 128-socket budget for the whole relay.

**DNS not resolving**

Query the relay's authoritative server directly first, then through a public
resolver:

```bash
dig +short @<your server IP> test.relay.example.com A
dig +short @<your server IP> test.relay.example.com AAAA
dig +short test.relay.example.com A
dig +short test.relay.example.com AAAA
```

If the direct query works but the public one does not, the NS delegation at
the parent zone is missing or not yet propagated. If both fail, confirm the
relay is running and `53/tcp` + `53/udp` are open for the queried address family.
An empty AAAA answer is expected for an IPv4-only relay, and an empty A answer
is expected for an IPv6-only relay.

**Firewall blocking connections**

Ensure the public HTTPS and DNS ports are open in your cloud provider's
security group or firewall:

```bash
# UFW example
sudo ufw allow 443/tcp
sudo ufw allow 53/tcp
sudo ufw allow 53/udp
```

**Certificate errors**

If you see TLS errors on the client side, confirm your certificate files are present in `IDENTITY_PATH` and that `fullchain.pem` includes the full chain (leaf + intermediates). If using ACME, check the relay logs for DNS provider authentication errors:

```bash
docker compose logs relay --tail 50
```
