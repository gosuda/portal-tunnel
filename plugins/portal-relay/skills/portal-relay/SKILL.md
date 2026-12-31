---
name: portal-relay
description: Set up and run a public Portal relay on any Linux host with a public IP — Docker Compose deployment, embedded authoritative DNS with one-time NS delegation, optional TCP/UDP lease ports for game hosting, and registration in the public relay pool. Use when the user asks to run their own relay, contribute a relay to the Portal network, self-host a relay instead of using public ones, or open a relay with game-server support. Do not use for exposing a local service (portal-expose), reaching a published service as a client (portal-connect), or for accessing a CLI agent remotely. Administration of a running relay is portal-relay-admin, and failure diagnosis is portal-relay-diagnose.
license: MIT
---

# Run a Public Portal Relay

A relay is the public edge of the Portal network: for ordinary tunnels it terminates nothing, sees only ciphertext, and forwards traffic. The one exception is a publisher who opts into `portal expose --cache`, which hands the relay that site's static files and browser TLS termination. Running one is a `docker compose up` plus a DNS delegation — no accounts, no API credentials, no telemetry.

### Run a relay. Stay in control.

A relay exposes a public endpoint on your IP and domain. Budget for egress and finite compute and ports, plan for outages, and be prepared to handle abuse complaints and IP, domain or CA reputation damage. Approved publishers and their visitors can still generate costs. A stream rate limit in bytes/second cannot guarantee a monthly traffic bill or remove legal liability.

Choose **Public (`auto`)** to accept registrations by default, or **Approval Required (`manual`)** to review authenticated service identities before allocating resources. For a first or capacity-constrained relay, start with manual approval. Check the effective mode in `/admin` or the relay’s public `/sdk/domain` report. A saved `policy.json` overrides the startup setting.

## Provider skills

This skill deploys on a host that already exists. When the host or the parent DNS zone must be created or changed through a provider first, use the matching provider skill, then return here; each provider skill follows `references/provider-contract.md`:

- `portal-relay-oracle`: create an Oracle Cloud instance and open its network.
- `portal-relay-hetzner`: create a Hetzner Cloud server and firewall.
- `portal-relay-aws`: create an EC2 or Lightsail instance and open its network.
- `portal-relay-cloudflare`: write the NS, glue, and DS records in a Cloudflare parent zone.

A cloud skill and a DNS skill can be combined in one request. Run them at these points of the workflow below, for example Oracle + Cloudflare:

1. Cloud skill (`portal-relay-oracle`, `-hetzner`, or `-aws`): create the host and open its network.
2. This skill, step 1 **Verify the host**: bootstrap Docker and Compose v2.
3. DNS skill (`portal-relay-cloudflare`), NS and glue part, at step 2 **Delegate DNS**. This must come before Deploy, because the relay's first start issues its certificate through ACME DNS-01 on its own embedded DNS, which the CA reaches only through the delegation.
4. This skill, step 3 **Deploy** (and step 4 when TCP/UDP leases are wanted): start the relay; the first start issues the certificate and creates the DNSSEC key.
5. DNS skill, DS part, at step 5 **Publish the DS**.
6. This skill, steps 6-8 **Verify**, **Register**, and **Hand off**.

Without a DNS skill, do steps 2 and 5 by hand. Without a cloud skill, start at **Verify the host**.

After deployment, use `portal-relay-admin` to approve, deny, ban, or rate-limit leases and change approval mode, and `portal-relay-diagnose` when the relay, its DNS, TLS, or lease ports fail.

## Prerequisites (hosting-agnostic)

Any Linux host with:

- A **public IPv4 address** and the ability to open ports
- **Docker and Docker Compose v2**
- Open the public `PORTAL_URL` port over TCP and, for UDP leases, over UDP (normally `443/tcp` and `443/udp`). Allow the lease range for each enabled protocol, the embedded DNS port over TCP and UDP, the HTTP redirect port (normally `80/tcp`) if enabled, and any fixed overlay port over TCP and UDP (see Deploy).
- A **domain name** you can delegate a subdomain of

Bandwidth guidance: web/API tunnels are lightweight (tens of GB/month for typical use). Game hosting via TCP/UDP leases consumes more (hundreds of GB to TB/month). Any budget VPS, cloud instance, or home server with a static IP qualifies. Free-tier cloud instances (Oracle Ampere A1, for example) work well because the relay binary is a single Go process with minimal memory and CPU.

## Hard rules

- The relay's admin token (`ADMIN_TOKEN`) is a credential — generate a long random value, never commit or log it.
- The identity directory (`IDENTITY_PATH`) contains private key material — keep it out of version control and backups you don't control.
- Expose only the relay's SNI listener. `SNI_PORT` defaults to the port named in `PORTAL_URL`, else 443; it is the single ingress and serves the Admin/API handler in-process, so there is no separate API port to protect.
- If enabling TCP/UDP leases for game hosting, the host firewall or cloud security group must allow the whole `MIN_PORT`-`MAX_PORT` range. This is true whether Docker publishes the range or the relay runs on the host network. Half-open ranges cause silent failures.
- `TRUST_PROXY_HEADERS=true` trusts nothing by itself; set `TRUSTED_PROXY_CIDRS` to the proxy's addresses or the relay ignores forwarded headers.
- Relay-side IP bans no longer exist; policy is per identity key, and legacy `banned_ips` state is dropped on load. Do not promise an IP ban.
- `TUNNEL_SOURCE_CIDRS` lists the networks that may register tunnels; empty accepts every network. A tunnel from elsewhere gets `403 source_not_allowed` naming the address the relay saw, and visitors are not affected. It matches the resolved client address, so behind a proxy it also needs `TRUST_PROXY_HEADERS` and `TRUSTED_PROXY_CIDRS`. A tunnel on the relay host can arrive from `::1`.

## Workflow

### 1. Verify the host

- Check Docker: `docker version` and `docker compose version`. Both must succeed, and Compose must be v2 (the `docker compose` plugin, not the old `docker-compose` binary).
- If either is missing, which is normal on a fresh cloud image, the host needs a bootstrap before **Delegate DNS** and **Deploy**. This is the only place that installs Docker; provider skills hand off here instead of installing it themselves:
  1. Read the OS with `. /etc/os-release && echo "$ID $VERSION_ID"`. Continue only on a distribution that Docker's official Engine install guide supports, and use that guide's repository method for it (for Ubuntu and Debian: Docker's apt repository with its signing key, then `docker-ce`, `docker-ce-cli`, `containerd.io`, `docker-buildx-plugin`, and `docker-compose-plugin`). Do not use the distribution's `docker.io` or a `curl | sh` convenience script without the user asking for it.
  2. Show the exact commands and get approval before running them; they add a package repository and install system packages with `sudo`.
  3. Run them, then `sudo systemctl enable --now docker`.
  4. Check again with `sudo docker version` and `sudo docker compose version`. Use `sudo` for the following `docker` commands, or add the user to the `docker` group only when the user approves it (that group is root-equivalent, and the change takes effect after a new login).
- If Docker exists but Compose v2 does not, install only `docker-compose-plugin` from the same repository.
- Check public IP reachability: confirm the host's firewall allows inbound on the required ports
- Confirm a domain or subdomain is available for delegation (e.g., `relay.example.com`)

### 2. Delegate DNS (NS and glue)

Do this **before Deploy**. At startup the relay obtains its certificate before it opens any listener, and with embedded DNS the ACME DNS-01 challenge is answered by the relay's own DNS. The CA can reach that answer only through the parent zone's NS and glue records. Without them, issuance fails, the relay exits, and Compose restarts it in a loop.

When the parent zone is on a DNS provider with a provider skill (`portal-relay-cloudflare`), run its NS and glue part now, then return here. Otherwise create the records by hand at the parent zone's DNS management. The embedded authoritative DNS server needs no external DNS provider credentials:

| Type | Name | Value |
|---|---|---|
| `NS` | `relay.example.com` | `ns.relay.example.com` |
| `A` | `ns.relay.example.com` | `<public IP>` (glue, when IPv4 is reachable) |
| `AAAA` | `ns.relay.example.com` | `<public IPv6>` (glue, when IPv6 is reachable) |

No wildcard record is needed — the relay synthesizes A answers for every tunnel hostname under its zone. See the [Configuration Reference](https://gosuda.github.io/portal-tunnel/configuration#embedded-dns) for the canonical embedded DNS documentation.

Before **Deploy**, confirm that the parent publishes the delegation: `dig @<parent NS> relay.example.com NS +norec` lists `ns.relay.example.com` with the glue address in the additional section. The relay itself does not answer yet, so do not expect a reply from `ns.relay.example.com` at this point. Allow for the parent's TTL before Deploy.

Do not publish a DS record in this step. The DS comes from the relay's DNSSEC key, which exists only after the first start.

### 3. Deploy

Create `.env` and `docker-compose.yml` per the standard relay deployment:

```dotenv
PORTAL_URL=https://relay.example.com
ADMIN_TOKEN=<long random value>
DISCOVERY=true
APPROVAL_MODE=auto          # default; set manual so only tunnels you approve receive traffic
```

`APPROVAL_MODE` is only the initial value. A mode saved in `policy.json` wins, and any admin change saves the mode. If a relay that has saved `auto` starts with `APPROVAL_MODE=manual`, it stays open and logs a warning, so set the mode from the admin dashboard. In manual mode, review pending requests in the dashboard or pre-approve a service identity key. Each waiting identity occupies one request slot (256 globally, normally 64 per source, 15 minutes since last refresh). Only approved publishers receive leases.

`DISCOVERY=true` also joins the public IVNP overlay (`ivnp_net`), because `OVERLAY_MODE` defaults to `auto`. The relay then carries transit traffic for other overlay members, up to 512 tunnels and 1 MiB/s by default. Tell the user, and set `OVERLAY_MODE=off` when they want discovery without it. With an empty `OVERLAY_LISTEN` the overlay uses a random port that Compose does not publish. For a fixed port that peers can reach, set these values, uncomment both `4242` lines in `docker-compose.yml`, and open `4242/tcp` and `4242/udp` in the firewall. The advertised address must be an IP address, not a host name:

```dotenv
OVERLAY_LISTEN=:4242
OVERLAY_ADVERTISE=<public IP>:4242
```

Other settings, all optional: `CACHE_ENABLED` (default `true`), `CACHE_MAX_BYTES` (default `1073741824`, 1 GiB), and `CACHE_MAX_TTL` (default `24h`) bound the relay disk cache that `portal expose --cache` opts into. `X402_ENABLED`, `X402_TESTNET`, and `X402_PAY_TO` turn on relay-owned `/api/x402/*` endpoints. Relay x402 is Sui-only and control-plane only; it never configures tunnel paid routes.

Let's Encrypt is the default. If you expect high tenant certificate volume, you can choose Google Trust Services (GTS) Public CA. GTS has its own quotas. The relay never switches CAs automatically.

Follow the [GTS deployment procedure](https://gosuda.github.io/portal-tunnel/deployment#google-trust-services-with-external-account-binding) to set `ACME_CA_DIR_URL`. Only initial registration needs External Account Binding (EAB). Keep `ACME_EAB_KID` and `ACME_EAB_HMAC` secret. Never log them, commit them, or pass them on the command line. Preserve the identity volume, including each CA's account and certificates, even when switching CAs.

Choosing GTS does not enable public tenant issuance. Leave `TENANT_CERTIFICATES` off (the default) unless the operator opts in. The operator must explicitly approve each service identity for public issuance, even in `auto` mode. All relays using the same CA quota must share a durable `TENANT_ISSUANCE_STATE_DIR` with working cross-instance file locks. Both Portal and CA quotas apply.

The bundled `docker-compose.yml` in the repository already includes:
- `cap_add: NET_BIND_SERVICE` (for binding port 53 as a nonroot container)
- Published ports: `443/tcp`, `53/tcp`, `53/udp`
- Bind mount `./.portal-certs` as `IDENTITY_PATH` (`/portal-certs` inside the container)

```sh
mkdir -p ./.portal-certs
# New bind-mount directory on Linux: the image runs as uid/gid 65532 and must be able to write.
# Preserve the ownership policy of existing deployments.
sudo chown 65532:65532 ./.portal-certs
docker compose pull portal
docker compose up -d --force-recreate portal
```

Always name the service; never pass `--remove-orphans` on a shared Compose project.

Watch the first start with `docker compose logs -f portal`. The `ds_record` line appears as soon as the embedded DNS listeners start, before certificate issuance, so it does not prove the start succeeded. The start succeeded when no certificate error follows and the container stays up.

If the relay logs `ensure relay certificate` or `obtain certificate` errors and restarts, stop it (`docker compose stop portal`) to avoid hitting CA rate limits. Check the underlying error before retrying. Verify DNS delegation (step 2), CAA policy, and CA quotas as applicable. For GTS registration errors, follow the EAB steps in the GTS deployment procedure above. Fix the cause before restarting the relay.

### 4. Optional: enable TCP/UDP leases for game hosting

Most public relays do not enable raw transport. If the user wants to support game servers (Minecraft, Terraria, etc.) or other TCP/UDP services through their relay:

```dotenv
TCP_ENABLED=true
UDP_ENABLED=true
MIN_PORT=40000
MAX_PORT=40009
```

The bundled Compose file defaults to `40000-40009`. For a small range, uncomment the matching `ports:` lines for each enabled protocol, including the QUIC backhaul for UDP. Keep the published range and `.env` in sync.

For a large range, set it explicitly in `.env` (for example, `MIN_PORT=40000` and `MAX_PORT=49000`) and use host networking. Publishing thousands of ports makes Docker create a NAT rule per port on every start.

1. In the bundled `docker-compose.yml`, remove the `ports:` section and uncomment `network_mode: host` and `user: "0:0"`. Keep `cap_drop: [ALL]`, `cap_add: [NET_BIND_SERVICE]`, and `security_opt: [no-new-privileges:true]`. On the host network only root can bind 443 and 53, because `cap_add` does not reach the image's non-root user.
2. Set `SNI_PORT` in `docker-compose.yml` to the public `PORTAL_URL` port. Docker no longer opens ports. Apply the inbound rules above to both host and cloud firewalls before restarting.
3. Only when the relay serves embedded DNS on port 53 (the default with `ACME_DNS_PROVIDER` unset) and `sudo ss -lntup 'sport = :53'` shows `systemd-resolve`: turn off its stub listener with `DNSStubListener=no` in `/etc/systemd/resolved.conf.d/` and restart `systemd-resolved`. If `/etc/resolv.conf` uses `127.0.0.53`, link it to `/run/systemd/resolve/resolv.conf` first, or the host loses name resolution.
4. Reserve the lease range from outgoing connections in `net.ipv4.ip_local_reserved_ports`. A value replaces the whole list: read `sysctl net.ipv4.ip_local_reserved_ports` and `sudo grep -rs ip_local_reserved_ports /etc/sysctl.conf /etc/sysctl.d /run/sysctl.d /usr/lib/sysctl.d`, then write one comma-separated value with the existing entries and the `MIN_PORT-MAX_PORT` range in `/etc/sysctl.d/`, for example `8080,40000-49000`. Run `sudo sysctl --system`.

5. Run `docker compose stop portal`, then `sudo chown -R 0:0 ./.portal-certs`, then `docker compose up -d portal`. Stop on any failure. The running relay can still write files as UID 65532 that restricted root cannot read. To return to bridge networking, restore the small range and matching mappings, remove `network_mode` and `user`, and repeat with `65532:65532`.

See [TCP/UDP Tunneling](https://gosuda.github.io/portal-tunnel/tcp-udp-tunneling#run-the-relay-on-the-host-network) and [Game Server Hosting](https://gosuda.github.io/portal-tunnel/game-server-hosting).

### 5. Publish the DS

After the relay has started, read the DS from its log: `docker compose logs portal | grep ds_record`. The embedded DNS signs its zone with a CSK stored at `IDENTITY_PATH/dnssec-csk.json`, created at the first start.

Check that the relay answers for its zone (`dig @<public IP> relay.example.com SOA`), then publish the DS at the parent zone. With a DNS provider skill (`portal-relay-cloudflare`), run its DS part now; otherwise create the DS by hand. Publishing a DS for a zone that does not answer makes validating resolvers fail for the whole subdomain.

Back up `dnssec-csk.json` with the identity directory: replacing it without re-coordinating the parent DS breaks validation for resolvers that validate DNSSEC.

### 6. Verify

```sh
# Health check
curl -fsS https://relay.example.com/api/healthz

# Tunnel egress: expose something through this relay from another machine
portal expose 3000 --relays https://relay.example.com --discovery=false

# DNS delegation
dig +short @<public IP> relay.example.com NS
```

If game hosting is enabled, also verify a raw transport allocation by exposing with `--tcp` or `--udp`.

### 7. Register in the public pool

Submit a PR to add the relay URL to `registry.json` in the portal-tunnel repository. This makes the relay discoverable by all Portal clients through the default registry. The maintainers review and merge.

### 8. Hand off

Report: the relay URL, whether game hosting (TCP/UDP leases) is enabled, the identity directory path (must stay backed up and private), the admin token location, and the update procedure (`docker compose pull portal && docker compose up -d --force-recreate portal` tracks the latest `ghcr.io/gosuda/portal:2` image; the compose sets `pull_policy: always`).

## Failure rules

For anything beyond these first checks, run `portal-relay-diagnose`.


- `healthz` unreachable: check Docker logs (`docker compose logs portal --tail 50`) before assuming a DNS issue.
- DNS delegation not resolving: verify the glue A record at the parent zone with `dig @<parent NS> ns.relay.example.com`.
- Game hosting port allocation fails: confirm the host firewall allows the whole `MIN_PORT`-`MAX_PORT` range, and that Docker publishes all of it or the relay runs on the host network.
- Relay starts but tunnels cannot connect: verify the public `PORTAL_URL` port (normally `443/tcp`) is open inbound.
- Identity directory lost: the relay generates a new identity and a new DNSSEC key and loses the saved policy. Tunnel hostnames stay the same, but validating resolvers reject them until the parent DS matches the new key. Back up `IDENTITY_PATH` before migrations.
