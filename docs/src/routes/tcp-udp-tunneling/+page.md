---
title: TCP/UDP Tunneling
description: Tunnel raw TCP and UDP services like game servers through Portal.
---

# TCP/UDP Tunneling

Portal supports dedicated raw TCP and UDP relay modes in addition to the default
HTTPS stream mode. Use these modes for services that need a public port instead
of a browser HTTPS hostname.

## Overview

The default stream path is best for web services:

```bash
portal http 3000
```

For protocols that do not fit a public HTTPS URL, use one of the port modes:

- **Dedicated raw TCP**: allocates a public TCP port on the relay and bridges raw
  TCP to your local service.
- **UDP relay**: allocates a public UDP port on the relay and carries datagrams
  over the tunnel backhaul to your local UDP service.

Both modes require the relay server to have a port range configured and the
matching transport enabled.

## Relay Configuration

Enable TCP and UDP transports on your relay with these environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `TCP_ENABLED` | `false` | Enable raw TCP port allocation |
| `UDP_ENABLED` | `false` | Enable UDP/QUIC datagram transport |
| `MIN_PORT` | `0` | Inclusive minimum of the port allocation range; `0` disables allocation |
| `MAX_PORT` | `0` | Inclusive maximum of the port allocation range; `0` disables allocation |

`MIN_PORT` and `MAX_PORT` are shared by TCP and UDP. The protocols are
independent, so the same numeric port can be used by one TCP lease and one UDP
lease at the same time.

Your firewall or cloud security group must allow inbound traffic on the exposed
range for each protocol you enable.

### Run the Relay on the Host Network

If the relay runs in Docker with a large TCP or UDP lease range, use host
networking. Do not publish a large lease range with `ports:`.

Docker writes NAT rules for each published port, one rule at a time. With
thousands of ports, the relay container needs many minutes to start, and Docker
repeats this work at every restart. On the host network, the relay binds 443, 53,
and each lease port itself. Docker writes no port rules, and the relay starts in
seconds.

The bundled `docker-compose.yml` defaults to bridge networking and a small
lease range (`40000-40009`). If you copied `.env.example`, replace its zero
values with `MIN_PORT=40000` and `MAX_PORT=40009` when enabling leases.
Publish the full configured range with the same port numbers on both sides.
UDP leases also need the public HTTPS port over UDP (normally `443/udp`).
Uncomment the lines for the protocols you enable:

```yaml
services:
  portal:
    ports:
      - "443:443/udp"
      - "40000-40009:40000-40009/udp"
      - "40000-40009:40000-40009"
```

For a large range, remove `ports:` from the relay service and set the range
explicitly in `.env`, for example `MIN_PORT=40000` and `MAX_PORT=49000`.
Run the relay on the host network with only the capability that it needs:

```yaml
services:
  portal:
    network_mode: host
    user: "0:0"
    cap_drop: [ALL]
    cap_add: [NET_BIND_SERVICE]
    security_opt: [no-new-privileges:true]
```

The bundled `docker-compose.yml` already sets `cap_drop`, `cap_add`, and
`security_opt`. Uncomment `network_mode` and `user` there.

The relay must run as root on the host network. The image runs as a non-root
user, and Docker does not give `cap_add` capabilities to a non-root process. In
a bridge network, Docker lets any container user bind low ports. On the host
network, only root can bind 443 and 53. Root keeps only `NET_BIND_SERVICE`, and
`no-new-privileges` stops the process from getting other privileges.

The relay listens on `SNI_PORT`, which the bundled `docker-compose.yml` sets to
`443`. With `ports:`, a mapping such as `8443:443` can publish another public
port. On the host network there is no mapping, so if `PORTAL_URL` names a public
port other than 443, set `SNI_PORT` to that port.

If the relay uses the embedded DNS server on port 53, it binds port 53 on all
host addresses. The embedded server is the default when `ACME_DNS_PROVIDER` is
not set. On hosts with systemd-resolved, such as Ubuntu, the stub listener holds
`127.0.0.53:53`. The relay then fails to start with `address already in use`.
Skip the next two steps if you use another DNS provider, or if
`sudo ss -lntup 'sport = :53'` shows no process on port 53.

Before you turn off the stub listener, look at `/etc/resolv.conf`. If it
contains `nameserver 127.0.0.53`, link it to the upstream servers first.
Otherwise the host loses name resolution:

```bash
sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
```

Then turn off the stub listener:

```bash
sudo mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' | sudo tee /etc/systemd/resolved.conf.d/portal-relay-no-stub.conf
sudo systemctl restart systemd-resolved
```

The kernel gives outgoing connections a local port from the ephemeral range,
usually `32768-60999`. If that range overlaps the lease range, an outgoing
connection can hold a lease port, and the lease on that port fails. Reserve the
lease range in `net.ipv4.ip_local_reserved_ports`.

A new value replaces the whole list, so keep the entries that are already
there. Read the current list and the files that set it:

```bash
sysctl net.ipv4.ip_local_reserved_ports
sudo grep -rs ip_local_reserved_ports /etc/sysctl.conf /etc/sysctl.d /run/sysctl.d /usr/lib/sysctl.d
```

Then write one value that lists the current entries and your
`MIN_PORT-MAX_PORT` range, separated by commas. If the list is empty and you
use the large range in this example, the value is `40000-49000`:

```bash
echo 'net.ipv4.ip_local_reserved_ports = 40000-49000' | sudo tee /etc/sysctl.d/90-portal-relay-lease-ports.conf
sudo sysctl --system
```

If the list already contains `8080`, for example, write `8080,40000-49000`. If
another file in the `grep` output sets the key, put the combined value in one
file and remove the key from the other file. At boot, the last file that the
system reads sets the value.

On the host network, the relay listens on all host addresses, and Docker no
longer opens ports for you. Ports that Docker publishes bypass a host firewall
such as `ufw`, but listeners on the host network do not. In the host firewall,
allow the public HTTPS port over TCP and, for UDP leases, over UDP. For
example, `PORTAL_URL=https://relay.example.com:8443` needs `8443/tcp` and
`8443/udp` when UDP is enabled. Allow the lease range for each enabled
protocol, `53/tcp` and `53/udp` for embedded DNS on port 53, and the HTTP
redirect port (normally `80/tcp`) if `HTTP_REDIRECT_ENABLED` is on.

Other services that share the relay's network move to the host network too. The
[observability example](https://github.com/gosuda/portal-tunnel/blob/main/docs/examples/observability/README.md)
runs Prometheus with `network_mode: service:portal`, so Prometheus then listens
on port 9090 on all host addresses, without a login. Its README describes the
changes for the host network. Keep `PPROF_ADDR` at its default
`127.0.0.1:6060`. The host reaches that address, and `:6060` is public on the
host network.

Once the host is ready, stop the relay before changing state ownership. A
running relay can still write files as UID 65532. Root with only
`NET_BIND_SERVICE` cannot read those private files and will report
`open /portal-certs/identity.json: permission denied`. Use the directory
mounted by your Compose file:

```bash
docker compose stop portal &&
  sudo chown -R 0:0 ./.portal-certs &&
  docker compose up -d portal
```

To return to bridge networking, restore `ports:` and the matching small
`MIN_PORT` and `MAX_PORT` values, remove `network_mode` and `user`, and run
the same commands with `65532:65532` instead of `0:0`.

On Kubernetes, set `hostNetwork: true` in the relay chart. See
[Run the relay on the node network](/kubernetes#run-the-relay-on-the-node-network).

## Dedicated Raw TCP

Raw TCP mode allocates a public TCP port on the relay. Incoming connections to
that port are bridged to your local TCP target.

Configure the relay:

```bash
TCP_ENABLED=true
MIN_PORT=10000
MAX_PORT=20000
```

Expose your local service:

```bash
portal tcp --name myapp localhost:8080
```

The tunnel logs the assigned TCP address:

```text
INF raw transport endpoints allocated address=0x... tcp_addr=relay.example.com:12345
```

Clients connect directly to that address:

```text
relay.example.com:12345
```

No Portal client is needed on the connecting side. Any TCP client can connect.
Raw TCP mode does not add TLS, so use application-level encryption if the
protocol needs confidentiality.

## UDP Relay

UDP mode allocates a public UDP port on the relay. Datagrams are carried over a
QUIC backhaul between the relay and the tunnel process, then forwarded to your
local UDP target.

Configure the relay:

```bash
UDP_ENABLED=true
MIN_PORT=10000
MAX_PORT=20000
```

Expose your local service:

```bash
portal udp --name myapp localhost:19132
```

`localhost:19132` (or bare port `19132`) is the local UDP address that receives relayed datagrams.

The relay also needs its QUIC backhaul reachable over UDP on the public
`PORTAL_URL` port (normally `443/udp`), in addition to the lease port range.
With `ports:`, publish both. On the
[host network](#run-the-relay-on-the-host-network), the relay binds both
directly. Allow both through the firewall.

## Minecraft Server Example

This exposes a Minecraft Java Edition server running on `localhost:25565`.

Relay docker-compose snippet:

```yaml
services:
  relay:
    image: ghcr.io/gosuda/portal:latest
    network_mode: host
    user: "0:0"
    cap_drop: [ALL]
    cap_add: [NET_BIND_SERVICE]
    security_opt: [no-new-privileges:true]
    environment:
      TCP_ENABLED: "true"
      MIN_PORT: "10000"
      MAX_PORT: "20000"
```

This range has 10001 ports, so the relay runs on the host network. The state
folder must belong to root, port 53 must be free, and the lease range must be
reserved. See
[Run the Relay on the Host Network](#run-the-relay-on-the-host-network).

Expose the server:

```bash
portal tcp --name minecraft localhost:25565
```

Output:

```text
INF raw transport endpoints allocated address=0x... tcp_addr=relay.example.com:13742
```

In Minecraft, add a server with this address:

```text
relay.example.com:13742
```

The assigned port remains stable while the lease is active and held by the same
identity.

## Combining TCP And UDP

On the CLI, run separate `portal tcp` and `portal udp` processes, or define a
single combined `[[tunnels]]` entry in [`portal agent`](/portal-agent)
`config.toml` so one lease carries both a raw TCP port and a UDP relay:

```toml
[[tunnels]]
id = "game"
name = "game"
target = "localhost:25565"
tcp = true
udp = true
udp_addr = "localhost:19132"
```

This registers one lease with:

- a dedicated TCP port for `localhost:25565`
- a dedicated UDP port forwarding datagrams to `localhost:19132`

Both ports are drawn from the same `MIN_PORT` to `MAX_PORT` range on the relay.

## Limitations

- **Port range capacity**: the relay can serve at most
  `MAX_PORT - MIN_PORT + 1` concurrent TCP leases and the same number of UDP
  leases. Plan the range accordingly.
- **TCP connections**: a tunnel carries at most 128 connections at a time on
  each relay, of which one visitor address can hold 96, with 32 of them waiting to be
  connected. The limits per address do not apply when the relay sets
  [`INSPECTIONS_PER_SOURCE=0`](/configuration).
- **No TLS on raw TCP**: raw TCP mode does not add TLS. Use application-level
  encryption when the service requires confidentiality.
- **UDP max packet size**: payloads are capped at 1238 bytes in either
  direction, leaving room for a five-byte flow ID and QUIC overhead at the
  configured 1280-byte minimum packet size. Larger packets are dropped whole;
  subsequent valid packets continue.
- **UDP flow capacity**: each relay lease supports at most 1024 active flows.
  New flows are limited to 64 per second with a burst of 128. The SDK separately
  limits its local UDP sockets to 1024 per exposure. Existing flows continue
  at capacity; excess new flows are dropped. Packets received without a usable
  backhaul do not retain new relay flows.
- **Flow idle timeout**: UDP flows with no traffic for 5 minutes are cleaned up
  on the relay. Long-lived protocols should send keepalive packets if they may
  be idle.
