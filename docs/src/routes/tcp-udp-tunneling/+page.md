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
portal expose 3000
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

If the relay runs in Docker with TCP or UDP leases, use host networking. Do not
publish the lease range with `ports:`.

Docker writes NAT rules for each published port, one rule at a time. With
thousands of ports, the relay container needs many minutes to start, and Docker
repeats this work at every restart. On the host network, the relay binds 443, 53,
and each lease port itself. Docker writes no port rules, and the relay starts in
seconds.

Remove `ports:` from the relay service and add these two lines:

```yaml
services:
  portal:
    network_mode: host
    user: "0:0"
```

The relay must run as root on the host network. The image runs as a non-root
user, and Docker does not give `cap_add` capabilities to a non-root process. In
a bridge network, Docker lets any container user bind low ports. On the host
network, only root can bind 443 and 53.

The embedded DNS server binds port 53 on all host addresses. On hosts with
systemd-resolved, such as Ubuntu, the stub listener holds `127.0.0.53:53`. The
relay then fails to start with `address already in use`.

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
lease range:

```bash
echo 'net.ipv4.ip_local_reserved_ports = 40000-49000' | sudo tee /etc/sysctl.d/90-portal-relay-lease-ports.conf
sudo sysctl -p /etc/sysctl.d/90-portal-relay-lease-ports.conf
```

Replace `40000-49000` with your `MIN_PORT-MAX_PORT` range.

On the host network, the relay listens on all host addresses. Use the host
firewall to limit which networks reach the relay ports.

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
portal expose --tcp --name myapp localhost:8080
```

The relay returns an assigned TCP address:

```text
TCP port: relay.example.com:12345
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
portal expose --udp --udp-addr localhost:19132 --name myapp localhost:8080
```

`--udp-addr` is the local UDP address that receives relayed datagrams. When it is
omitted, Portal uses the primary target address. The primary positional target
is still used for stream traffic on the same lease.

The relay also needs its QUIC backhaul reachable over UDP on the public
`PORTAL_URL` port (normally `443/udp`), in addition to the lease port range.
On the [host network](#run-the-relay-on-the-host-network), the relay binds both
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
    environment:
      TCP_ENABLED: "true"
      MIN_PORT: "10000"
      MAX_PORT: "20000"
```

The host also needs a free port 53 and a reserved lease range. See
[Run the Relay on the Host Network](#run-the-relay-on-the-host-network).

Expose the server:

```bash
portal expose --tcp --name minecraft localhost:25565
```

Output:

```text
TCP port: relay.example.com:13742
```

In Minecraft, add a server with this address:

```text
relay.example.com:13742
```

The assigned port remains stable while the lease is active and held by the same
identity.

## Combining TCP And UDP

A single lease can carry both a raw TCP port and a UDP relay:

```bash
portal expose --tcp --udp --udp-addr localhost:19132 localhost:25565
```

This registers one lease with:

- a dedicated TCP port for `localhost:25565`
- a dedicated UDP port forwarding datagrams to `localhost:19132`

Both ports are drawn from the same `MIN_PORT` to `MAX_PORT` range on the relay.

## Limitations

- **Port range capacity**: the relay can serve at most
  `MAX_PORT - MIN_PORT + 1` concurrent TCP leases and the same number of UDP
  leases. Plan the range accordingly.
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
