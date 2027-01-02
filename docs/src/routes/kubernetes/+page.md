---
title: Kubernetes
description: Run the Portal relay and tunnel clients on Kubernetes with Helm charts or plain manifests.
---

# Kubernetes

Portal ships two Helm charts:

- `portal-relay` runs the relay server from the `ghcr.io/gosuda/portal` image.
- `portal-tunnel` runs a tunnel client from the `ghcr.io/gosuda/portal-tunnel`
  image and exposes an in-cluster Service through a relay.

Every tunnel client example also comes as a plain manifest, so Helm is
optional for clients. The examples live in
[`docs/static/examples/kubernetes`](https://github.com/gosuda/portal-tunnel/tree/main/docs/static/examples/kubernetes):

| Example | Shows |
|---|---|
| [`relay-embedded-dns.values.yaml`](/examples/kubernetes/relay-embedded-dns.values.yaml) | Public relay on its node's network that serves its own DNS zone and TCP/UDP leases |
| [`relay-cloudflare.values.yaml`](/examples/kubernetes/relay-cloudflare.values.yaml) | Relay with an external DNS provider |
| [`relay-private.values.yaml`](/examples/kubernetes/relay-private.values.yaml) | Relay that accepts tunnels only from your networks |
| [`tunnel.values.yaml`](/examples/kubernetes/tunnel.values.yaml), [`tunnel.yaml`](/examples/kubernetes/tunnel.yaml) | Client with an identity on a persistent volume |
| [`tunnel-replicas.values.yaml`](/examples/kubernetes/tunnel-replicas.values.yaml), [`tunnel-replicas.yaml`](/examples/kubernetes/tunnel-replicas.yaml) | Two clients serving one URL |
| [`tunnel-sidecar.yaml`](/examples/kubernetes/tunnel-sidecar.yaml) | Client as a sidecar next to the application |

Release tags publish both charts to `oci://ghcr.io/gosuda/charts`, with the
chart version equal to the Portal release. Pin `--version` to the release you
run. From a checkout, install `docs/examples/helm/portal-relay` or
`docs/examples/helm/portal-tunnel` instead.

## Prerequisites

- Kubernetes 1.26 or later, and Helm 3.8 or later for OCI charts.
- Portal v2.8.0 or later. Earlier clients ignore `--name` for an identity
  from a Secret and lack `--replica`.
- For the relay:
  - A `LoadBalancer` Service that can publish TCP and UDP on one address, or
    a node with a static public address for
    [the node network](#run-the-relay-on-the-node-network). A large TCP/UDP
    lease range needs the node network. The embedded DNS needs `53/tcp` and `53/udp`
    on the address its NS delegation points at. Without either, set
    `service.type: NodePort` and route the public ports to the node ports
    yourself.
  - That static public address, set as `env.PUBLIC_IPS`. See the next
    section.
  - A StorageClass that provides `ReadWriteOnce` volumes.

### The relay's public address

The relay publishes A and AAAA records for its public address, both from the
embedded DNS and through an external DNS provider. Set that address with
`env.PUBLIC_IPS`. It is the Service address, or the node address with
`hostNetwork`. Give at most one IPv4 and one IPv6 address, comma-separated. A
family you leave out is not published.

```yaml
env:
  PUBLIC_IPS: 203.0.113.10
```

Without `PUBLIC_IPS`, the relay asks external services which address its
outbound connections come from. On many clusters, outbound traffic leaves
through a node address or a NAT gateway, not through the load balancer, and
DNS then sends visitors and tunnel clients to the wrong address. Discovery also
needs outbound access to those services.

The chart does not copy `service.loadBalancerIP` into `PUBLIC_IPS`. That field
is deprecated, some load balancers ignore it, and behind a DNAT it is not the
public address. A change of `PUBLIC_IPS` takes effect when `helm upgrade`
restarts the pod. See [IPv4 and IPv6](/configuration#ipv4-and-ipv6) for the
full rules, including the cleanup when you drop a family.

## Install the relay

Keep the admin token out of Helm values by creating the Secret first:

```bash
kubectl create secret generic portal-relay \
  --from-literal=ADMIN_TOKEN="$(openssl rand -hex 32)"
```

Save the token in your password manager; it signs in to the admin dashboard
and the [Admin and Policy API](/api-reference/admin). Then install the chart
with a values file based on one of the relay examples:

```yaml
# relay.values.yaml
env:
  PORTAL_URL: https://portal.example.com
  PUBLIC_IPS: 203.0.113.10
existingSecret: portal-relay
service:
  loadBalancerIP: 203.0.113.10
```

```bash
helm install relay oci://ghcr.io/gosuda/charts/portal-relay -f relay.values.yaml
kubectl get service relay-portal-relay
```

With the embedded DNS, delegate the relay domain to the Service address (the
node address with `hostNetwork`) once,
as described in [DNS Configuration](/self-hosting#dns-configuration), and publish
the DS record from the startup log for DNSSEC. Follow the first certificate
issuance in the log:

```bash
kubectl logs deployment/relay-portal-relay --follow
```

The HTTPS listener opens once the first certificate is ready. The startup
probe allows ten minutes for that, and the Service sends traffic to the pod
before it is ready, so ACME DNS-01 validation can reach the embedded DNS.

### How values map to the relay

`env` holds relay environment variables: the keys of `.env.example` and the
[configuration reference](/configuration), with the relay defaults for any key
you leave out. `relay-server config --format env` prints every key. Secret
keys, such as `ADMIN_TOKEN`, `ACME_EAB_HMAC` or a DNS provider token, go in a
Secret named by `existingSecret`, or in `secretEnv` for a Secret the chart
creates.

The chart owns four keys and fails if `env` sets them. Without `hostNetwork`,
the relay listens on unprivileged ports, and the Service publishes them on the
standard ones:

| Key | Chart value | Published as |
|---|---|---|
| `SNI_PORT` | `8443` | `443/tcp`, or the port `PORTAL_URL` names |
| `EMBEDDED_DNS_PORT` | `5353` | `53/tcp` and `53/udp` |
| `HTTP_REDIRECT_ADDR` | `:8080` | `80/tcp` |
| `IDENTITY_PATH` | `/portal-certs` | the persistent volume |

With `hostNetwork`, the chart sets the standard ports instead. `SNI_PORT` is
`443` or the port `PORTAL_URL` names, `EMBEDDED_DNS_PORT` is `53`, and
`HTTP_REDIRECT_ADDR` is `:80`.

The Service publishes only what the relay serves, judged from `env`:

| Setting in `env` | Service ports |
|---|---|
| `ACME_DNS_PROVIDER` empty or `embedded` | `53/tcp`, `53/udp` |
| `HTTP_REDIRECT_ENABLED` | `80/tcp` |
| `UDP_ENABLED` | the HTTPS port over UDP for the QUIC backhaul, and each UDP lease port |
| `TCP_ENABLED` | each TCP lease port |

The Service does not publish an IVNP overlay port. With `DISCOVERY: "true"`, set
`OVERLAY_MODE: "off"`, or set a fixed `OVERLAY_LISTEN` such as `:4242` and a
public `OVERLAY_ADVERTISE`, and publish that port over TCP and UDP with your own
Service.

Lease ports keep their numbers end to end, because the relay announces them to
clients. A Service cannot declare a port range, so the chart lists each port
from `MIN_PORT` to `MAX_PORT`. Keep the range small: many load balancers limit
the ports one Service can publish. For a large range, run the relay on the node
network. Turn UDP and raw TCP on in `env`, not in the admin dashboard, so that
the Service publishes the ports.

The Service uses `externalTrafficPolicy: Local` so the relay sees visitor and
tunnel source addresses, which pre-auth limits, `INSPECTIONS_PER_SOURCE`, the
share of a tunnel's connections that one visitor can hold, and
`TUNNEL_SOURCE_CIDRS` depend on. The relay does not read the PROXY protocol; a
load balancer that rewrites source addresses hides them from the relay.

The persistent volume holds the relay identity, the ACME account and
certificates, the DNSSEC key, `policy.json`, and the static cache. Its default
size leaves room for the 1 GiB default of `CACHE_MAX_BYTES`. `helm uninstall`
keeps the volume claim, so reinstalling with the same release name reuses it.

Files go in through `extraVolumes` and `extraVolumeMounts`, for example a
Google Cloud service-account file:

```yaml
env:
  PORTAL_URL: https://portal.example.com
  ACME_DNS_PROVIDER: gcloud
  GOOGLE_APPLICATION_CREDENTIALS: /run/secrets/gcp/dns.json
existingSecret: portal-relay
extraVolumes:
  - name: gcp
    secret:
      secretName: gcp-dns
extraVolumeMounts:
  - name: gcp
    mountPath: /run/secrets/gcp
    readOnly: true
```

The same pattern mounts a custom frontend for `PORTAL_FRONTEND_DIR`.

### Run the relay on the node network

For a large lease range, set `hostNetwork: true`. The relay then binds the
HTTPS port, `53`, `80`, and each lease port on its node, and the chart creates
no Service. The relay runs as root,
because only root can bind ports below 1024 on the node network. Kubernetes
rejects the unprivileged-port sysctl for such a pod, and capabilities do not
reach a non-root process.

Charts up to v2.9.0 have no `hostNetwork` value. They render a Service even
when you set it, and `helm lint --strict` passes. Use a chart from a later
release.

```yaml
env:
  PORTAL_URL: https://portal.example.com
  PUBLIC_IPS: 203.0.113.10
  TCP_ENABLED: "true"
  UDP_ENABLED: "true"
  MIN_PORT: "40000"
  MAX_PORT: "49000"
existingSecret: portal-relay
hostNetwork: true
nodeSelector:
  kubernetes.io/hostname: relay-node
```

Run one relay on the node that owns `PUBLIC_IPS`, and pin it there with
`nodeSelector`. A DaemonSet does not work. The relay keeps its state on one
`ReadWriteOnce` volume, and DNS publishes one address. If the node fails, the
relay can move only when the public address and the volume can move too. For
failover, use an address that moves between nodes, such as a floating IP, and
select the node by a label that follows that address.

Prepare the node and the namespace before you install:

- The namespace must allow the Pod Security level `privileged`. The levels
  `baseline` and `restricted` refuse a pod with `hostNetwork` and host ports.
  Without `hostNetwork`, the relay pod passes both levels.
- The HTTPS port must be free on the node, and port `80` with
  `HTTP_REDIRECT_ENABLED`. An ingress controller often holds both.
- If the relay serves embedded DNS on port `53`, that port must be free. On
  hosts with systemd-resolved, turn off its stub listener.
- Reserve the lease range from the node's ephemeral ports with
  `net.ipv4.ip_local_reserved_ports`, and keep the entries that the list
  already has. A pod on the node network cannot set this sysctl.
- Allow the HTTPS port over TCP, the same port over UDP (normally `443/udp`)
  for UDP leases, `53/tcp` and `53/udp` for embedded DNS, `80/tcp` for HTTP
  redirects if enabled, and the lease range through the node firewall.

[TCP/UDP Tunneling](/tcp-udp-tunneling#run-the-relay-on-the-host-network) has
the commands.

### Move a release to the node network

A release that publishes its lease range on the Service can move to the node
network. A relay without `hostNetwork` runs as UID 65532 and writes state files
that only this user can read. On the node network, the relay runs as root with
only `NET_BIND_SERVICE`, so it cannot read these files.

Delete the relay Deployment, and wait until its pod is deleted. The volume
claim stays, and `helm upgrade` creates the Deployment again in full. Do not
scale the Deployment to 0 instead. With Helm 4, `helm upgrade` then stops on a
conflict with `kubectl` over `.spec.replicas`. With Helm 3, the upgrade patch
matches container ports by number only. It can then drop the UDP ports that
share a number with a TCP port.

Before stopping the relay, prepare the node as above, check that it can mount
the existing volume, and set `hostNetwork: true`, `nodeSelector` and the node's
public address in `env.PUBLIC_IPS` in `relay.values.yaml`. If you use
`persistence.existingClaim`, substitute its name below.

Wait for the old pod to exit before changing ownership: two pods on one node
can mount the same `ReadWriteOnce` volume. If deletion, waiting or the
ownership change fails, stop and resolve the error before continuing.

```bash
kubectl delete deployment relay-portal-relay --cascade=foreground --wait=true --timeout=120s &&
kubectl wait --for=delete pod -l app.kubernetes.io/name=portal-relay,app.kubernetes.io/instance=relay --timeout=120s &&
kubectl run relay-state-owner --rm -i --restart=Never --image=busybox --overrides='{
  "spec": {
    "containers": [{
      "name": "chown", "image": "busybox",
      "command": ["chown", "-R", "0:0", "/state"],
      "volumeMounts": [{"name": "state", "mountPath": "/state"}]
    }],
    "volumes": [{"name": "state", "persistentVolumeClaim": {"claimName": "relay-portal-relay"}}]
  }
}'
```

After the ownership pod succeeds, upgrade the release:

```bash
helm upgrade relay oci://ghcr.io/gosuda/charts/portal-relay -f relay.values.yaml
```

The upgrade deletes the Service and its load balancer address. Point the glue
records of the NS delegation at the node address.

### Move a release back to a Service

**Before deleting the Deployment**, restore your Service values in
`relay.values.yaml`. Set `hostNetwork: false` and reduce `env.MIN_PORT` and
`env.MAX_PORT` to a range the Service can publish, for example `"40000"` and
`"40009"`. Check available NodePorts and the load balancer's port limit,
including HTTPS, QUIC, DNS and redirects. The `40000-49000` example needs
9,001 distinct lease ports, more than the default Kubernetes NodePort range
(`30000-32767`) provides. A `LoadBalancer` Service uses NodePorts by default.

While the relay is still running on the node, check the proposed Service
against the API server. Use the same chart version and namespace as the
upgrade:

```bash
helm template relay oci://ghcr.io/gosuda/charts/portal-relay -f relay.values.yaml --show-only templates/service.yaml |
  kubectl create --dry-run=server -f -
```

Do not proceed if the check fails. A dry run does not reserve ports or
provision a load balancer. Confirm provider limits separately.

Repeat the deletion, wait and ownership commands above with `65532:65532` in
place of `0:0`, then run `helm upgrade` with the checked values. The new
Service can get a different load balancer address. Update `env.PUBLIC_IPS`
and the delegation's glue records to match it, and apply any values change
with `helm upgrade`.

## Run a tunnel client

The client needs an identity, which owns its URLs. Choose where it lives:

- **On a persistent volume.** This is the chart default: the client creates
  an identity on first start and keeps it on the volume. It suits a single
  replica.
- **In a Secret.** Several clients and sidecars need this, because clients
  serve one URL together only when they share an identity.

To create an identity for a Secret, generate a private key and a token secret:

```bash
cat > identity.json <<EOF
{"private_key": "$(openssl rand -hex 32)", "token_secret": "$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')"}
EOF
kubectl create secret generic my-app-identity --from-file=identity.json
```

The client derives the address and public key from the private key. The
token secret keeps the tokens derived from the identity the same in every
replica and across restarts; without it, each process generates its own. An
`identity.json` that `portal http` created elsewhere works too, and keeps
that service's URLs.

### With the chart

```bash
helm install my-app-tunnel oci://ghcr.io/gosuda/charts/portal-tunnel -f tunnel.values.yaml
```

| Value | Effect |
|---|---|
| `protocol` | Tunnel protocol command: `http` (default), `tcp`, or `udp` |
| `target` | Address to expose, such as `my-app.default.svc.cluster.local:8080` |
| `name` | Service name for the short URL (`--name`). Optional for Keyless HTTP; a random name is chosen when the pod starts. The chart requires this value when `replicaCount` is above 1 |
| `relays` | Relay URLs (`--relays`) |
| `args` | Other `portal http|tcp|udp` flags, such as `--discovery=false` or `--auth` |
| `env`, `secretEnv`, `existingSecret` | Environment variables read by the tunnel command; secret ones, such as `AUTH_OIDC_CLIENT_SECRET`, go in a Secret |
| `identity.existingSecret`, `identity.key` | Secret holding the identity JSON, passed as `IDENTITY_JSON` |
| `replicaCount` | Clients serving the URL; more than one adds `--replica` and requires both `name` and `identity.existingSecret` |
| `persistence` | Volume for a generated identity; unused with `identity.existingSecret` |
| `health` | Process liveness probe at `/healthz`. `health.enabled` defaults to `true` and `health.port` to `9090`. |

Several clients share one URL in HTTP replica mode (`--replica`), and the
relay spreads new connections among them. Without it, each registration
replaces the leases of the same identity. Replica mode needs a relay that
supports it, and rules out dedicated TCP/UDP ports, the relay cache, overlay,
email and SAML authentication, and paid Nano routes; see
[HTTP Replicas](/api-reference/sdk#http-replicas). The chart adds `--replica`
when `replicaCount` is above 1. If something else scales the Deployment, such
as an autoscaler, add `--replica` to `args`.

With an identity on a volume, the Deployment uses the `Recreate` strategy.
With an identity Secret, a rolling update starts the new client before the old
one stops: in replica mode both serve the URL meanwhile, and a single client
hands its lease over to the new one. A client registers a few seconds after
it starts and has no readiness check for that, so the chart sets
`minReadySeconds: 10` to keep the old client running until then. Set it on
your own Deployments too, as the plain examples do. A single client can still
drop a few requests around the handover; with `replicaCount: 2`, another
client serves the URL throughout a rollout.

### Without Helm

[`tunnel.yaml`](/examples/kubernetes/tunnel.yaml) and
[`tunnel-replicas.yaml`](/examples/kubernetes/tunnel-replicas.yaml) are the
same deployments as the chart examples. Edit the target, name and relay, then
apply them:

```bash
kubectl apply -f tunnel.yaml
```

[`tunnel-sidecar.yaml`](/examples/kubernetes/tunnel-sidecar.yaml) runs the
client in the application's pod, so it reaches the application on
`127.0.0.1` and scales with it in replica mode. It has no chart form, because
a chart cannot add a container to another workload.

### Find the URL

The client logs the URL on the line that starts with `service ready at`:

```bash
kubectl logs deployment/my-app-tunnel-portal-tunnel | grep "service ready at"
```

A relay in `manual` approval mode holds a new client until an admin approves
it; the client logs `waiting for relay approval` meanwhile. A relay with
`TUNNEL_SOURCE_CIDRS` answers `403 source_not_allowed` to other networks. See
[Private relay](/self-hosting#private-relay).

## Operations

**Upgrades.** Relays and tunnel clients must speak the same tunnel protocol
version, so upgrade both charts to the same release, the relay first; see
[Upgrading](/deployment#upgrading). Each chart version installs the matching
image tag. The relay runs one pod on a `ReadWriteOnce` volume, so
`helm upgrade` stops it before the new pod starts, and tunnels reconnect once
the new pod listens. For replacement without that gap, see
[Relay Replacement](/relay-replacement).

**Backups.** Back up the relay volume with your volume snapshot tooling.
Losing it means a new relay identity, a new ACME account and new certificates,
and losing `dnssec-csk.json` breaks DNSSEC until the parent zone gets the new
DS record. Back up each client identity Secret, or the client volume; a new
identity is a different owner to the relay, and URLs tied to the old one do
not follow it.

**Admin token rotation.** Update the Secret, then restart the relay:

```bash
kubectl create secret generic portal-relay \
  --from-literal=ADMIN_TOKEN="$(openssl rand -hex 32)" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl rollout restart deployment/relay-portal-relay
```

A token in `secretEnv` changes with `helm upgrade`, which restarts the relay
by itself.

**Metrics.** With the Prometheus Operator, `podMonitor.enabled` on the relay
chart scrapes `/api/admin/metrics` with the admin token and the relay host as
TLS server name. The client no longer serves Prometheus metrics. When upgrading,
replace `metrics.enabled` and `metrics.port` with `health.enabled` and
`health.port`, remove `metrics.podMonitor`, and upgrade the client image and
chart together. The
[observability example](https://github.com/gosuda/portal-tunnel/blob/main/docs/examples/observability/README.md)
includes a Grafana dashboard for the relay metrics.

**Leases.** Approve, deny and limit tunnels in the admin dashboard at the
relay URL, or through the [Admin and Policy API](/api-reference/admin).

## Troubleshooting

**The relay pod restarts during its first start.** The HTTPS listener waits
for the first certificate. Check the log for DNS-01 errors, check the NS
delegation with `dig NS portal.example.com`, and check that `53/udp` and
`53/tcp` reach the pod.

**Names resolve to the wrong address.** Set `env.PUBLIC_IPS` to the Service
address, or to the node address with `hostNetwork`. See [The relay's public address](#the-relays-public-address). The
relay logs the addresses it publishes, and whether they come from
`PUBLIC_IPS` or from discovery, on the line `published relay address records`.

**The Service has no address, or lacks the UDP ports.** Some load balancers
cannot mix TCP and UDP on one Service, or need an annotation for it. Check
`kubectl describe service` for events from the cloud provider.

**The relay sees node addresses instead of visitor addresses.** Keep
`externalTrafficPolicy: Local`, and use a load balancer that passes source
addresses through. If you cannot, set `INSPECTIONS_PER_SOURCE` to `0` in `env`,
or the relay treats all visitors as one.

**Lease ports are unreachable.** Make sure that UDP and TCP are on in `env`.
Without `hostNetwork`, check that the load balancer accepted every port of the
range. With `hostNetwork`, check that the node firewall allows the range.

**The client runs but never logs `service ready at`.** The liveness probe
checks only `/healthz`, so a client waiting for relay approval stays
`Running`. Look for `failed permanently` in the client log; the error before
it names the cause, such as `hostname conflict`. An
unnamed client with `--tls-auto` on a relay that does not issue tenant
certificates logs the warning `tenant_issuance_disabled` instead.

**The relay or client cannot write its volume.** Both run as UID and GID
65532 and rely on `fsGroup`. With a storage driver that ignores `fsGroup`,
give the volume to 65532 before the first start. With `hostNetwork`, the relay
runs as root and needs a volume that root owns. See
[Move a release to the node network](#move-a-release-to-the-node-network).
