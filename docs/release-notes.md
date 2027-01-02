## Breaking URL and cache contract

Only friendly aliases and negotiated Local TLS canonical URLs remain. Old
`<address>.<root>`, `<name>-<address>.<root>`, and `<hash>--<address>.<root>`
canonical URLs, `legacy_canonical_hostname`, and `LegacyURL` are removed with
no redirects. The tunnel protocol remains `10`.
SDK v2.6.1 to v2.7.4 require the removed canonical field even when callers use
only an alias. They pass protocol negotiation but cannot complete registration
with the current response contract. Keeping protocol 10 preserves main's
version negotiation behavior; it does not repair this existing limitation. See
[the compatibility matrix and rollout](maintainer/sdk-compatibility.md).
Dedicated raw TCP/UDP addresses use the relay control hostname.

`--cache` / `--cache-ttl` now target the currently granted friendly alias and
can coexist with canonical Local TLS. An absent alias makes caching unavailable.
Alias reassignment detaches old snapshots and publication credentials before
the new owner is served. Canonical URLs remain ciphertext passthrough even
when offline and never fall back to cached content.

# Release notes

## Unreleased

### Breaking change: tunnel liveness replaces client metrics

`portal expose` no longer exports Go and process metrics. Replace `--metrics-addr`
with `--health-addr` and point liveness checks at `/healthz` instead of `/metrics`.
The endpoint is off by default and does not indicate relay readiness.
Upgrade the tunnel image and manifests together. For Helm, rename `metrics.enabled`
and `metrics.port` to `health.enabled` and `health.port` and remove
`metrics.podMonitor`. Relay metrics at `/api/admin/metrics` are unchanged.

### Windows installs portal where only administrators can change it

`install.ps1` now puts `portal.exe`, and `portal-desktop.exe` when you opt in,
in `%ProgramFiles%\Portal\bin` and adds that directory to the `PATH` of the
machine. Run it in PowerShell run as administrator. It downloads and checks the
programs in a directory that only administrators can change, not in the
temporary directory of the user. Older installers put `portal.exe` in
`%LOCALAPPDATA%\portal\bin`, where any program of the user can replace it, and
`portal agent run` from an elevated terminal registered that file as a
LocalSystem service. The installer moves such an installation: it points its
agent service at the new CLI, installs Portal Desktop in Program Files when the
old installation has it, removes the old directory from the `PATH` of the user,
and warns about the remaining user-controlled programs and Start menu shortcut
for their owner to remove. The elevated installer never deletes those
user-controlled paths itself.

On Windows, `portal agent run` installs the service only from the CLI in
`%ProgramFiles%\Portal\bin`, Portal Desktop uses only that CLI, and
`portal update` updates only that CLI from a terminal that runs as
administrator.

### Portal Desktop: a desktop window for the agent

Portal Desktop shows the tunnels that the Portal agent runs. It adds, changes,
and removes them through the local Control API of the agent, as
`portal agent dashboard` does. It shows relay approval, failures, and
certificate errors, copies URLs and TCP addresses, and opens `http` and `https`
URLs in the browser. It sends desktop notifications. On macOS and Windows, it
stays in the tray. Closing or quitting it leaves the agent and its tunnels
running.

If the agent is not running, Portal Desktop offers to set it up. After you
agree, it creates an agent config without tunnels when there is none, and runs
`portal agent run`, which installs the agent as a service of the OS.

On macOS and Linux, "Open Portal Desktop at login" has the system open Portal
Desktop hidden at each login, for the same agent. The setup turns it on. If the
agent has not answered one minute after such a start, Portal Desktop sends one
notification. Turning the switch off removes only the login item, and the agent
keeps starting its tunnels. Windows does not offer the switch yet, because an
app that Windows opens at login cannot read the agent service.

Portal Desktop is opt-in. `install.sh --with-gui` and
`PORTAL_WITH_GUI=1` for `install.ps1` install it with the CLI from one release,
and verify each download with its own SHA-256 sidecar. `portal gui` opens it.
`portal update` updates it with the CLI, and a CLI-only installation stays
CLI-only. `portal update --cli-only` updates the CLI alone. The install script
of a relay installs only the CLI. Releases publish `portal-desktop-*` assets
for macOS, Windows, and Linux on amd64 and arm64, in a job after the CLI
assets, so a failed desktop build does not hold back the CLI. The desktop is a
Go module of its own, so the CLI, the SDK, the relay, and the container images
do not depend on its GUI libraries. See [Portal Desktop](/portal-desktop).

The terminal dashboard now keeps the port of a relay URL that it opens.
`portal agent dashboard` without `--config` reads the state directory from the
default agent config when one exists. `/agent/status` reports a relay from the
tunnel config that was disconnected with the state `disconnected`, so the
dashboard and Portal Desktop can connect it again. The CLI writes its logs
without colors when the output is not a terminal, for example in service logs.
On macOS, `portal agent run` starts the agent service again after
`portal agent stop`, which disabled its launchd label.

## v2.9.1

### Relay: failed admin guesses block their address

After ten wrong admin tokens in a row from one address, the relay answers `429`
to that address for some seconds, also when a later token is right. Someone who
keeps guessing keeps the block in place. Behind a TCP proxy, all visitors share
the address of the proxy, so this can lock you out.

A token of 32 or more characters still works during the block, so it must be
random. If yours is shorter or is a phrase, replace `ADMIN_TOKEN` with the output
of `openssl rand -hex 32`.

### Relay: large TCP/UDP lease ranges can run on the host network

The bundled `docker-compose.yml` keeps bridge networking and the `40000-40009`
lease range by default. Existing deployments that publish those ten ports
need no change. For a large range, host networking avoids the startup delay
of creating a Docker NAT rule for each port.

To opt in, remove `ports:`, uncomment `network_mode: host` and `user: "0:0"`,
and set the range explicitly in `.env`, for example `MIN_PORT=40000` and
`MAX_PORT=49000`. Prepare the host firewall and reserve the range before
starting the relay. Stop the relay before giving its state folder to root. See
[TCP/UDP Tunneling](/tcp-udp-tunneling#run-the-relay-on-the-host-network).

The relay chart has a new `hostNetwork` value for a large lease range. With
it, the relay binds its ports on its node, and the chart creates no Service.
Before switching back to a Service, shrink the lease range to fit the cluster
and load balancer. Charts through v2.9.0 do not have this value. See
[Run the relay on the node network](/kubernetes#run-the-relay-on-the-node-network).

### Go packages: some exported names changed

| Package | v2.9.0 | v2.9.1 |
| --- | --- | --- |
| `portal` | `BPSManager.SetIdentityBPS` | `BPSManager.SetServiceIdentityBPSLimits`, which sets all limits at once |
| `portal` | `OverlayConfig.CarrierFactory` | Removed |
| `portal/overlay` | `Carrier`, `CarrierFactory`, `Config.CarrierFactory` | Removed |
| `portal/overlay` | `Runtime.HandleConnect` returns three values | Returns two, without the service key |
| `portal/ivnpnet` | `Node.ListenAddrs`, `Node.NotifyNetworkChange`, `Node.UpdateAdvertisedAddrs` | Removed |
| `portal/localtls` | `Client.TenantCertPool` | Removed |
| `utils` | `HTTPDoJSON` | Removed |
| `utils` | `RandomServiceName` | Moved to `portal/namespace` |

The `sdk`, `sdk/appauth` and `types` packages have no incompatible change.

## v2.9.0

### Relay: the overlay starts with discovery, and `IVNP_CONFIG` is removed

A relay with `DISCOVERY=true` now joins the public IVNP overlay when it starts,
because `OVERLAY_MODE` defaults to `auto`. It carries traffic for other routers,
up to 512 tunnels and 1 MiB/s. Set `OVERLAY_MODE=off` before the upgrade to keep
the overlay off. A relay without discovery does not change.

The `OVERLAY_*` settings replace `IVNP_CONFIG` and `--ivnp-config`. A relay that
still has `IVNP_CONFIG` set does not start; the error names the new settings. An
embedder of `portal.Server` sets `ServerConfig.Overlay` instead of
`ServerConfig.IVNPConfigPath`.

The overlay advertises the address in `PUBLIC_IPS` when `OVERLAY_ADVERTISE` is
empty. If that address is private, the relay does not start while the overlay is
on. Set `OVERLAY_MODE=off`, or set `OVERLAY_ADVERTISE` to a public address.

### Relay: managed certificates use RSA-4096

A relay that gets its certificate through ACME now requests an RSA-4096 key. If
its current certificate has a shorter RSA key than 3072 bits or an ECDSA P-256 or
P-224 key, the relay orders a replacement 24 hours after it starts and serves the
current one until then. The order counts toward the limits of your CA, and the
public key changes, so update any key pin. The relay does not replace certificate
files that you supply.

A new certificate for a local relay, such as `https://localhost`, uses ECDSA
P-384. Clients up to v2.8.0 refuse it with `unsupported ECDSA curve: P-384`.
Update those clients. A local relay that already has a certificate keeps it until
it is due for renewal.

A tunnel with `--tls-auto` that still has an ECDSA P-256 key gets a new P-384 key
at its next certificate renewal. Update any pin of the tunnel's own key.

### Relay and SDK: one visitor address holds at most 96 connections of a tunnel

One IPv4 address or IPv6 /64 now holds at most 96 of the 128 connections of a
tunnel, and at most 32 of them may wait for a reverse session. The relay closes
connections above that and logs a warning at most once a minute per tunnel. The
other 32 connections stay available to other visitors. A tunnel whose replicas
are all full now refuses new connections at once instead of after 10 seconds.
Connections to a tunnel's raw TCP port count as well, so a large connection pool
at one address can hold 96 of them instead of 128. If it opens more than about
32 at the same moment, the relay can close some of the new ones.

One address also holds at most 512 of the 1024 tunnel connections of a relay,
over all its tunnels and including raw TCP ports. Relays with
`INSPECTIONS_PER_SOURCE=0` have neither limit.

The SDK no longer limits new visitor connections to about 20 per second for the
whole tunnel, and a visitor that stalls its TLS handshake no longer occupies a
reverse session. It proxies up to 128 connections for each relay instead of 128
in total. When it is full, it makes room for a new visitor by ending a
connection whose visitor has closed its side, or else one whose request has been
stuck at your service for a second. This includes raw TCP connections. Update
both sides, the relay first: a new client can ask an old relay for more
signatures at once than it accepts.

The default of `INSPECTIONS_PER_SOURCE` rises from 16 to 32, because a tunnel
client can now open about 16 connections to the relay at once.
`docker-compose.yml` now passes this variable to the container; add that line if
you keep your own copy. An `.env` made from an earlier `.env.example` contains
`INSPECTIONS_PER_SOURCE=16`, which Compose ignored until now. Change it to `32`.

If something in front of the relay hides visitor addresses, set
`INSPECTIONS_PER_SOURCE=0` before you upgrade. With any other value, including
the default, all visitors behind it now share the connections of one address.
This can be a TCP proxy, a load balancer, or a container runtime that forwards
ports through a proxy, such as rootless Docker or Podman, or Docker for IPv6
visitors of a container without IPv6. The address in the relay's warning shows
it: a proxy, gateway, or node address instead of a visitor's. Many real visitors
behind one address, such as an office or a mobile network, also share these
limits.

### SDK and agent: a denied registration reports `refused`

When a relay denies or bans a registration, `RelayStatus.Approval` is now
`refused`, and `/agent/status` reports `approval` `refused` for that relay.
Before, only `state` `failed` and `failure` `terminal` were set, so the
dashboard showed `failed`, not `refused`. The refusal stays terminal: the
listener does not register again. The relay sends no retry delay for a
denial, and each new registration spends the pre-auth budget of the source.
After the relay operator lifts the denial or ban, connect the relay again or
restart the exposure.

### Agent: tunnels with an invalid name or target port are not saved

`POST /agent/tunnels` now refuses a tunnel whose name is longer than 63
characters or whose target port is not a number from 1 to 65535. Before, the
agent saved the tunnel to `config.toml`, and the tunnel failed when it started.
Now the request fails and the file does not change. A host without a port, such
as `abc`, still resolves to `abc:80`.

The check is part of the tunnel validation, so it also covers `udp_addr`,
`config.toml`, and `portal expose`. The check follows the tunnel mode. An HTTP
tunnel, for example one with `inspect` or application auth, reads its target as
an HTTP upstream, so a target URL with a base path or a query still works. A
stream, TCP, or UDP tunnel reads its target as an address, so a target URL with
a path, a query, or a fragment now fails when the file loads. Before, it failed
when the tunnel started. An agent whose `config.toml` holds an invalid tunnel no
longer loads the file. Correct or remove that tunnel.

`sdk.NewHTTPRoutes` also refuses an upstream URL whose port is not a number
from 1 to 65535. Before, the route accepted it, and each proxied request failed.

### Agent: metadata keys in `config.toml` are lower case

The agent now writes the metadata keys as `description`, `owner`,
`thumbnail`, `tags`, and `hide`, as documented. Before, it wrote `Description`,
`Owner`, `Thumbnail`, `Tags`, and `Hide`, and it wrote them for every tunnel,
even when they were empty. A file with the capitalized keys still loads, and
the next save writes them in lower case. The JSON fields and the relay wire
format do not change.

### Relay and SDK: discovery protocol 10

Relays and clients on discovery protocol 9 (v2.8.0) and 10 do not discover each
other. Tunnels keep protocol 10, so a client still connects to a relay that you
name or that is built in. A v2.8.0 client that is already running and that chose
its relay itself leaves the relay within about 5 minutes of the relay's upgrade.
After a restart it uses the relay again only if the relay is built in. For any
other relay, name the relay or upgrade the client.

Relay peers use yamux on IVNP port 4018. Upgrade relay peers and clients that use
automatic discovery or overlay gateways before moving overlay traffic. See the
[deployment compatibility notes](maintainer/sdk-compatibility.md#deployment-compatibility).

### Tunnel: Direct Connect and `portal connect`

`portal expose --direct` also publishes the service over the IVNP overlay, next to
its HTTPS URL. `portal connect <target>` opens a local TCP or UDP port to such a
service. The relay publishes a signed statement of the direct address with the
tunnel's metadata. `--direct` cannot be combined with `--cache`.

### Tunnel: `--overlay-require`

With `--overlay-require` (`OVERLAY_REQUIRE`, `sdk.WithOverlayRequire`) the tunnel
uses only the overlay to reach a relay. If the overlay is not available there, the
tunnel fails on that relay instead of falling back to a direct connection. It
cannot be combined with `--udp` or `--replica`.

### Tunnel: an invalid environment value stops `portal expose`

A setting with an invalid value, such as `UDP_ENABLED=yes`, now stops
`portal expose` with `invalid environment configuration`. Before, the value was
ignored.

### Tunnel: routed HTTP paths keep their trailing slash

With `--http-route`, `--auth`, or `--inspect`, the tunnel forwarded `/docs/` as
`/docs`. An app that redirects to the path with a slash then redirected forever.

### Compose and Helm: settings that did not reach the relay

`docker-compose.yml` now passes the `PREAUTH_*` and `X402_*` settings,
`TENANT_CERTIFICATES`, and `TENANT_ISSUANCE_STATE_DIR` to the container. Values in
your `.env` that Compose ignored before now take effect. The relay does not start
with `X402_ENABLED=true` and no valid Sui `X402_PAY_TO`, or with
`TENANT_CERTIFICATES=true` and no usable `TENANT_ISSUANCE_STATE_DIR`.

The Helm charts write large integers without an exponent. Before, `1048576`
reached the container as `1.048576e+06`. The tunnel chart no longer requires
`name` for an HTTP service, but it does for `replicaCount` above 1.

### SDK: Go 1.27.4 and a removed constant

The Go module needs Go 1.27.4. `types.OverlayStreamPort` is removed, because relay
peers now use `types.OverlayMuxPort`.

### Default HTTP exposures get a random service name

`portal expose 3000` without a service name or Local TLS flags chooses a random
ordinary service name, producing a Keyless URL such as
`https://sunny-otter-k7m2q6rt3vx5z4ab.<relay-root>/`. The SDK generates the name
with an 80-bit CSPRNG suffix and uses the existing named-service registration,
ownership, and routing contract. No new protocol field or reserved name shape
is needed. The signing key is unchanged; the service name is kept in memory.
The exposure retains its name across reconnects and listener recreation. Before
first readiness, a hostname conflict chooses a fresh name for all relays, up to
four draws. Once any relay is ready, the name is fixed for the rest of the run;
a later conflict fails only that relay, even while all other relays are offline.
No tenant certificate order is needed. Use `--name` for a URL that survives
restarts. Keyless HTTP replicas without a name are rejected; supply the same
explicit name and signing identity on every replica. Unnamed Local TLS keeps the
canonical `default.<address>.<relay-root>` and fail-closed behavior; raw TCP/UDP
leases retain their supplied service names.

## v2.8.0

### Relay: a per-source budget for ClientHello inspection

`--inspections-per-source` (`INSPECTIONS_PER_SOURCE`, default `16`) bounds the
public sockets one IPv4 address or IPv6 /64 can hold while the relay waits for
their TLS ClientHello, inside the existing 128-socket budget. Over the budget,
the relay closes the new connection. Behind a TCP proxy every visitor shares
the proxy's address: set `0` there and limit clients at the proxy. An embedder
of `portal.Server` sets `ServerConfig.InspectionsPerSource`; zero keeps the old
behavior.

### Kubernetes: Helm charts for the relay and the tunnel client

`docs/examples/helm/portal-relay` runs the relay and `docs/examples/helm/portal-tunnel` runs
a tunnel client for an in-cluster Service. Release tags publish both to
`oci://ghcr.io/gosuda/charts` with the release version. Example values files
and plain client manifests are in `docs/static/examples/kubernetes`. Set
`env.PUBLIC_IPS` to the relay Service address so DNS points at it. See
[Kubernetes](/kubernetes).

### Relay: `PUBLIC_IPS` sets the addresses published in DNS

`PUBLIC_IPS` (`--public-ips`) lists the relay's public IPv4 and/or IPv6
address, at most one per family. When it is set, the relay publishes exactly
these addresses in A and AAAA records for the apex, the wildcard, and tracked
ENS hostnames, and no longer asks external services for the address of its
outbound connections. Use it behind a load balancer, a NAT gateway, a floating
IP, or a DNAT rule, where that outbound address is not the one clients reach.
A family left out of the list is not published, and existing records of that
family at an external provider stay until you remove them. Empty, the default,
keeps discovery. The relay now logs the addresses it publishes and their
source. See [IPv4 and IPv6](/configuration#ipv4-and-ipv6).

### Agent: relay status and configuration compatibility

`/agent/status` now reports relay `state` (`ready`, `connecting`, or `failed`)
and optional `failure` instead of the `connecting` boolean. Scripts should use
`state == "connecting"` for that check. The previously unpopulated `explicit`,
`bootstrap`, `banned`, `supports_udp`, and `supports_tcp` fields are removed.
Stopped or retrying tunnels return no historical relay entries. A running
tunnel's failed relays remain removable with **Disconnect** in the dashboard.

HTTP route `methods` now rejects empty or whitespace-only entries, including
entries on free routes. Previously those entries could disappear during
normalization; on a paid route, an emptied list charged every method. Before
upgrading, replace blank entries with the intended methods, or remove `methods`
entirely when no method filter is needed. Free routes must omit `methods`.
One invalid saved route prevents the entire agent configuration from loading,
so correct it in the TOML configuration before restarting the upgraded agent.

Discovery announcement attempts, including network failures, now log at debug
level. An unreachable bootstrap target does not emit a warning every poll.

### Tunnels: several HTTP clients for one service URL

HTTP tunnels can now opt into replica mode with `portal expose --replica`,
`replica = true` in an agent tunnel, or `sdk.WithReplicas()`. Clients that hold
the same identity then serve one public URL, and the relay spreads new TLS
connections among them. Without the option, registration still replaces every
lease of the identity. Replica mode needs a relay that advertises it, and it
rejects dedicated TCP/UDP ports, relay cache, overlay, email/SAML authentication
and paid Nano routes. Replicas share the identity's policy and bandwidth limit,
so adding a replica does not add bandwidth. See
[HTTP Replicas](/api-reference/sdk#http-replicas).

The relay now issues an alias ownership epoch, and application auth binds alias
sessions and sign-ins to it. After the relay and the tunnel are upgraded,
visitors on an alias sign in again once. Sessions on the address-bound URL are
not affected. A Go program that builds `appauth.PublicHost` itself must pass
`RelayStatus.AliasEpoch` as `Epoch` for the alias.

### Relay: accept tunnels only from your networks

`TUNNEL_SOURCE_CIDRS` lists the networks that may register tunnels. A tunnel from
anywhere else gets `403 source_not_allowed` when it registers or renews, before
the relay spends any pre-auth budget on it, and the SDK stops using that relay.
Visitors are not affected, and the list applies under either approval mode, so a
private relay can stay on `auto`. Empty, the default, accepts every network as
before, and a value that names no network stops the relay at startup. Behind a
reverse proxy the list needs `TRUST_PROXY_HEADERS` and `TRUSTED_PROXY_CIDRS`, or
every tunnel appears to come from the proxy, and the proxy must write
`X-Forwarded-For` and `X-Real-IP` itself, or a client can choose a listed
address. The `starting relay server` log line shows the list as
`tunnel_source_cidrs`. An older relay ignores the setting, so a downgrade
accepts every network again. See
[Accept tunnels only from your networks](/self-hosting#accept-tunnels-only-from-your-networks).

### Local relay: a certificate Safari can trust

A local relay's self-signed certificate is now valid for 825 days instead of ten
years, because Apple platforms refuse a longer one even when it is trusted. On
its next start, a relay replaces a stored certificate that is valid for longer,
such as the ten-year one, or that expires within 30 days, so a browser that
trusted the old certificate must trust the new one. Apple platforms also refuse
the `*.localhost` wildcard, so to open local tunnels in Safari, set `PORTAL_URL`
one label deeper, such as `https://portal.localhost`.

## v2.7.3

### Application auth: a tunnel answers only for hosts it holds

The sign-in gate now answers `421` to a request for a host the tunnel does not hold
now, for every provider. A session on an alias lasts as long as the tunnel keeps
holding that alias: after a restart, or after the tunnel registers again, such as
after a network drop or a laptop sleep, visitors on the alias sign in again. A
sign-in that began before then does not finish. Sessions on the address-bound URL
keep working through all of these. A credential outlives a restart on either host,
so issue it for the address-bound URL. While the tunnel registers again, a request
on a connection that outlives the lease gets `421`, so a client should retry it.

In Go, `RelayStatus.AliasSince` says when the exposure came to hold its alias, and
`Config.PublicHosts` gives the gate its hosts. It replaces `Config.PublicURLs` from
v2.7.2, so an embedder must rename the field and return dated hosts, and it now
applies to every provider. Set it whenever the gate serves an exposure: without it
the gate believes the `Host` of a request.

## v2.7.2 and earlier

### Relay: a budget for unapproved leases

An unapproved lease routes nothing, but it holds an alias, a port, and capacity.
`--unapproved-leases-per-source` (`UNAPPROVED_LEASES_PER_SOURCE`, default `64`)
bounds how many such leases one IP can hold. Over the budget, registration gets
`429 rate_limited` and the SDK retries every 5 minutes. Approved identities never
count, and this budget never refuses them. `0` turns the bound off.

An embedder of `portal.Server` with its own mux must follow two changes:
`HandleRegister` no longer takes an address, because a lease belongs to the source
that asked for its challenge, and `RefuseChallengeOverBudget` must be called after
the access decision for the limit to apply.

### Tunnels report the approval wait

On a `manual` relay, a tunnel now tells you when the relay does not route it.
`RelayStatus.Approval` is `pending` or `refused`, the `relay_status` log event
has the same `approval` field, and `/agent/status` reports it per relay. The
dashboard shows `waiting` or `refused`. While it is set, the status carries no
URL and no raw address.

A revoke, denial, or ban used to leave the tunnel `ready` while nothing routed.
The relay now closes the lease's idle reverse streams, so every SDK version
leaves `ready` at once. A denied or banned lease gets the new `lease_denied`
code on reverse connect. `lease_rejected` keeps meaning not approved yet. The
browser SDK cannot read these refusals, so a revoked lease there registers again
on each retry until the relay approves it.

Raw TCP and UDP tunnels now log `raw transport endpoints allocated` when a
reverse stream opens, not at registration. Automation that reads this line as
ready now waits for approval, which is what it needed.

In Go, `portal.Server.SetServiceIdentityRoutable` is now
`SetServiceIdentityAccess` and takes a `types.LeaseAccess`.
`SetIdentityRoutable` is gone.

### Relay: initial approval mode

`--approval-mode` (`APPROVAL_MODE`) sets the lease approval mode on startup, so
a private relay no longer has a window on `auto` before the first admin call.
The default stays `auto`, and any other value than `auto` or `manual` stops
startup. A mode saved in `policy.json` wins. The relay saves the mode on any
admin change, so a relay that has saved `auto` stays open under
`APPROVAL_MODE=manual` and logs a warning.

### Application auth for Go programs

Package `sdk/appauth` is the sign-in gate of `portal expose --auth` as an
`http.Handler`, for a Go program that embeds the SDK. `New` builds the gate and
reads no network, and `Check` tests the provider. `PrincipalFromContext` gives
the handler the provider, the subject, and the verified email. A rebuilt gate
keeps its sessions when the identity and the provider settings stay the same.
See [Go Application Auth](/api-reference/sdk#go-application-auth).

For `portal` users nothing changes: flags, config keys, and the Agent API stay
the same. A session cookie now also holds the verified email. A session made
before this release keeps working.

### Application auth: a session works from its own origin

When a request carries a session cookie and an `Origin` of another origin, the
sign-in gate now answers `403` to a protocol upgrade, such as a WebSocket, and
to any method other than `GET`, `HEAD`, or `OPTIONS`. A request without `Origin`,
a request that presents `X-Portal-Access-Credential`, and a form post with
`Origin: null` that a browser marks with `Sec-Fetch-Site: same-origin`, which a
page with `Referrer-Policy: no-referrer` sends, are not affected. A page on another
origin that called a protected tunnel this way must move to the tunnel's origin.

### Application auth: email sign-in links

`--auth email` signs visitors in with a one-time link that the tunnel sends
through the operator's own SMTP account. A visitor enters an email address, and
an address on the allowlist gets a link that works once, for 10 minutes. Opening
the link shows a page with a Continue button, and the token is posted only on
that click, so a mail scanner that does not click does not use up the link. A
visitor's address that contains `%` or `!` is refused with `400`, because a mail
server can route on those characters.

The CLI flags are `--auth-smtp-addr`, `--auth-smtp-username`,
`--auth-smtp-password` (`AUTH_SMTP_PASSWORD`), and
`--auth-smtp-from`. The agent config and the Agent API take the same settings
per tunnel as `auth_smtp_addr`, `auth_smtp_username`,
`auth_smtp_password`, and `auth_smtp_from`. The password is write-only:
`GET /agent/status` reports only `auth_smtp_password_set`. The startup check
tests the SMTP server, TLS, and the login without sending mail and reports in
`auth_provider_checked` and `auth_provider_error`.

`--auth-email-list` (`auth_email_list`) is the list for `oidc`, `saml`, and
`email`. `email` requires at least one entry and takes only this list. `oidc`
and `saml` keep reading `--auth-allow` (`auth_allowed_wallets`), so existing
configs keep working, and setting both keys is refused. `siwe` and `credential`
keep `--auth-allow`.

The command builder now writes `--auth-email-list` for `oidc` and `saml`. An
installed `portal` older than this release refuses that flag, so update
`portal` before you run a command that you copied from the builder.

### Agent config: one typed tunnel configuration

The CLI, the agent config, and the Agent API now share one typed tunnel
configuration. The keys of `config.toml` and the fields of the Agent API stay
the same. Three behaviors change:

- When the agent saves `config.toml`, it no longer writes defaults that were
  not set, such as `max_active_relays = 3` or `discovery = true`. A value that a
  file already holds stays in it. An earlier agent fills the same defaults, so
  it reads such a file the same way.
- Each `config.toml` value must have its documented type. The agent no longer
  converts a quoted number or boolean, so it refuses `max_active_relays = "3"`.
- `PATCH /agent/tunnels/{id}` refuses an `auth_*` field that the agent does not
  know. Before, the agent ignored it. It also refuses one auth field sent twice
  in two spellings, such as `auth` and `AUTH`.

### Agent control API: provider check fields renamed

`GET /agent/status` reports the startup check of an OIDC or SAML identity
provider as `auth_provider_checked` and `auth_provider_error`. The fields were
named `auth_oidc_provider_checked` and `auth_oidc_provider_error`, and the old
names are no longer sent. A client that reads them must read the new names. The
`portal agent dashboard` of the same release already does.

### Breaking SDK change: UDP replies preserve lease ownership

Applications using `Exposure.AcceptDatagram` and `Exposure.SendDatagram` must
reuse the accepted `types.DatagramFrame` and replace only its `Payload` for a
reply. Constructing a new frame with just `FlowID`, `RelayURL`, and `Address`
no longer works: replies now require the original frame's local `LeaseDone`
token to prevent traffic from crossing lease instances after re-registration.

`SendDatagram` rejects ended or missing lease ownership with an error wrapping
`net.ErrClosed`. Drop that reply and continue accepting datagrams. The built-in
`ProxyUDP` already preserves this metadata. The QUIC wire format is unchanged.
