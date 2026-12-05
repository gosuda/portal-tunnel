package direct

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal/discovery"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/namespace"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

const (
	defaultResolveHTTPTimeout = 10 * time.Second
	maxResolveResponseBytes   = 2 << 20
)

var (
	errNoDirectConnectMetadata = errors.New("direct: service does not advertise IVNP Direct Connect metadata (enable --direct on portal expose)")
	errServiceNotFoundOnRelays = errors.New("direct: service not found on queried Portal relays")
	errExpectedAddressMismatch = errors.New("direct: verified service address does not match expected address")
	errExpectedAddressUnproven = errors.New("direct: --expected-address requires a signed DirectStatement (bare .b32.i2p cannot prove a Portal identity)")
	errAmbiguousServiceAddress = errors.New("direct: multiple services share this Portal address; specify <name>:<address> or a full Portal URL")
)

// ResolveOptions configures how ResolveTarget looks up Portal addresses/URLs.
type ResolveOptions struct {
	// Relays overrides or supplements relay lookup endpoints (for 0x... lookups
	// or explicit relay overrides).
	Relays []string
	// DefaultRelays includes Portal's default bootstrap relays when resolving
	// relay-less 0x... / name:0x... targets.
	DefaultRelays bool
	// ExpectedAddress optionally pins a Portal 0x... secp256k1 service address
	// and rejects any statement whose recovered signer differs.
	ExpectedAddress string
	// HTTPTimeout bounds each relay lookup request (defaults to 10s).
	HTTPTimeout time.Duration
	// Now overrides the verification clock (defaults to time.Now().UTC()).
	Now time.Time
}

type targetQuery struct {
	expectedAddress    string
	expectedName       string
	hasName            bool
	isCanonical        bool
	aliasHost          string
	relayURLs          []string
	localAliasFallback bool
}

type observedServiceEntry struct {
	name            string
	address         string
	hostnames       []string
	directStatement string
	relayURL        string
}

// ResolveTarget resolves any Portal Direct Connect target:
//   - Offline signed DirectStatement token (`portal-direct-v1....` or JSON)
//   - Offline canonical `.b32.i2p[:port]` destination
//   - Existing Portal canonical URL (`https://<name>.<40-hex>.<relay>[:port]`)
//   - Existing Portal alias URL (`https://<alias>.<relay>[:port]` or `<alias>.<relay>[:port]`)
//   - Existing Portal service identity (`0x<40-hex>` or `<name>:0x<40-hex>`)
//
// For all Portal URL / identity lookups, the fetched DirectStatement is
// cryptographically verified against the secp256k1 service address before
// returning the IVNP destination.
func ResolveTarget(ctx context.Context, rawTarget string, opts ResolveOptions) (Target, error) {
	trimmed := strings.TrimSpace(rawTarget)
	if trimmed == "" {
		return Target{}, errInvalidTarget
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var pinnedAddr string
	if strings.TrimSpace(opts.ExpectedAddress) != "" {
		normalized, err := identity.NormalizeEVMAddress(opts.ExpectedAddress)
		if err != nil {
			return Target{}, fmt.Errorf("direct: invalid expected address %q: %w", opts.ExpectedAddress, err)
		}
		pinnedAddr = normalized
	}

	// 1. Offline direct targets: signed DirectStatement or bare .b32.i2p[:port].
	if isOfflineDirectTarget(trimmed) {
		target, err := ParseTarget(trimmed, now)
		if err != nil {
			return Target{}, err
		}
		if pinnedAddr != "" {
			if target.ExpectedAddress == "" {
				return Target{}, errExpectedAddressUnproven
			}
			if !strings.EqualFold(target.ExpectedAddress, pinnedAddr) {
				return Target{}, fmt.Errorf("%w: got %s, want %s", errExpectedAddressMismatch, target.ExpectedAddress, pinnedAddr)
			}
		}
		return target, nil
	}

	// 2. Portal URL / hostname / service identity lookup via existing Portal relays.
	query, err := parsePortalTargetQuery(trimmed, opts, pinnedAddr)
	if err != nil {
		return Target{}, err
	}
	if len(query.relayURLs) == 0 {
		return Target{}, errors.New("direct: no Portal relays available to resolve target (pass --relays or a full Portal URL)")
	}

	timeout := opts.HTTPTimeout
	if timeout <= 0 {
		timeout = defaultResolveHTTPTimeout
	}
	return resolveViaRelays(ctx, query, timeout, now)
}

func isOfflineDirectTarget(raw string) bool {
	if strings.HasPrefix(raw, StatementTokenPrefix) || strings.HasPrefix(raw, "{") {
		return true
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(host)), ".b32.i2p")
}

func parsePortalTargetQuery(raw string, opts ResolveOptions, pinnedAddr string) (targetQuery, error) {
	// Service identity form: `0x<40-hex>` or `<name>:0x<40-hex>` or `:0x<40-hex>`.
	if addr, name, hasName, ok := parseIdentityTarget(raw); ok {
		if pinnedAddr != "" && !strings.EqualFold(addr, pinnedAddr) {
			return targetQuery{}, fmt.Errorf("%w: target %s conflicts with expected address %s", errExpectedAddressMismatch, addr, pinnedAddr)
		}
		relays, err := discovery.ResolveRelayURLs(opts.Relays, opts.DefaultRelays)
		if err != nil {
			return targetQuery{}, fmt.Errorf("direct: resolve lookup relays: %w", err)
		}
		return targetQuery{
			expectedAddress: addr,
			expectedName:    name,
			hasName:         hasName,
			relayURLs:       relays,
		}, nil
	}

	// Portal URL or hostname form: `https://app.relay.example` or `app.relay.example[:port]`.
	withScheme := raw
	if !strings.Contains(withScheme, "://") {
		withScheme = "https://" + withScheme
	}
	parsed, err := url.Parse(withScheme)
	if err != nil || parsed.Host == "" {
		return targetQuery{}, fmt.Errorf("%w: %q", errInvalidTarget, raw)
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return targetQuery{}, fmt.Errorf("%w: Portal URL must use https", errInvalidTarget)
	}
	hostname := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(parsed.Hostname()), "."))
	port := strings.TrimSpace(parsed.Port())
	if hostname == "" {
		return targetQuery{}, fmt.Errorf("%w: %q", errInvalidTarget, raw)
	}

	// Check canonical identity-bound hostname (`<name>.<40-hex>.<relay-root>`).
	if canonicalAddr, err := namespace.CanonicalAddress(hostname); err == nil {
		normalizedAddr, normErr := identity.NormalizeEVMAddress(canonicalAddr)
		if normErr != nil {
			return targetQuery{}, fmt.Errorf("%w: %w", errInvalidTarget, normErr)
		}
		if pinnedAddr != "" && !strings.EqualFold(normalizedAddr, pinnedAddr) {
			return targetQuery{}, fmt.Errorf("%w: canonical URL %s conflicts with expected address %s", errExpectedAddressMismatch, normalizedAddr, pinnedAddr)
		}
		label, rest, _ := strings.Cut(hostname, ".")
		_, rootHost, _ := strings.Cut(rest, ".")
		if err := validatePortalRootHost(rootHost); err != nil {
			return targetQuery{}, fmt.Errorf("%w: %w", errInvalidTarget, err)
		}
		serviceName := label
		if serviceName == types.UnnamedServiceLabel {
			serviceName = ""
		}
		relays, err := buildPortalURLRelayCandidates(rootHost, port, opts.Relays)
		if err != nil {
			return targetQuery{}, err
		}
		return targetQuery{
			expectedAddress:    normalizedAddr,
			expectedName:       serviceName,
			hasName:            true,
			isCanonical:        true,
			aliasHost:          hostname,
			relayURLs:          relays,
			localAliasFallback: strings.EqualFold(rootHost, "localhost") && len(opts.Relays) == 0,
		}, nil
	}

	// Friendly alias hostname (`<alias>.<relay-root>`).
	aliasLabel, rootHost, ok := strings.Cut(hostname, ".")
	if !ok || aliasLabel == "" {
		return targetQuery{}, fmt.Errorf("%w: %q", errInvalidTarget, raw)
	}
	if err := validatePortalRootHost(rootHost); err != nil {
		return targetQuery{}, fmt.Errorf("%w: %w", errInvalidTarget, err)
	}
	// An unpinned alias URL (`https://<alias>.<relay>`) is scoped to its own
	// relay authority: do not let unrelated --relays entries answer on its behalf.
	var fallbackRelays []string
	if pinnedAddr != "" {
		fallbackRelays = opts.Relays
	}
	relays, err := buildPortalURLRelayCandidates(rootHost, port, fallbackRelays)
	if err != nil {
		return targetQuery{}, err
	}
	return targetQuery{
		expectedAddress:    pinnedAddr,
		expectedName:       aliasLabel,
		hasName:            true,
		aliasHost:          hostname,
		relayURLs:          relays,
		localAliasFallback: strings.EqualFold(rootHost, "localhost") && len(fallbackRelays) == 0,
	}, nil
}

func parseIdentityTarget(raw string) (address, name string, hasName, ok bool) {
	if addr, err := identity.NormalizeEVMAddress(raw); err == nil {
		return addr, "", false, true
	}
	if strings.Contains(raw, "://") {
		return "", "", false, false
	}
	left, right, cut := strings.Cut(raw, types.IdentityKeySeparator)
	if !cut || strings.Contains(right, types.IdentityKeySeparator) {
		return "", "", false, false
	}
	addr, err := identity.NormalizeEVMAddress(right)
	if err != nil {
		return "", "", false, false
	}
	trimmedName := strings.ToLower(strings.TrimSpace(left))
	return addr, trimmedName, true, true
}

func validatePortalRootHost(rootHost string) error {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rootHost), "."))
	if host == "" {
		return errors.New("empty relay root host")
	}
	if host == "localhost" {
		return nil
	}
	if !strings.Contains(host, ".") {
		return fmt.Errorf("invalid relay root host %q", rootHost)
	}
	if utils.IsLocalOnlyRelayHost(host) {
		return fmt.Errorf("local-only relay root host %q is not allowed", rootHost)
	}
	if ip, err := netip.ParseAddr(host); err == nil && !utils.IsPublicIP(ip) {
		return fmt.Errorf("non-public IP relay root host %q is not allowed", rootHost)
	}
	return nil
}

func buildPortalURLRelayCandidates(rootHost, port string, explicitRelays []string) ([]string, error) {
	var candidates []string
	appendHost := func(h string) {
		authority := h
		if port != "" {
			authority = net.JoinHostPort(h, port)
		}
		if normalized, err := utils.NormalizeRelayURL("https://" + authority); err == nil {
			if !slices.Contains(candidates, normalized) {
				candidates = append(candidates, normalized)
			}
		}
	}
	// Prefer the URL's own relay authority before any explicit --relays fallbacks.
	if strings.EqualFold(rootHost, "localhost") {
		// Local development and E2E relays advertise *.localhost:<port> while
		// listening on 127.0.0.1:<port>.
		appendHost("127.0.0.1")
		appendHost("localhost")
	} else {
		appendHost(rootHost)
	}
	if len(explicitRelays) > 0 {
		normalized, err := utils.NormalizeRelayURLs(explicitRelays...)
		if err != nil {
			return nil, fmt.Errorf("direct: normalize --relays: %w", err)
		}
		for _, r := range normalized {
			if !slices.Contains(candidates, r) {
				candidates = append(candidates, r)
			}
		}
	}
	return candidates, nil
}

func resolveViaRelays(ctx context.Context, query targetQuery, timeout time.Duration, now time.Time) (Target, error) {
	var (
		bestByService  = make(map[string][]Target)
		serviceOrder   []string
		matchedService bool
		lastVerifyErr  error
		lastFetchErr   error
	)

	for _, relayURL := range query.relayURLs {
		entries, err := fetchRelayServiceEntries(ctx, relayURL, query, timeout)
		if err != nil {
			lastFetchErr = err
			continue
		}
		for _, entry := range entries {
			if !matchesQuery(entry, query) {
				continue
			}
			matchedService = true
			if strings.TrimSpace(entry.directStatement) == "" {
				continue
			}
			target, verifyErr := verifyObservedDirectStatement(entry, query, now)
			if verifyErr != nil {
				lastVerifyErr = verifyErr
				continue
			}
			serviceKey := strings.ToLower(target.ExpectedAddress) + "|" + strings.ToLower(target.Name)
			existing, ok := bestByService[serviceKey]
			if !ok {
				serviceOrder = append(serviceOrder, serviceKey)
				bestByService[serviceKey] = []Target{target}
				continue
			}
			// Keep the cryptographically signed statement with the newest IssuedAt
			// across queried relays so a stale relay cache cannot downgrade
			// RelayedOnly, PacketPort, or a rotated destination.
			newIssued := target.Statement.IssuedAt
			curIssued := existing[0].Statement.IssuedAt
			switch {
			case newIssued.After(curIssued):
				bestByService[serviceKey] = []Target{target}
			case newIssued.Before(curIssued):
				// Ignore older statement.
			default:
				duplicate := false
				for _, prev := range existing {
					if prev.Destination == target.Destination &&
						prev.StreamPort == target.StreamPort &&
						prev.PacketPort == target.PacketPort &&
						prev.RelayedOnly == target.RelayedOnly {
						duplicate = true
						break
					}
				}
				if !duplicate {
					bestByService[serviceKey] = append(existing, target)
				}
			}
		}
		// For localhost URLs we synthesize [127.0.0.1, localhost] pointing at the
		// same local dev relay; stop once the first reachable alias responds.
		if query.localAliasFallback && len(bestByService) > 0 {
			break
		}
	}

	verifiedTargets := make([]Target, 0, len(serviceOrder))
	for _, key := range serviceOrder {
		verifiedTargets = append(verifiedTargets, bestByService[key]...)
	}

	if len(verifiedTargets) == 1 {
		return verifiedTargets[0], nil
	}
	if len(verifiedTargets) > 1 {
		labels := make([]string, 0, len(verifiedTargets))
		for _, t := range verifiedTargets {
			labels = append(labels, t.Name+types.IdentityKeySeparator+t.ExpectedAddress)
		}
		slices.Sort(labels)
		return Target{}, fmt.Errorf("%w (found: %s)", errAmbiguousServiceAddress, strings.Join(labels, ", "))
	}
	if lastVerifyErr != nil {
		return Target{}, lastVerifyErr
	}
	if matchedService {
		return Target{}, errNoDirectConnectMetadata
	}
	if lastFetchErr != nil {
		return Target{}, fmt.Errorf("%w: %w", errServiceNotFoundOnRelays, lastFetchErr)
	}
	return Target{}, errServiceNotFoundOnRelays
}

func matchesQuery(entry observedServiceEntry, query targetQuery) bool {
	if query.expectedAddress != "" && !strings.EqualFold(entry.address, query.expectedAddress) {
		return false
	}
	if query.hasName && !strings.EqualFold(entry.name, query.expectedName) {
		return false
	}
	if query.aliasHost != "" && !query.isCanonical {
		for _, host := range entry.hostnames {
			if strings.EqualFold(host, query.aliasHost) {
				return true
			}
		}
		return false
	}
	return true
}

func verifyObservedDirectStatement(entry observedServiceEntry, query targetQuery, now time.Time) (Target, error) {
	stmt, err := DecodeStatement(entry.directStatement)
	if err != nil {
		return Target{}, fmt.Errorf("direct: relay %s served invalid direct_statement: %w", entry.relayURL, err)
	}
	verified, err := VerifyStatement(stmt, now)
	if err != nil {
		return Target{}, fmt.Errorf("direct: relay %s served unverifiable direct_statement: %w", entry.relayURL, err)
	}
	if entry.address != "" && !strings.EqualFold(verified.Address, entry.address) {
		return Target{}, fmt.Errorf("%w: statement signed by %s, lease claims %s", errStatementMismatch, verified.Address, entry.address)
	}
	if query.expectedAddress != "" && !strings.EqualFold(verified.Address, query.expectedAddress) {
		return Target{}, fmt.Errorf("%w: statement signed by %s, want %s", errExpectedAddressMismatch, verified.Address, query.expectedAddress)
	}
	if !strings.EqualFold(verified.Name, entry.name) {
		return Target{}, fmt.Errorf("direct: statement name %q does not match service name %q", verified.Name, entry.name)
	}
	if query.hasName && !strings.EqualFold(verified.Name, query.expectedName) {
		return Target{}, fmt.Errorf("direct: statement name %q does not match requested service %q", verified.Name, query.expectedName)
	}
	name := verified.Name
	return Target{
		Destination:       verified.IVNPDestination,
		StreamPort:        verified.StreamPort,
		PacketPort:        verified.PacketPort,
		RelayedOnly:       verified.RelayedOnly,
		ExpectedAddress:   verified.Address,
		Name:              name,
		ResolvedFromRelay: entry.relayURL,
		Statement:         &verified,
	}, nil
}

func fetchRelayServiceEntries(ctx context.Context, relayURL string, query targetQuery, timeout time.Duration) ([]observedServiceEntry, error) {
	parsedRelay, err := url.Parse(relayURL)
	if err != nil {
		return nil, err
	}
	relayHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(parsedRelay.Hostname()), "."))
	isLocalRelay := utils.IsLocalRelayHost(relayHost)
	if !isLocalRelay {
		if utils.IsLocalOnlyRelayHost(relayHost) {
			return nil, fmt.Errorf("direct: refusing local-only relay host %q", relayHost)
		}
		if ip, err := netip.ParseAddr(relayHost); err == nil && !utils.IsPublicIP(ip) {
			return nil, fmt.Errorf("direct: refusing non-public relay IP %q", relayHost)
		}
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	_, client, tr, err := utils.NewHTTPTLSClient(reqCtx, parsedRelay, timeout)
	if err != nil {
		return nil, err
	}
	defer tr.CloseIdleConnections()
	// Never follow HTTP redirects on relay lookups (prevents SSRF to internal/metadata endpoints).
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if !isLocalRelay {
		tr.Proxy = nil
		tr.DialContext = func(dialCtx context.Context, network, address string) (net.Conn, error) {
			return dialPublicDirectRelay(dialCtx, network, address, timeout)
		}
	}

	// 1. Prefer Portal's federated /api/services directory when available.
	servicesEntries, servicesErr := fetchFromServicesEndpoint(reqCtx, client, parsedRelay, query)
	if servicesErr == nil && len(servicesEntries) > 0 {
		return servicesEntries, nil
	}

	// 2. Fallback to relay-local /api/state (covers relays serving /api/state without /api/services).
	stateEntries, stateErr := fetchFromStateEndpoint(reqCtx, client, parsedRelay)
	if stateErr == nil {
		return stateEntries, nil
	}
	if servicesErr == nil {
		return nil, nil
	}
	return nil, stateErr
}

func dialPublicDirectRelay(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("direct: unsupported relay dial network %q", network)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("direct: invalid relay dial address: %w", err)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("direct: resolve relay %q: %w", host, err)
	}
	ips = slices.DeleteFunc(ips, func(ip netip.Addr) bool { return !utils.IsPublicIP(ip) })
	if len(ips) == 0 {
		return nil, fmt.Errorf("direct: relay %q has no public IP addresses", host)
	}
	deadline, hasDeadline := ctx.Deadline()
	var dialErr error
	for idx, ip := range ips {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		perAttempt := timeout
		if hasDeadline {
			if rem := time.Until(deadline); rem > 0 {
				perAttempt = rem / time.Duration(len(ips)-idx)
			}
		}
		dialer := net.Dialer{Timeout: perAttempt}
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		dialErr = err
	}
	return nil, fmt.Errorf("direct: dial relay %q: %w", host, dialErr)
}

func hostnameMatchesRelayAuthority(host, relayHost string) bool {
	host = utils.NormalizeHostWithoutPort(host)
	relayHost = utils.NormalizeHostWithoutPort(relayHost)
	if host == "" || relayHost == "" {
		return false
	}
	if utils.IsLocalRelayHost(relayHost) {
		return strings.HasSuffix(host, ".localhost")
	}
	return strings.HasSuffix(host, "."+relayHost)
}

func sameRelayAuthority(a, b string) bool {
	a = utils.NormalizeHostWithoutPort(a)
	b = utils.NormalizeHostWithoutPort(b)
	if a == "" || b == "" {
		return false
	}
	if utils.IsLocalRelayHost(a) && utils.IsLocalRelayHost(b) {
		return true
	}
	return strings.EqualFold(a, b)
}

func fetchFromServicesEndpoint(ctx context.Context, client *http.Client, base *url.URL, query targetQuery) ([]observedServiceEntry, error) {
	endpoint := utils.ResolveAPIURL(base, types.PathServices)
	if query.expectedAddress != "" {
		values := endpoint.Query()
		values.Set("address", query.expectedAddress)
		if query.hasName {
			values.Set("name", query.expectedName)
		}
		endpoint.RawQuery = values.Encode()
	}

	body, err := doBoundedGet(ctx, client, endpoint.String())
	if err != nil {
		return nil, err
	}
	var env types.APIEnvelope[types.ServiceDiscoveryResponse]
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, err
	}
	if !env.OK {
		return nil, errors.New("relay /api/services returned error")
	}

	entries := make([]observedServiceEntry, 0, len(env.Data.Services))
	unpinnedAliasLookup := query.aliasHost != "" && query.expectedAddress == ""
	baseHost := base.Hostname()
	for _, svc := range env.Data.Services {
		var hosts []string
		for _, loc := range svc.Locations {
			locRelayHost := hostFromURLString(loc.RelayURL)
			if locRelayHost == "" {
				continue
			}
			if unpinnedAliasLookup && !sameRelayAuthority(locRelayHost, baseHost) {
				continue
			}
			for _, candidateURL := range []string{loc.URL, loc.AliasURL, loc.CanonicalURL} {
				if h := hostFromURLString(candidateURL); h != "" && hostnameMatchesRelayAuthority(h, locRelayHost) && !slices.Contains(hosts, h) {
					hosts = append(hosts, h)
				}
			}
		}
		entries = append(entries, observedServiceEntry{
			name:            strings.ToLower(strings.TrimSpace(svc.Name)),
			address:         strings.TrimSpace(svc.Address),
			hostnames:       hosts,
			directStatement: strings.TrimSpace(svc.Metadata.DirectStatement),
			relayURL:        base.String(),
		})
	}
	return entries, nil
}

func fetchFromStateEndpoint(ctx context.Context, client *http.Client, base *url.URL) ([]observedServiceEntry, error) {
	endpoint := utils.ResolveAPIURL(base, types.PathState)
	body, err := doBoundedGet(ctx, client, endpoint.String())
	if err != nil {
		return nil, err
	}
	var env types.APIEnvelope[types.PublicStateResponse]
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, err
	}
	if !env.OK {
		return nil, errors.New("relay /api/state returned error")
	}

	entries := make([]observedServiceEntry, 0, len(env.Data.Leases))
	baseHost := base.Hostname()
	for _, lease := range env.Data.Leases {
		var hosts []string
		for _, h := range []string{lease.Hostname, lease.CanonicalHostname} {
			normalized := utils.NormalizeHostWithoutPort(h)
			if normalized != "" && hostnameMatchesRelayAuthority(normalized, baseHost) && !slices.Contains(hosts, normalized) {
				hosts = append(hosts, normalized)
			}
		}
		entries = append(entries, observedServiceEntry{
			name:            strings.ToLower(strings.TrimSpace(lease.Name)),
			address:         strings.TrimSpace(lease.Address),
			hostnames:       hosts,
			directStatement: strings.TrimSpace(lease.Metadata.DirectStatement),
			relayURL:        base.String(),
		})
	}
	return entries, nil
}

func doBoundedGet(ctx context.Context, client *http.Client, targetURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResolveResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxResolveResponseBytes {
		return nil, fmt.Errorf("response from %s exceeds %d bytes", targetURL, maxResolveResponseBytes)
	}
	return body, nil
}

func hostFromURLString(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if !strings.Contains(trimmed, "://") {
		return utils.NormalizeHostWithoutPort(trimmed)
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return ""
	}
	return utils.NormalizeHostWithoutPort(parsed.Hostname())
}
