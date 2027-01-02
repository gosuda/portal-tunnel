package utils

import (
	"context"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/net/idna"
)

var (
	errTargetAddressIsRequired       = errors.New("target address is required")
	errTargetURLHostIsEmpty          = errors.New("target url host is empty")
	errTargetURLPathNotSupported     = errors.New("target url path is not supported")
	errTargetURLQueryNotSupported    = errors.New("target url query is not supported")
	errTargetURLFragmentNotSupported = errors.New("target url fragment is not supported")
	errTargetURLHasCredentials       = errors.New("target url must not include credentials")
	errTargetPortMustBetween1        = errors.New("target port must be between 1 and 65535")
	errURLHostIsRequired             = errors.New("url host is required")
	errURLSchemeMustBeHTTP           = errors.New("url scheme must be http or https")
)

var (
	publicIPEndpoints = []string{
		"https://api64.ipify.org",
		"https://ifconfig.me/ip",
		"https://icanhazip.com",
	}
	publicIPv4Endpoints = []string{
		"https://api4.ipify.org",
		"https://ipv4.icanhazip.com",
		"https://4.ident.me",
		"https://checkip.amazonaws.com",
	}
	publicIPv6Endpoints = []string{
		"https://api6.ipify.org",
		"https://ipv6.icanhazip.com",
		"https://6.ident.me",
	}
)

// RetryUDPRead backs off after consecutive packet errors. A deadline remains
// expired until the caller changes it; retrying it would spin indefinitely.
func RetryUDPRead(err error, failures int, done <-chan struct{}) bool {
	if errors.Is(err, net.ErrClosed) || failures > 5 {
		return false
	}
	if e, ok := errors.AsType[net.Error](err); ok && e.Timeout() {
		return false
	}
	select {
	case <-done:
		return false
	case <-time.After(10 * time.Millisecond * time.Duration(failures)):
		return true
	}
}

// SourcePrefix groups admission budgets by IPv4 address or IPv6 /64. It does
// not replace the original source used for authentication or diagnostics.
func SourcePrefix(source netip.Addr) netip.Prefix {
	if !source.IsValid() {
		return netip.Prefix{}
	}
	source = source.Unmap().WithZone("")
	bits := source.BitLen()
	if source.Is6() {
		bits = 64
	}
	return netip.PrefixFrom(source, bits).Masked()
}

var errInvalidPublicIPResponse = errors.New("invalid public ip response")

// ResolvePublicIP determines the caller's public IP address using well-known
// external services. It returns an empty string on failure.
func ResolvePublicIP(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	if ip, err := resolvePublicIP(ctx, 1500*time.Millisecond, 0, publicIPEndpoints...); err == nil {
		return ip
	}
	ips, _ := resolvePublicIPFamilies(ctx, 1500*time.Millisecond, 0)
	if len(ips) == 0 {
		return ""
	}
	return ips[0]
}

// ResolvePublicIPs discovers IPv4 and IPv6 independently, returning available
// addresses in that order. After one succeeds, it waits at most one more request
// window for the other family, rather than all of that family's fallbacks.
func ResolvePublicIPs(ctx context.Context) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return resolvePublicIPFamilies(ctx, 3*time.Second, 3*time.Second)
}

type publicIPFamilyResult struct {
	index   int
	address string
	err     error
}

func resolvePublicIPFamilies(ctx context.Context, attemptTimeout, familyWait time.Duration) ([]string, error) {
	ctx, cancel := context.WithCancel(ctx)
	results := make(chan publicIPFamilyResult, 2)
	var workers sync.WaitGroup
	for i, endpoints := range [][]string{publicIPv4Endpoints, publicIPv6Endpoints} {
		workers.Go(func() {
			family := 4 + 2*i
			address, err := resolvePublicIP(ctx, attemptTimeout, family, endpoints...)
			if err != nil {
				err = fmt.Errorf("resolve public ipv%d: %w", family, err)
			}
			results <- publicIPFamilyResult{index: i, address: address, err: err}
		})
	}
	defer func() {
		cancel()
		workers.Wait()
	}()

	addresses, errs, err := collectFamilyResults(ctx, results, familyWait)
	if err != nil {
		return nil, err
	}
	return finalizeFamilyResults(ctx, addresses, errs)
}

func collectFamilyResults(ctx context.Context, results chan publicIPFamilyResult, familyWait time.Duration) ([2]string, [2]error, error) {
	var addresses [2]string
	var errs [2]error
	var remainingFamily <-chan time.Time
collect:
	for range 2 {
		select {
		case result := <-results:
			addresses[result.index], errs[result.index] = result.address, result.err
			done := result.address != "" && familyWait == 0
			if result.address != "" && remainingFamily == nil && familyWait != 0 {
				timer := time.NewTimer(familyWait)
				defer timer.Stop()
				remainingFamily = timer.C
			}
			if done {
				break collect
			}
		case <-remainingFamily:
			break collect
		case <-ctx.Done():
			return addresses, errs, ctx.Err()
		}
	}
	return addresses, errs, nil
}

func finalizeFamilyResults(ctx context.Context, addresses [2]string, errs [2]error) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var ips []string
	for _, address := range addresses {
		if address != "" {
			ips = append(ips, address)
		}
	}
	if len(ips) == 0 {
		return nil, errors.Join(errs[:]...)
	}
	return ips, nil
}

func resolvePublicIP(ctx context.Context, attemptTimeout time.Duration, family int, endpoints ...string) (string, error) {
	var lastErr error
	for _, endpoint := range endpoints {
		if err := ctx.Err(); err != nil {
			lastErr = err
			break
		}
		candidate, err := fetchResolvePublicIPEndpoint(ctx, endpoint, family, attemptTimeout)
		if err != nil {
			lastErr = err
			continue
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return candidate, nil
	}
	if lastErr == nil {
		lastErr = errors.New("resolve public ip failed")
	}
	return "", lastErr
}

func fetchResolvePublicIPEndpoint(ctx context.Context, endpoint string, family int, attemptTimeout time.Duration) (string, error) {
	client := DefaultHTTPClient
	headers := http.Header{"User-Agent": []string{"portal-tunnel"}}
	requestCtx, cancelRequest := context.WithTimeout(ctx, attemptTimeout)
	resp, err := httpDo(requestCtx, client, http.MethodGet, endpoint, nil, headers)
	if err != nil {
		cancelRequest()
		return "", err
	}
	limitedBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 256))
	_ = resp.Body.Close()
	cancelRequest()
	if err := checkEndpointTransport(resp, readErr); err != nil {
		return "", err
	}
	candidate := SanitizeReportedIP(string(limitedBody))
	if err := matchPublicIPFamily(candidate, family); err != nil {
		return "", err
	}
	return candidate, nil
}

func matchPublicIPFamily(candidate string, family int) error {
	if candidate == "" {
		return errInvalidPublicIPResponse
	}
	addressFamily := 4
	if strings.Contains(candidate, ":") {
		addressFamily = 6
	}
	if family != 0 && family != addressFamily {
		return fmt.Errorf("public ip is not ipv%d", family)
	}
	return nil

}

func checkEndpointTransport(resp *http.Response, readErr error) error {
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch public ip: unexpected status %s", resp.Status)
	}
	if readErr != nil {
		return readErr
	}
	return nil
}

func SanitizeReportedIP(raw string) string {
	ip, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || ip.Zone() != "" {
		return ""
	}
	return ip.Unmap().String()
}

var nonPublicIPv4 = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

var nonPublicIPv6 = [...]netip.Prefix{
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3ffe::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var globalIPv6 = netip.MustParsePrefix("2000::/3")

// IsPublicIP excludes locally reachable and special-use destinations,
// including IPv4-mapped IPv6 addresses, for untrusted dial destinations.
func IsPublicIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	if ip.Is4() {
		return !blockedIsPublicIPV4Address(ip)
	}
	if !globalIPv6.Contains(ip) {
		return false
	}
	return !blockedIsPublicIPV6Address(ip)
}

func blockedIsPublicIPV4Address(ip netip.Addr) bool {
	for _, prefix := range nonPublicIPv4 {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func blockedIsPublicIPV6Address(ip netip.Addr) bool {
	for _, prefix := range nonPublicIPv6 {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func NormalizeURLPath(raw string) string {
	clean := path.Clean(strings.TrimSpace(raw))
	if clean == "." || clean == "" {
		return "/"
	}
	if !strings.HasPrefix(clean, "/") {
		clean = "/" + clean
	}
	// Prevent scheme-relative or otherwise ambiguous paths like "//example" or "/\example".
	if len(clean) > 1 && (clean[1] == '/' || clean[1] == '\\') {
		clean = "/"
	}
	if clean != "/" {
		clean = strings.TrimSuffix(clean, "/")
	}
	return clean
}

func NormalizeTargetAddr(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errTargetAddressIsRequired
	}
	defaultPort := "80"
	if strings.Contains(raw, "://") {
		host, scheme, err := splitNormalizeTargetAddrHost(raw)
		if err != nil {
			return "", err
		}
		raw = host
		if strings.EqualFold(scheme, "https") {
			defaultPort = "443"
		}
	}
	return formatNormalizeTargetAddrEndpoint(raw, defaultPort)
}

func splitNormalizeTargetAddrHost(raw string) (string, string, error) {
	targetURL, err := url.Parse(raw)
	if err != nil {
		return "", "", fmt.Errorf("parse target url: %w", err)
	}
	if !strings.EqualFold(targetURL.Scheme, "http") && !strings.EqualFold(targetURL.Scheme, "https") {
		return "", "", fmt.Errorf("unsupported target url scheme %q", targetURL.Scheme)
	}
	if targetURL.Host == "" {
		return "", "", errTargetURLHostIsEmpty
	}
	if targetURL.User != nil {
		return "", "", errTargetURLHasCredentials
	}
	if targetURL.Path != "" && targetURL.Path != "/" {
		return "", "", errTargetURLPathNotSupported
	}
	if targetURL.RawQuery != "" {
		return "", "", errTargetURLQueryNotSupported
	}
	if targetURL.Fragment != "" {
		return "", "", errTargetURLFragmentNotSupported
	}
	return targetURL.Host, targetURL.Scheme, nil
}

func formatNormalizeTargetAddrEndpoint(raw, defaultPort string) (string, error) {
	if _, port, err := net.SplitHostPort(raw); err == nil {
		if err := checkPort(port, errTargetPortMustBetween1); err != nil {
			return "", fmt.Errorf("target address %q: %w", raw, err)
		}
		return raw, nil
	}
	if strings.Count(raw, ":") == 0 && !strings.ContainsAny(raw, "[]") {
		return net.JoinHostPort(raw, defaultPort), nil
	}
	host := raw
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return net.JoinHostPort(host, defaultPort), nil
	}
	return "", fmt.Errorf("invalid target address %q", raw)
}

// IsLoopbackHost reports whether hostname is a loopback address: "localhost",
// "::1", or a valid IP address that reports true from IsLoopback().
func IsLoopbackHost(hostname string) bool {
	if hostname == "localhost" || hostname == "::1" {
		return true
	}
	if addr, err := netip.ParseAddr(hostname); err == nil && addr.IsLoopback() {
		return true
	}
	return false
}

func EnsurePort(host string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	return net.JoinHostPort(host, "443")
}

// DialPublicTCP resolves address and dials only public IP addresses to prevent
// DNS rebinding to loopback, private, or link-local endpoints.
func DialPublicTCP(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("unsupported dial network %q", network)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid dial address: %w", err)
	}
	ipNetwork := "ip"
	switch network {
	case "tcp4":
		ipNetwork = "ip4"
	case "tcp6":
		ipNetwork = "ip6"
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, ipNetwork, host)
	if err != nil {
		return nil, fmt.Errorf("resolve %q: %w", host, err)
	}
	ips = slices.DeleteFunc(ips, func(ip netip.Addr) bool { return !IsPublicIP(ip) })
	if len(ips) == 0 {
		return nil, fmt.Errorf("host %q has no public IP addresses", host)
	}
	deadline, hasDeadline := ctx.Deadline()
	var dialErr error
	for idx, ip := range ips {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("dial %q: %w", host, err)
		}
		var dialer net.Dialer
		if hasDeadline {
			if rem := time.Until(deadline); rem > 0 {
				dialer.Timeout = rem / time.Duration(len(ips)-idx)
			}
		}
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		dialErr = err
	}
	return nil, fmt.Errorf("dial %q: %w", host, dialErr)
}

func NormalizeLoopbackTarget(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if port, ok := strings.CutPrefix(raw, ":"); ok {
		if _, err := strconv.Atoi(port); err == nil {
			raw = net.JoinHostPort("127.0.0.1", port)
		}
	} else if _, err := strconv.Atoi(raw); err == nil {
		raw = net.JoinHostPort("127.0.0.1", raw)
	}
	return NormalizeTargetAddr(raw)
}

// NormalizeHTTPUpstream parses the upstream of an HTTP route. A value without
// a scheme is a NormalizeLoopbackTarget target and becomes an http URL. A URL
// keeps its path and query and loses its fragment. It must use http or https,
// name a host, and give any port as a number from 1 to 65535.
func NormalizeHTTPUpstream(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		target, err := NormalizeLoopbackTarget(raw)
		if err != nil {
			return nil, err
		}
		raw = "http://" + target
	}
	upstream, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if upstream.Host == "" {
		return nil, errURLHostIsRequired
	}
	// The error leaves out the URL: a rejected one carries credentials.
	if upstream.User != nil {
		return nil, errTargetURLHasCredentials
	}
	if upstream.Scheme != "http" && upstream.Scheme != "https" {
		return nil, errURLSchemeMustBeHTTP
	}
	if port := upstream.Port(); port != "" {
		if err := checkPort(port, errTargetPortMustBetween1); err != nil {
			return nil, fmt.Errorf("url %q: %w", raw, err)
		}
	}
	upstream.Fragment = ""
	upstream.Path = NormalizeURLPath(upstream.Path)
	return upstream, nil
}

var (
	errNameIsRequired                    = errors.New("name is required")
	errNameIsInvalid                     = errors.New("name is invalid")
	errNameMustSingleDNSLabel            = errors.New("name must be a single dns label")
	errNameMust63CharactersOrFewer       = errors.New("name must be 63 characters or fewer")
	errNameMustNotStartOrEnd             = errors.New("name must not start or end with hyphen")
	errNameMustContainOnlyLettersNumbers = errors.New("name must contain only letters, numbers, or hyphen")
	errRelayURLIsEmpty                   = errors.New("relay url is empty")
	errRelayURLIsInvalid                 = errors.New("relay url is invalid")
	errRelayURLHostIsEmpty               = errors.New("relay url host is empty")
	errRelayURLMustNotIncludeCredentials = errors.New("relay url must not include credentials")
	errRelayURLHasInvalidPort            = errors.New("relay url has an invalid port")
	errRelayURLPortMustBetween1          = errors.New("relay url port must be between 1 and 65535")
	errRelayURLMustUseHTTPS              = errors.New("relay url must use https")
)

func NormalizeDNSLabel(raw string) (string, error) {
	label := sanitizeDNSLabelInput(raw)
	if label == "" {
		return "", errNameIsRequired
	}

	if !isPlainDNSLabel(label) {
		ascii, err := idna.Lookup.ToASCII(label)
		if err != nil {
			return "", fmt.Errorf("%w: %w", errNameIsInvalid, err)
		}
		label = NormalizeHostname(ascii)
	}
	if strings.Contains(label, ".") {
		return "", errNameMustSingleDNSLabel
	}
	if len(label) > 63 {
		return "", errNameMust63CharactersOrFewer
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return "", errNameMustNotStartOrEnd
	}
	for _, r := range label {
		validRune := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-'
		if validRune {
			continue
		}
		return "", errNameMustContainOnlyLettersNumbers
	}
	return label, nil
}

func sanitizeDNSLabelInput(raw string) string {
	input := strings.TrimSpace(strings.ToLower(raw))
	if input == "" {
		return ""
	}

	var b strings.Builder
	b.Grow(len(input))
	previousHyphen := false

	for _, r := range input {
		if r == '-' || unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			previousHyphen = false
			continue
		}
		if previousHyphen {
			continue
		}
		b.WriteByte('-')
		previousHyphen = true
	}

	return strings.Trim(b.String(), "-")
}

func isPlainDNSLabel(label string) bool {
	for _, r := range label {
		validRune := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-'
		if validRune {
			continue
		}
		return false
	}
	return true
}

func NormalizeRelayURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errRelayURLIsEmpty
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "https://" + strings.TrimPrefix(trimmed, "//")
	}
	parsed, err := parseNormalizeRelayURLCandidate(trimmed)
	if err != nil {
		return "", err
	}
	if err := enforceNormalizeRelayURLScheme(parsed); err != nil {
		return "", err
	}
	return canonicalRelayURL(parsed), nil
}

// NormalizeRelayURLs normalizes a list of relay URLs or comma-separated URL
// strings, dropping duplicates and preserving first-seen order.
func NormalizeRelayURLs(inputs ...string) ([]string, error) {
	if len(inputs) == 0 {
		return nil, nil
	}
	var out []string
	seen := make(map[string]struct{})
	for _, input := range inputs {
		for _, part := range strings.Split(input, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			normalized, err := NormalizeRelayURL(part)
			if err != nil {
				return nil, err
			}
			if _, ok := seen[normalized]; !ok {
				seen[normalized] = struct{}{}
				out = append(out, normalized)
			}
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func parseNormalizeRelayURLCandidate(trimmed string) (*url.URL, error) {
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errRelayURLIsInvalid, err)
	}
	if parsed.Host == "" && parsed.Path != "" && !strings.Contains(parsed.Path, "/") {
		reparsed, err := url.Parse("https://" + strings.TrimSpace(parsed.Path))
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errRelayURLIsInvalid, err)
		}
		return reparsed, nil
	}
	return parsed, nil
}

func enforceNormalizeRelayURLScheme(parsed *url.URL) error {
	if parsed.Host == "" {
		return errRelayURLHostIsEmpty
	}
	if parsed.User != nil {
		return errRelayURLMustNotIncludeCredentials
	}
	if strings.HasSuffix(parsed.Host, ":") {
		return errRelayURLHasInvalidPort
	}
	if err := checkRelayPort(parsed); err != nil {
		return err
	}
	if strings.EqualFold(parsed.Scheme, "http") && IsLocalRelayHost(parsed.Hostname()) {
		parsed.Scheme = "https"
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return errRelayURLMustUseHTTPS
	}
	return nil
}

func checkRelayPort(parsed *url.URL) error {
	if port := parsed.Port(); port != "" {
		return checkPort(port, errRelayURLPortMustBetween1)
	}
	return nil
}

// checkPort returns rangeErr unless port is a decimal port number from 1 to
// 65535. A port that does not parse also wraps the parse error.
func checkPort(port string, rangeErr error) error {
	n, err := strconv.Atoi(port)
	if err != nil {
		return fmt.Errorf("%w: %w", rangeErr, err)
	}
	if n < 1 || n > 65535 {
		return rangeErr
	}
	return nil
}

func canonicalRelayURL(parsed *url.URL) string {
	parsed.RawQuery = ""
	parsed.Fragment = ""
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	if strings.HasSuffix(strings.ToLower(parsed.Path), "/relay") {
		parsed.Path = strings.TrimSuffix(parsed.Path, "/relay")
	}
	return parsed.String()
}

func PortalRootHost(portalURL string) string {
	u, err := url.Parse(strings.TrimSpace(portalURL))
	if err != nil || u.Host == "" {
		return ""
	}
	return NormalizeHostname(u.Hostname())
}

func NormalizeHostname(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	host = strings.TrimSuffix(host, ".")
	return host
}

// NormalizeHTTPSAuthority canonicalizes an HTTP authority (`host[:port]`) or
// root `https://host[:port][/]` URL into lowercase `host[:port]` with any
// trailing dot and default `:443` port stripped. Non-HTTPS schemes, userinfo,
// non-root paths, queries, and fragments are rejected.
func NormalizeHTTPSAuthority(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("HTTPS authority is required")
	}
	if !strings.Contains(raw, "://") {
		if strings.ContainsAny(raw, "/?#") {
			return "", errors.New("HTTPS authority must not contain path, query, or fragment")
		}
		raw = "https://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	validAuthority := strings.EqualFold(parsed.Scheme, "https") && parsed.Host != "" && parsed.Hostname() != "" && parsed.User == nil
	rootPath := parsed.Path == "" || parsed.Path == "/"
	if !validAuthority || !rootPath || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("expected an HTTPS authority or root URL")
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Host), ":443")
	return strings.TrimSuffix(host, "."), nil
}

// NormalizeHostWithoutPort normalizes a hostname and drops its port, if any.
func NormalizeHostWithoutPort(hostname string) string {
	hostname = strings.TrimSpace(hostname)
	if host, _, err := net.SplitHostPort(hostname); err == nil {
		hostname = host
	}
	return NormalizeHostname(hostname)
}

func NormalizeBaseDomain(domain string) string {
	return strings.TrimPrefix(NormalizeHostname(domain), "*.")
}

func DomainCandidates(domain string) []string {
	normalized := NormalizeHostname(domain)
	parts := strings.Split(normalized, ".")
	if len(parts) < 2 {
		return nil
	}

	candidates := make([]string, 0, len(parts)-1)
	for i := range len(parts) - 1 {
		candidates = append(candidates, strings.Join(parts[i:], "."))
	}
	return candidates
}

func HostnameMatchesBaseDomain(hostname, baseDomain string) bool {
	hostname = NormalizeHostname(hostname)
	baseDomain = NormalizeBaseDomain(baseDomain)
	if hostname == "" || baseDomain == "" {
		return false
	}
	return hostname == baseDomain || strings.HasSuffix(hostname, "."+baseDomain)
}

func HostnameMatchesPattern(pattern, hostname string) bool {
	pattern = NormalizeHostname(pattern)
	hostname = NormalizeHostname(hostname)
	if pattern == "" || hostname == "" {
		return false
	}
	if pattern == hostname {
		return true
	}
	if !strings.HasPrefix(pattern, "*.") {
		return false
	}
	suffix := strings.TrimPrefix(pattern, "*.")
	if !strings.Contains(suffix, ".") {
		return false
	}
	_, rest, ok := strings.Cut(hostname, ".")
	return ok && rest == suffix
}

// IsLocalRelayHost identifies the existing local-development TLS trust exception.
func IsLocalRelayHost(host string) bool {
	host = NormalizeHostname(host)
	switch host {
	case "", "localhost":
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return strings.HasSuffix(host, ".localhost")
}

// IsLocalOnlyRelayHost rejects locally scoped destinations for public relay
// discovery and overlay gateways. It must not widen local TLS trust.
// Other non-public IP literals and resolved addresses still require IsPublicIP.
func IsLocalOnlyRelayHost(host string) bool {
	host = NormalizeHostname(host)
	return IsLocalRelayHost(host) || strings.Contains(host, "%") || strings.HasSuffix(host, ".local")
}

// ErrInvalidIVNPDestination reports that a destination is not a canonical 32-byte .b32.i2p address.
var ErrInvalidIVNPDestination = errors.New("destination must be a canonical 32-byte .b32.i2p address")

var ivnpDestinationBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// ParseIVNPDestination validates and returns a canonical lowercase 32-byte .b32.i2p address.
func ParseIVNPDestination(raw string) (string, error) {
	dest := strings.ToLower(strings.TrimSpace(raw))
	label, ok := strings.CutSuffix(dest, ".b32.i2p")
	if !ok || len(label) != 52 {
		return "", ErrInvalidIVNPDestination
	}
	decoded, err := ivnpDestinationBase32.DecodeString(strings.ToUpper(label))
	if err != nil || len(decoded) != 32 || strings.ToLower(ivnpDestinationBase32.EncodeToString(decoded)) != label {
		return "", ErrInvalidIVNPDestination
	}
	return dest, nil
}
