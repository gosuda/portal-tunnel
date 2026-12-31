package discovery

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"

	"github.com/gosuda/portal-tunnel/v2/utils"
)

var (
	errDiscoveredRelayMustHavePublicHTTPS = errors.New("discovered relay must have a public HTTPS URL")
	errDiscoveryRedirectsAreNotAllowed    = errors.New("discovery redirects are not allowed")
)

// Public observations never use proxies, private destinations, or redirects.
func newPublicRelayClient() *http.Client {
	client := utils.NewHTTPClient(
		utils.WithHTTPTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}),
		utils.WithoutHTTP2(),
		utils.WithHTTPTimeout(defaultRequestTimeout),
		utils.WithHTTPCheckRedirect(rejectDiscoveryRedirect),
	)
	transport := client.Transport.(*http.Transport)
	transport.Proxy = nil
	transport.DialContext = dialPublicRelay
	return client
}

func requirePublicRelayURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: %w", errDiscoveredRelayMustHavePublicHTTPS, err)
	}
	if u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return errDiscoveredRelayMustHavePublicHTTPS
	}
	host := utils.NormalizeHostname(u.Hostname())
	if utils.IsLocalOnlyRelayHost(host) {
		return fmt.Errorf("discovered relay host %q is local-only", host)
	}
	if ip, err := netip.ParseAddr(host); err == nil && !utils.IsPublicIP(ip) {
		return fmt.Errorf("discovered relay address %q is not public", host)
	}
	return nil
}

func dialPublicRelay(ctx context.Context, network, address string) (net.Conn, error) {
	return utils.DialPublicTCP(ctx, network, address, defaultRequestTimeout)
}

func rejectDiscoveryRedirect(_ *http.Request, _ []*http.Request) error {
	return errDiscoveryRedirectsAreNotAllowed
}
