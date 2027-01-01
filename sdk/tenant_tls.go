package sdk

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/gosuda/keyless_tls/relay/l4"
	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/portal/certmonitor"
	"github.com/gosuda/portal-tunnel/v2/portal/keyless"
	"github.com/gosuda/portal-tunnel/v2/portal/localtls"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

var errTLSNameOutsideLease = errors.New("TLS server name is outside this service lease")

// tenantTLSClient is the lease lifecycle shared by the alias Keyless engine
// and the independently owned canonical Local TLS endpoint.
type tenantTLSClient interface {
	TerminateConn(context.Context, net.Conn, []byte) (net.Conn, error)
	RefreshChain(context.Context) (bool, error)
	TenantTLSConfig() *tls.Config
	SetAccessToken(string)
	Close() error
}

type namespaceTLS struct {
	local         *localtls.Client
	alias         *keyless.Client
	hostname      string
	aliasHostname string
}

func (c *namespaceTLS) TerminateConn(ctx context.Context, conn net.Conn, binding []byte) (net.Conn, error) {
	// Unlike the TLS handshake, SNI inspection has no context of its own.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	hello, buffered, err := l4.InspectClientHello(conn, defaultHandshakeTimeout)
	if !stop() {
		return nil, ctx.Err()
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	hostname := utils.NormalizeHostname(hello.ServerName)
	if hostname == c.hostname {
		return c.local.TerminateConn(ctx, buffered, binding)
	}
	if hostname == "" || hostname != c.aliasHostname || c.alias == nil {
		_ = buffered.Close()
		return nil, errTLSNameOutsideLease
	}
	return c.alias.TerminateConn(ctx, buffered, binding)
}

func (c *namespaceTLS) TenantTLSConfig() *tls.Config { return c.local.TenantTLSConfig() }

func (c *namespaceTLS) SetAccessToken(token string) {
	if c.alias != nil {
		c.alias.SetAccessToken(token)
	}
	c.local.SetAccessToken(token)
}

func (c *namespaceTLS) RefreshChain(ctx context.Context) (bool, error) {
	var a bool
	var aerr error
	if c.alias != nil {
		a, aerr = c.alias.RefreshChain(ctx)
	}
	b, berr := c.local.RefreshChain(ctx)
	return a || b, errors.Join(aerr, berr)
}

func (c *namespaceTLS) Close() error {
	var err error
	if c.alias != nil {
		err = c.alias.Close()
	}
	return errors.Join(c.local.Close(), err)
}

func (l *listener) dialRegistrationTLS(ctx context.Context, resp types.RegisterResponse, observer *certmonitor.CertificateObserver) (tenantTLSClient, error) {
	var alias *keyless.Client
	if resp.Hostname != "" {
		var err error
		alias, err = keyless.NewClient(ctx, keyless.ClientConfig{RelayURL: l.api.relayURL.String(), Hostname: resp.Hostname, AccessToken: resp.AccessToken})
		if err != nil {
			return nil, err
		}
	}
	if resp.Namespace != types.LocalTLSNamespaceV1 {
		if alias == nil && (l.udpEnabled || l.tcpEnabled) {
			return keyless.NewClient(ctx, keyless.ClientConfig{RelayURL: l.api.relayURL.String(), Hostname: l.api.relayURL.Hostname(), AccessToken: resp.AccessToken})
		}
		if alias == nil {
			return nil, fmt.Errorf("%w: no friendly alias granted; configure Local TLS for an identity-bound URL", errRelayIncompatible)
		}
		return alias, nil
	}
	l.api.mu.RLock()
	issuanceDisabled := l.api.issuanceDisabled
	l.api.mu.RUnlock()
	local, err := localtls.NewClient(ctx, localtls.ClientConfig{
		RelayURL:              l.api.relayURL.String(),
		Hostname:              resp.CanonicalHostname,
		AccessToken:           resp.AccessToken,
		CertificateDir:        l.tlsStateDir,
		IssuanceDisabled:      issuanceDisabled,
		CertFile:              l.tlsCertFile,
		KeyFile:               l.tlsKeyFile,
		InstalledCertificates: observer.Events(),
	})
	if err != nil {
		if alias != nil {
			_ = alias.Close()
		}
		return nil, err
	}
	if l.http2Enabled.Load() {
		local.SetNextProtos([]string{"h2", "http/1.1"})
	}
	return &namespaceTLS{local: local, alias: alias, hostname: resp.CanonicalHostname, aliasHostname: resp.Hostname}, nil
}

func (l *listener) refreshTenantChain(ctx context.Context, tenantTLS tenantTLSClient) bool {
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	changed, err := tenantTLS.RefreshChain(checkCtx)
	switch {
	case err != nil:
		if ctx.Err() == nil {
			log.Warn().
				Err(err).
				Str("relay_url", l.api.relayURL.String()).
				Str("address", l.identity.Address).
				Msg("tenant certificate check failed; keeping the pinned chain")
		}
		return false
	case changed:
		log.Info().
			Str("relay_url", l.api.relayURL.String()).
			Str("address", l.identity.Address).
			Msg("tenant certificate renewed; presenting the new chain")
	}
	return true
}

// enableHTTP2 is called by the HTTP consumer, never by the raw stream API.
func (e *Exposure) enableHTTP2() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.http2Enabled = true
	for _, listener := range e.relayListeners {
		listener.enableHTTP2()
	}
}

func (l *listener) enableHTTP2() {
	l.http2Enabled.Store(true)
	if lease, ok := l.leaseSnapshot(); ok {
		if endpoint, ok := lease.tenantTLS.(*namespaceTLS); ok {
			endpoint.local.SetNextProtos([]string{"h2", "http/1.1"})
		}
	}
}
