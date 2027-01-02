package sdk

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/sdk/staticsite"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

var (
	errRelayListenerOrLocalAddressRequired = errors.New("relay listener or local address is required")
	errLeastOneHTTPRouteRequired           = errors.New("at least one http route is required")
	errHTTPRoutePrefixIsRequired           = errors.New("http route prefix is required")
)

const (
	defaultHTTPReadHeaderTimeout = 30 * time.Second
	defaultHTTPShutdownTimeout   = 5 * time.Second
	defaultHTTPIdleTimeout       = 90 * time.Second
	upstreamIdleTimeout          = time.Second
	upstreamIdleConnections      = 100
)

// RunHTTP serves handler on the relay listener and, when localAddr is set, on
// that local address too. Requests from the relay listener reach handler with
// X-Forwarded-Proto set to https. Do not use it on an exposure that enables
// WithTCP. For an Exposure, this enables HTTP/2 on its canonical Local TLS
// endpoint. Raw Expose/Proxy users remain HTTP/1.1-only. The handler rejects
// HTTP authorities that differ from the TLS server name.
func RunHTTP(ctx context.Context, relayListener net.Listener, handler http.Handler, localAddr string) error {
	if relayListener == nil && localAddr == "" {
		return errRelayListenerOrLocalAddressRequired
	}
	if handler == nil {
		handler = http.NotFoundHandler()
	}
	if exposure, ok := relayListener.(*Exposure); ok {
		exposure.enableHTTP2()
	}

	relaySrv := relayHTTPServer(relayListener, handler)
	localSrv := localHTTPServer(localAddr, handler)
	serverCount := 0
	if relaySrv != nil {
		serverCount++
	}
	if localSrv != nil {
		serverCount++
	}

	results := make(chan error, serverCount)
	if localSrv != nil {
		go func() {
			results <- normalizeHTTPServeError(localSrv.ListenAndServe(), "serve local http")
		}()
	}
	if relaySrv != nil {
		go func() {
			results <- normalizeHTTPServeError(relaySrv.Serve(httpTLSListener{relayListener}), "serve relay http")
		}()
	}

	var shutdownErr error
	var shutdownOnce sync.Once
	shutdown := func() error {
		shutdownOnce.Do(func() {
			shutdownErr = shutdownHTTPServers(localSrv, relaySrv)
		})
		return shutdownErr
	}

	var serveErr error
	remaining := serverCount
	ctxDone := ctx.Done()
	for remaining > 0 {
		select {
		case err := <-results:
			remaining--
			if err != nil {
				serveErr = errors.Join(serveErr, err)
				_ = shutdown()
			}
		case <-ctxDone:
			_ = shutdown()
			ctxDone = nil
		}
	}
	return errors.Join(serveErr, shutdownErr)
}

func relayHTTPServer(relayListener net.Listener, handler http.Handler) *http.Server {
	if relayListener == nil {
		return nil
	}
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			strictAuthority := r.TLS != nil
			if state, ok := r.Context().Value(httpTLSStateKey{}).(httpTLSState); ok {
				strictAuthority = state.local
				if r.TLS == nil && state.connection.HandshakeComplete {
					r.TLS = &state.connection
				}
			}
			if strictAuthority && r.TLS.ServerName != "" && utils.NormalizeHostWithoutPort(r.Host) != utils.NormalizeHostname(r.TLS.ServerName) {
				http.Error(w, "authority does not match TLS server name", http.StatusMisdirectedRequest)
				return
			}
			utils.DelHeaderSpellings(
				r.Header,
				"X-Forwarded-Proto",
				"X-Forwarded-For",
				"X-Forwarded-Host",
				"X-Forwarded-Prefix",
				"X-Real-IP",
				"Forwarded",
			)
			r.Header.Set("X-Forwarded-Proto", "https")
			utils.DelHeaderSpellings(r.Header, types.PortalIdentityHeaders...)
			handler.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: defaultHTTPReadHeaderTimeout,
		IdleTimeout:       defaultHTTPIdleTimeout,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			for {
				switch wrapped := conn.(type) {
				case *exposureConn:
					conn = wrapped.Conn
				case *bufferedConn:
					conn = wrapped.Conn
				default:
					if stateful, ok := conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
						_, local := conn.(*tls.Conn)
						return context.WithValue(ctx, httpTLSStateKey{}, httpTLSState{connection: stateful.ConnectionState(), local: local})
					}
					return ctx
				}
			}
		},
	}
	// Native TLS connections are returned directly by httpTLSListener for
	// net/http's protocol dispatch. Keep cleartext relay streams on HTTP/1.1.
	server.Protocols = new(http.Protocols)
	server.Protocols.SetHTTP1(true)
	server.Protocols.SetHTTP2(true)
	return server
}

type httpTLSStateKey struct{}

// Local TLS uses native crypto/tls connections. Keyless connections retain the
// legacy authority policy: a canonical SNI may carry its friendly alias Host,
// with application handlers still responsible for their allowed-host checks.
type httpTLSState struct {
	connection tls.ConnectionState
	local      bool
}
type httpTLSListener struct{ net.Listener }

func (l httpTLSListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if tracked, ok := conn.(*exposureConn); ok {
		if native, ok := tracked.Conn.(*tls.Conn); ok {
			return native, nil
		}
	}
	return conn, nil
}

func localHTTPServer(localAddr string, handler http.Handler) *http.Server {
	if localAddr == "" {
		return nil
	}
	return &http.Server{
		Addr:              localAddr,
		Handler:           handler,
		ReadHeaderTimeout: defaultHTTPReadHeaderTimeout,
		IdleTimeout:       defaultHTTPIdleTimeout,
	}
}

func normalizeHTTPServeError(err error, prefix string) error {
	if err == nil || errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return fmt.Errorf("serve http %s: %w", prefix, err)
}

func shutdownHTTPServers(localSrv, relaySrv *http.Server) error {
	shutdownCtx, cancel := context.WithTimeout(context.Background(), defaultHTTPShutdownTimeout)
	defer cancel()

	var localErr error
	if localSrv != nil {
		localErr = localSrv.Shutdown(shutdownCtx)
		if errors.Is(localErr, http.ErrServerClosed) {
			localErr = nil
		}
	}

	var relayErr error
	if relaySrv != nil {
		relayErr = relaySrv.Shutdown(shutdownCtx)
		if errors.Is(relayErr, http.ErrServerClosed) {
			relayErr = nil
		}
	}

	return errors.Join(localErr, relayErr)
}

// HTTPRouteConfig maps one public path prefix to one local HTTP upstream.
type HTTPRouteConfig struct {
	// Prefix is the public request path prefix, such as "/api" or "/".
	Prefix string
	// Upstream is the target HTTP URL, or a loopback host:port shorthand. It
	// says where to connect; the upstream still receives the request's public
	// Host. Leave empty when StaticRoot is set.
	Upstream string
	// StaticRoot, when set, serves files from this local directory as a static
	// SPA instead of proxying to an Upstream. Unknown paths fall back to
	// StaticIndex (CSR routing); paths escaping the directory are refused.
	StaticRoot string
	// StaticIndex is the SPA entry file served for the root and any unknown
	// path under a static route. Defaults to "index.html" when empty.
	StaticIndex string
}

// HTTPRoutes serves HTTPRouteConfig upstreams over one shared handler.
type HTTPRoutes struct {
	routes []*httpRoute
}

// NewHTTPRoutes creates routed HTTP handling for the given route configs. Each
// upstream gets a copy of http.DefaultTransport as it is at the time of the call,
// with more idle connections that close after a second. A remote HTTPS upstream
// therefore costs a new handshake after a second without requests.
func NewHTTPRoutes(routeConfigs []HTTPRouteConfig) (*HTTPRoutes, error) {
	if len(routeConfigs) == 0 {
		return nil, errLeastOneHTTPRouteRequired
	}

	routes := make([]*httpRoute, 0, len(routeConfigs))
	seen := make(map[string]struct{}, len(routeConfigs))
	for _, routeConfig := range routeConfigs {
		route, err := newHTTPRoute(routeConfig)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[route.prefix]; ok {
			return nil, fmt.Errorf("duplicate http route prefix %q", route.prefix)
		}
		seen[route.prefix] = struct{}{}
		route.handler = route.baseHandler()
		routes = append(routes, route)
	}

	sort.Slice(routes, func(i, j int) bool {
		if len(routes[i].prefix) == len(routes[j].prefix) {
			return routes[i].prefix < routes[j].prefix
		}
		return len(routes[i].prefix) > len(routes[j].prefix)
	})

	return &HTTPRoutes{routes: routes}, nil
}

func (h *HTTPRoutes) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := "/"
	if r.URL != nil {
		path = r.URL.Path
	}
	_, handler := h.Match(path)
	if handler == nil {
		http.NotFound(w, r)
		return
	}
	handler.ServeHTTP(w, r)
}

// Match returns the canonical prefix and handler of the longest matching route.
// It returns an empty prefix and nil handler when no route matches. The handler
// applies the same upstream path rewriting as ServeHTTP.
func (h *HTTPRoutes) Match(path string) (string, http.Handler) {
	path = utils.NormalizeURLPath(path)
	for _, route := range h.routes {
		if route.prefix != "/" && path != route.prefix && !strings.HasPrefix(path, route.prefix+"/") {
			continue
		}

		return route.prefix, route.handler
	}
	return "", nil
}

type httpRoute struct {
	prefix         string
	upstream       *url.URL
	upstreamPath   string
	upstreamDomain string
	staticRoot     string
	staticIndex    string
	handler        http.Handler
}

func newHTTPRoute(routeConfig HTTPRouteConfig) (*httpRoute, error) {
	prefix := strings.TrimSpace(routeConfig.Prefix)
	if prefix == "" {
		return nil, errHTTPRoutePrefixIsRequired
	}
	if !strings.HasPrefix(prefix, "/") {
		return nil, fmt.Errorf("http route prefix %q must start with /", prefix)
	}
	prefix = utils.NormalizeURLPath(prefix)

	if staticRoot := strings.TrimSpace(routeConfig.StaticRoot); staticRoot != "" {
		return &httpRoute{
			prefix:      prefix,
			staticRoot:  staticRoot,
			staticIndex: strings.TrimSpace(routeConfig.StaticIndex),
		}, nil
	}

	upstreamInput := strings.TrimSpace(routeConfig.Upstream)
	if upstreamInput == "" {
		return nil, fmt.Errorf("http route %q upstream is required", prefix)
	}
	upstream, err := utils.NormalizeHTTPUpstream(upstreamInput)
	if err != nil {
		return nil, fmt.Errorf("http route %q upstream: %w", prefix, err)
	}

	return &httpRoute{
		prefix:         prefix,
		upstream:       upstream,
		upstreamPath:   upstream.Path,
		upstreamDomain: utils.NormalizeHostname(upstream.Hostname()),
	}, nil
}

func (r *httpRoute) baseHandler() http.Handler {
	if r.staticRoot != "" {
		return staticsite.NewHandler(r.prefix, r.staticRoot, r.staticIndex)
	}
	return &httputil.ReverseProxy{
		Transport:      newUpstreamTransport(),
		Rewrite:        r.rewriteProxyRequest,
		ModifyResponse: r.rewriteProxyResponse,
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			log.Error().Err(err).
				Str("route_prefix", r.prefix).
				Str("upstream", r.upstream.String()).
				Msg("http route proxy failed")
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}
}

type upstreamTransport struct {
	http1 *http.Transport
	h2c   *http.Transport
}

// newUpstreamTransport adapts http.DefaultTransport to a proxy in front of one
// local app: many connections under load, none left idle for long, and prior-
// knowledge h2c when an HTTP/2 client forwards native gRPC to a cleartext
// upstream.
func newUpstreamTransport() http.RoundTripper {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return http.DefaultTransport
	}
	http1 := cloneUpstreamTransport(base)
	h2c := cloneUpstreamTransport(base)
	h2c.Protocols = new(http.Protocols)
	h2c.Protocols.SetUnencryptedHTTP2(true)
	return &upstreamTransport{http1: http1, h2c: h2c}
}

func cloneUpstreamTransport(base *http.Transport) *http.Transport {
	transport := base.Clone()
	if transport.MaxIdleConnsPerHost == 0 {
		transport.MaxIdleConnsPerHost = upstreamIdleConnections
	}
	if transport.IdleConnTimeout == 0 || transport.IdleConnTimeout > upstreamIdleTimeout {
		transport.IdleConnTimeout = upstreamIdleTimeout
	}
	return transport
}

func (t *upstreamTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if isCleartextGRPCRequest(req) {
		return t.h2c.RoundTrip(req)
	}
	return t.http1.RoundTrip(req)
}

func isCleartextGRPCRequest(req *http.Request) bool {
	if req == nil || req.ProtoMajor != 2 || req.URL == nil || !strings.EqualFold(req.URL.Scheme, "http") {
		return false
	}
	ct, _, _ := strings.Cut(req.Header.Get("Content-Type"), ";")
	ct = strings.TrimSpace(ct)
	const prefix = "application/grpc"
	if len(ct) < len(prefix) || !strings.EqualFold(ct[:len(prefix)], prefix) {
		return false
	}
	return len(ct) == len(prefix) || ct[len(prefix)] == '+'
}

func (r *httpRoute) rewriteProxyRequest(pr *httputil.ProxyRequest) {
	path := utils.NormalizeURLPath(pr.In.URL.Path)
	if path != "/" && strings.HasSuffix(pr.In.URL.Path, "/") {
		path += "/"
	}
	rawPath := pr.In.URL.RawPath
	if r.prefix != "/" {
		switch path {
		case r.prefix:
			path = "/"
		default:
			path = strings.TrimPrefix(path, r.prefix)
			path = cmp.Or(path, "/")
		}

		if rawPath == r.prefix {
			rawPath = "/"
		} else if rest, ok := strings.CutPrefix(rawPath, r.prefix+"/"); ok {
			rawPath = "/" + rest
		}
	}

	pr.Out.URL.Path = path
	pr.Out.URL.RawPath = rawPath
	pr.Out.URL.RawQuery = pr.In.URL.RawQuery
	pr.SetURL(r.upstream)

	pr.Out.Host = pr.In.Host

	utils.DelHeaderSpellings(
		pr.Out.Header,
		"X-Forwarded-For",
		"X-Forwarded-Host",
		"X-Forwarded-Proto",
		"X-Forwarded-Prefix",
		"X-Real-IP",
		"Forwarded",
	)
	pr.SetXForwarded()

	if pr.In.TLS == nil {
		proto, _, _ := strings.Cut(pr.In.Header.Get("X-Forwarded-Proto"), ",")
		if proto = strings.ToLower(strings.TrimSpace(proto)); proto != "" {
			pr.Out.Header.Set("X-Forwarded-Proto", proto)
		}
	}

	if r.prefix != "/" {
		pr.Out.Header.Set("X-Forwarded-Prefix", r.prefix)
	}
}

func isSafeAbsoluteURLPath(value string) bool {
	return strings.HasPrefix(value, "/") &&
		(len(value) == 1 || (value[1] != '/' && value[1] != '\\'))
}

func (r *httpRoute) rewriteProxyResponse(resp *http.Response) error {
	if resp == nil || resp.Request == nil {
		return nil
	}

	header := resp.Header
	publicHost := resp.Request.Header.Get("X-Forwarded-Host")
	publicScheme := resp.Request.Header.Get("X-Forwarded-Proto")
	r.rewriteProxyLocation(header, publicHost, publicScheme)
	r.rewriteProxyCookies(header, publicHost)
	return nil
}

func (r *httpRoute) mapPublicPath(raw string) string {
	trailingSlash := strings.HasSuffix(raw, "/")
	raw = utils.NormalizeURLPath(raw)
	if trailingSlash && raw != "/" {
		raw += "/"
	}
	if r.prefix != "/" && (raw == r.prefix || strings.HasPrefix(raw, r.prefix+"/")) {
		return raw
	}

	rest := raw
	if r.upstreamPath != "/" {
		switch {
		case raw == r.upstreamPath:
			rest = "/"
		case strings.HasPrefix(raw, r.upstreamPath+"/"):
			rest = strings.TrimPrefix(raw, r.upstreamPath)
		}
	}

	if r.prefix == "/" {
		return rest
	}
	if rest == "/" {
		return r.prefix
	}
	return r.prefix + rest
}

func (r *httpRoute) rewriteProxyLocation(header http.Header, publicHost, publicScheme string) {
	location := header.Get("Location")
	if location == "" {
		return
	}
	parsed, err := url.Parse(location)
	if err != nil {
		return
	}
	target := r.rewriteProxyLocationTarget(parsed, location, publicHost, publicScheme)
	if target == nil {
		return
	}
	mapped := r.mapPublicPath(target.Path)
	if isSafeAbsoluteURLPath(mapped) {
		target.Path = mapped
		target.RawPath = ""
		header.Set("Location", target.String())
	}
}

func (r *httpRoute) rewriteProxyLocationTarget(parsed *url.URL, location, publicHost, publicScheme string) *url.URL {
	switch {
	case parsed.IsAbs():
		if (strings.EqualFold(parsed.Scheme, r.upstream.Scheme) && strings.EqualFold(parsed.Host, r.upstream.Host)) ||
			strings.EqualFold(parsed.Host, publicHost) {
			parsed.Scheme = publicScheme
			parsed.Host = publicHost
		} else {
			return nil
		}
	case parsed.Host == "" && isSafeAbsoluteURLPath(location):
	default:
		return nil
	}
	return parsed
}

func (r *httpRoute) rewriteProxyCookies(header http.Header, publicHost string) {
	values := header.Values("Set-Cookie")
	if len(values) == 0 {
		return
	}
	publicDomain := publicHost
	if host, port, err := net.SplitHostPort(publicDomain); err == nil && port != "" {
		publicDomain = host
	}
	publicDomain = utils.NormalizeHostname(strings.Trim(publicDomain, "[]"))
	header.Del("Set-Cookie")
	for _, value := range values {
		cookie, err := http.ParseSetCookie(value)
		if err != nil {
			header.Add("Set-Cookie", value)
			continue
		}
		changed := false
		if cookie.Path != "" {
			if rewritten := r.mapPublicPath(cookie.Path); rewritten != cookie.Path {
				cookie.Path = rewritten
				changed = true
			}
		}
		domain := utils.NormalizeHostname(strings.TrimPrefix(cookie.Domain, "."))
		matchesDomain := domain == r.upstreamDomain || utils.IsLocalRelayHost(domain)
		if domain != "" && domain != publicDomain && matchesDomain {
			cookie.Domain = ""
			changed = true
		}
		if changed {
			header.Add("Set-Cookie", cookie.String())
		} else {
			header.Add("Set-Cookie", value)
		}
	}
}
