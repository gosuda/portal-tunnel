package tunnel

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/gateway"
	"github.com/gosuda/portal-tunnel/v2/portal/direct"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/portal/namespace"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
	"github.com/gosuda/portal-tunnel/v2/sdk/webupgrade"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

// Runtime owns the assembled Portal tunnel, its low-level exposure, and any
// parallel Direct Connect IVNP listener.
type Runtime struct {
	Identity         types.Identity
	Exposure         *sdk.Exposure
	Direct           *direct.Listener
	InspectorURL     string
	gateway          *gateway.HTTPGateway
	webUpgrade       *webupgrade.Handler
	webUpgradeStream http.Handler
	handler          http.Handler
	target           string
	udpTarget        string
	authProvider     atomic.Pointer[authProviderCheck]

	metadataMu     sync.RWMutex
	metadata       types.LeaseMetadata
	webUpgradeStmt string
}

type authProviderCheck struct{ err error }

func buildExposedRoutes(resolved Config) ([]gateway.ExposedHTTPRoute, error) {
	routes := make([]gateway.ExposedHTTPRoute, 0)
	if !resolved.usesHTTP() {
		return routes, nil
	}
	if serve := strings.TrimSpace(resolved.Serve); serve != "" {
		root, index, err := utils.ResolveStaticSite(serve)
		if err != nil {
			return nil, fmt.Errorf("resolve static site %q: %w", serve, err)
		}
		routes = append(routes, gateway.ExposedHTTPRoute{Prefix: "/", StaticRoot: root, StaticIndex: index})
	}
	for _, route := range resolved.HTTPRoutes {
		routes = append(routes, gateway.ExposedHTTPRoute{
			Prefix: route.Prefix, Upstream: route.Upstream,
			Methods: append([]string(nil), route.Methods...), Amount: route.Amount,
		})
	}
	if len(routes) == 0 {
		routes = append(routes, gateway.ExposedHTTPRoute{Prefix: "/", Upstream: resolved.TargetAddr})
	}
	return routes, nil
}

func buildExposureOptions(resolved Config) []sdk.Option {
	opts := []sdk.Option{
		sdk.WithMITMProtection(resolved.BanMITM != nil && *resolved.BanMITM),
		sdk.WithTLSCertificate(resolved.TLSCert, resolved.TLSKey),
		sdk.WithMetadata(resolved.LeaseMetadata),
	}
	if resolved.Replica {
		opts = append(opts, sdk.WithReplicas())
	}
	if resolved.TLSAuto {
		opts = append(opts, sdk.WithAutomaticTLS(resolved.TLSStateDir, resolved.TLSRequireLocal))
	}
	if monitor := resolved.certificateMonitor(); monitor != nil {
		opts = append(opts, sdk.WithCertificateMonitoring(monitor.StateDir, monitor.BaselineFile, monitor.DNSResolver))
	}
	if resolved.UDPEnabled {
		opts = append(opts, sdk.WithUDP())
	}
	if resolved.TCPEnabled {
		opts = append(opts, sdk.WithTCP())
	}
	if resolved.OverlayRequire {
		opts = append(opts, sdk.WithOverlayRequire())
	} else if resolved.Overlay {
		opts = append(opts, sdk.WithOverlay())
	}
	if resolved.DiscoveryEnabled() {
		opts = append(opts, sdk.WithDiscovery(resolved.RelayLimit()))
	}
	if resolved.Cache != nil {
		opts = append(opts, sdk.WithStaticRelayCache(resolved.Serve, resolved.Cache.TTL))
	}
	return opts
}

func composeTunnelHandler(resolved Config, runtime *Runtime, listenerIdentity types.Identity, routes []gateway.ExposedHTTPRoute) (http.Handler, error) {
	var handler http.Handler
	var err error
	if runtime.gateway, err = gateway.ComposeHTTPRoutes(routes, resolved.X402Config); err == nil {
		handler = runtime.gateway
	}
	if err == nil && resolved.Inspect {
		runtime.InspectorURL, err = runtime.gateway.StartInspector(resolved.InspectBodies)
		if err == nil {
			log.Info().Str("inspector_url", runtime.InspectorURL).Bool("capture_bodies", resolved.InspectBodies).
				Msg("local HTTP inspector listening; captures are in memory; bodies may contain secrets when enabled")
		}
	}
	if err == nil && len(resolved.UpgradePaths) > 0 {
		var staticRoot string
		routePrefixes := make([]string, 0, len(routes))
		for _, r := range routes {
			if r.StaticRoot != "" && r.Prefix == "/" {
				staticRoot = r.StaticRoot
			}
			routePrefixes = append(routePrefixes, r.Prefix)
		}
		runtime.webUpgrade, err = webupgrade.New(handler, webupgrade.Config{
			Identity:        listenerIdentity,
			UpgradePaths:    resolved.UpgradePaths,
			UpgradeMinSize:  resolved.UpgradeMinSize,
			StaticRoot:      staticRoot,
			RoutePrefixes:   routePrefixes,
			RelayedOnly:     resolved.DirectRelayedOnly,
			DirectStatement: runtime.currentWebUpgradeDirectStatement,
			AllowedHost:     runtime.allowsPublicHost,
		})
		if err == nil {
			handler = runtime.webUpgrade
			streamHandler := runtime.webUpgrade.StreamHandler()
			if len(resolved.StripRequestHeaders) > 0 {
				streamHandler, err = gateway.NewStripRequestHeaders(streamHandler, resolved.StripRequestHeaders)
			}
			runtime.webUpgradeStream = streamHandler
		}
	}
	if err == nil && !resolved.IsZero() {
		auth := resolved.AuthConfig
		auth.PublicHosts = runtime.publicHosts
		handler, err = appauth.New(handler, listenerIdentity, auth)
	}
	if err == nil && len(resolved.StripRequestHeaders) > 0 {
		handler, err = gateway.NewStripRequestHeaders(handler, resolved.StripRequestHeaders)
	}
	if err != nil {
		_ = runtime.Close()
		return nil, err
	}
	return handler, nil
}

// Start resolves an execution copy and owns its exposure and HTTP gateway.
func Start(ctx context.Context, config Config) (*Runtime, error) {
	config, err := config.Resolve()
	if err != nil {
		return nil, err
	}
	routes, err := buildExposedRoutes(config)
	if err != nil {
		return nil, err
	}
	listenerIdentity, err := identity.LoadOrCreate(config.Name, config.IdentityPath, config.IdentityJSON)
	if err != nil {
		return nil, fmt.Errorf("resolve identity: %w", err)
	}
	usesRelayExposure := config.DiscoveryEnabled() || len(config.RelayURLs) > 0 || !config.Direct
	// An unnamed Keyless HTTP exposure draws a random service name in sdk.Expose.
	// Draw it up front when Direct Connect is also enabled so the signed
	// DirectStatement binds the exact service name registered on the relay.
	if config.Direct && usesRelayExposure && strings.TrimSpace(listenerIdentity.Name) == "" &&
		!config.TLSAuto && config.TLSCert == "" && !config.UDPEnabled && !config.TCPEnabled && !config.Replica {
		listenerIdentity.Name = namespace.RandomServiceName()
	}
	var (
		directLn       *direct.Listener
		statementToken string
		webUpgradeStmt string
	)
	if config.Direct {
		directLn, statementToken, err = startDirectListener(ctx, config, listenerIdentity)
		if err != nil {
			return nil, fmt.Errorf("failed to start direct connect listener: %w", err)
		}
		config.DirectStatement = statementToken
		if len(config.UpgradePaths) > 0 {
			webUpgradeStmt, err = directLn.StatementTokenForPort(types.WebUpgradeStreamPort)
			if err != nil {
				_ = directLn.Close()
				return nil, fmt.Errorf("sign web upgrade direct statement: %w", err)
			}
		}
	}
	var exposure *sdk.Exposure
	if usesRelayExposure {
		exposure, err = sdk.Expose(ctx, listenerIdentity, config.RelayURLs, buildExposureOptions(config)...)
		if err != nil {
			if directLn != nil {
				_ = directLn.Close()
			}
			return nil, fmt.Errorf("failed to start relays: %w", err)
		}
	}
	runtime := &Runtime{
		Identity:       listenerIdentity,
		Exposure:       exposure,
		Direct:         directLn,
		target:         config.TargetAddr,
		metadata:       config.Copy(),
		webUpgradeStmt: webUpgradeStmt,
	}
	if config.UDPEnabled {
		runtime.udpTarget = cmp.Or(config.UDPAddr, config.TargetAddr)
	}
	if !config.usesHTTP() {
		return runtime, nil
	}
	if runtime.handler, err = composeTunnelHandler(config, runtime, listenerIdentity, routes); err != nil {
		return nil, err
	}
	if !config.IsZero() {
		go func() {
			err := appauth.Check(ctx, config.AuthConfig)
			if ctx.Err() != nil {
				return
			}
			runtime.authProvider.Store(&authProviderCheck{err: err})
			if err != nil {
				log.Warn().Err(err).Str("address", runtime.Identity.Address).Msg("application auth provider is not usable; visitors cannot sign in until it is")
			}
		}()
	}
	return runtime, nil
}

func startDirectListener(ctx context.Context, config Config, listenerIdentity types.Identity) (*direct.Listener, string, error) {
	part, err := ivnpnet.NormalizeParticipation(config.DirectParticipation)
	if err != nil {
		return nil, "", err
	}
	lanEnabled := config.DirectLANEnabled()
	ln, err := direct.Listen(ctx, direct.ListenerConfig{
		Identity:       listenerIdentity,
		StateDir:       config.DirectStateDir,
		Listen:         config.DirectListen,
		Participation:  part,
		LAN:            &lanEnabled,
		RelayedOnly:    config.DirectRelayedOnly,
		MeshConfigPath: config.DirectMeshConfig,
		PrivateOnly:    !config.DiscoveryEnabled(),
		EnableUDP:      config.UDPEnabled,
	})
	if err != nil {
		return nil, "", err
	}
	statementToken, err := ln.StatementToken()
	if err != nil {
		_ = ln.Close()
		return nil, "", err
	}
	ev := log.Info().
		Str("event", "direct_ready").
		Str("address", listenerIdentity.Address).
		Str("direct_destination", ln.Destination()).
		Str("direct_stream_port", ln.StreamPort()).
		Bool("relayed_only", config.DirectRelayedOnly).
		Str("direct_statement", statementToken)
	if ln.PacketPort() != "" {
		ev = ev.Str("direct_packet_port", ln.PacketPort())
	}
	ev.Msg("direct connect listener ready")
	return ln, statementToken, nil
}

func (runtime *Runtime) publicHosts() []appauth.PublicHost {
	if runtime.Exposure == nil {
		return nil
	}
	var hosts []appauth.PublicHost
	for _, relay := range runtime.Exposure.Relays() {
		if relay.PublicURL != relay.AliasURL {
			hosts = append(hosts, appauth.PublicHost{URL: relay.PublicURL})
		}
		hosts = append(hosts, appauth.PublicHost{URL: relay.AliasURL, Epoch: relay.AliasEpoch, Since: relay.AliasSince})
	}
	return hosts
}

func (runtime *Runtime) allowsPublicHost(rawHost string) bool {
	if runtime == nil {
		return false
	}
	return allowsPublicHostForRelays(runtime.Identity, runtime.Exposure.Relays(), runtime.Exposure != nil, rawHost)
}

func allowsPublicHostForRelays(id types.Identity, relays []sdk.RelayStatus, hasExposure bool, rawHost string) bool {
	if strings.Contains(rawHost, "/") {
		return false
	}
	want, err := utils.NormalizeHTTPSAuthority(rawHost)
	if err != nil || want == "" {
		return false
	}
	if !hasExposure {
		return true
	}
	parsedWant, err := url.Parse("https://" + want)
	if err != nil {
		return false
	}
	wantHost := utils.NormalizeHostname(parsedWant.Hostname())
	wantPort := parsedWant.Port()

	expectedLabel := strings.ToLower(strings.TrimSpace(id.Name))
	if expectedLabel == "" {
		expectedLabel = types.UnnamedServiceLabel
	}
	var canonicalRoot string
	if addr, addrErr := namespace.CanonicalAddress(wantHost); addrErr == nil && strings.EqualFold(addr, id.Address) {
		label, rest, _ := strings.Cut(wantHost, ".")
		_, root, _ := strings.Cut(rest, ".")
		if strings.EqualFold(label, expectedLabel) && root != "" {
			canonicalRoot = root
		}
	}

	for _, relay := range relays {
		for _, candidateURL := range []string{relay.PublicURL, relay.AliasURL} {
			if candidateURL == "" {
				continue
			}
			candAuth, cErr := utils.NormalizeHTTPSAuthority(candidateURL)
			if cErr != nil {
				continue
			}
			if candAuth == want {
				return true
			}
			if canonicalRoot != "" {
				if u, uErr := url.Parse("https://" + candAuth); uErr == nil && u.Port() == wantPort {
					_, candRoot, ok := strings.Cut(utils.NormalizeHostname(u.Hostname()), ".")
					if ok && strings.EqualFold(candRoot, canonicalRoot) {
						return true
					}
				}
			}
		}
	}
	return false
}

// WebUpgradeStreamHandler returns the tunnel-enforced HTTP handler for upgraded
// browser download streams, or nil when browser download upgrade is not active.
func (runtime *Runtime) WebUpgradeStreamHandler() http.Handler {
	if runtime == nil || runtime.webUpgrade == nil || !runtime.webUpgrade.Enabled() {
		return nil
	}
	if runtime.webUpgradeStream != nil {
		return runtime.webUpgradeStream
	}
	return runtime.webUpgrade.StreamHandler()
}

// WebUpgradeStats returns tunnel-side browser download upgrade counters.
func (runtime *Runtime) WebUpgradeStats() webupgrade.Stats {
	if runtime == nil || runtime.webUpgrade == nil {
		return webupgrade.Stats{}
	}
	return runtime.webUpgrade.Stats()
}

// AuthProviderCheck reports whether the startup check of the application auth
// provider has finished and, if it failed, why the provider is not usable.
func (runtime *Runtime) AuthProviderCheck() (checked bool, err error) {
	if check := runtime.authProvider.Load(); check != nil {
		return true, check.err
	}
	return false, nil
}

func (runtime *Runtime) runDirect(ctx context.Context) error {
	streamLn := runtime.Direct.StreamListener()
	runStream := func(runCtx context.Context) error {
		if runtime.handler != nil {
			return direct.ServeHTTP(runCtx, streamLn, runtime.handler)
		}
		return direct.ProxyTCP(runCtx, streamLn, runtime.target)
	}
	upgradeHandler := runtime.WebUpgradeStreamHandler()
	hasUDP := runtime.udpTarget != "" && runtime.Direct.PacketPort() != ""
	if !hasUDP && (upgradeHandler == nil || runtime.Direct.Node() == nil) {
		return runStream(ctx)
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg         sync.WaitGroup
		streamErr  error
		udpErr     error
		upgradeErr error
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		streamErr = runStream(runCtx)
		cancel()
	}()
	if hasUDP {
		wg.Add(1)
		go func() {
			defer wg.Done()
			udpErr = runtime.Direct.ProxyUDP(runCtx, runtime.udpTarget)
			cancel()
		}()
	}
	if upgradeHandler != nil && runtime.Direct.Node() != nil {
		upgradeLn, err := runtime.Direct.Node().ListenStream(runCtx, types.WebUpgradeStreamPort)
		if err != nil {
			cancel()
			wg.Wait()
			return fmt.Errorf("listen web upgrade stream port %s: %w", types.WebUpgradeStreamPort, err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer upgradeLn.Close()
			upgradeErr = direct.ServeHTTP(runCtx, upgradeLn, upgradeHandler)
			cancel()
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil
	}
	return errors.Join(streamErr, udpErr, upgradeErr)
}

func (runtime *Runtime) runExposure(ctx context.Context) error {
	if runtime.handler != nil {
		return sdk.RunHTTP(ctx, runtime.Exposure, runtime.handler, "")
	}
	return sdk.ProxyWithConfig(ctx, runtime.Exposure, sdk.ProxyConfig{
		TCPTarget: runtime.target,
		UDPTarget: runtime.udpTarget,
	})
}

// CurrentDirectStatement returns the latest signed DirectStatement token.
func (runtime *Runtime) CurrentDirectStatement() string {
	if runtime == nil {
		return ""
	}
	runtime.metadataMu.RLock()
	defer runtime.metadataMu.RUnlock()
	return runtime.metadata.DirectStatement
}

func (runtime *Runtime) currentWebUpgradeDirectStatement() string {
	if runtime == nil {
		return ""
	}
	runtime.metadataMu.RLock()
	defer runtime.metadataMu.RUnlock()
	if runtime.Direct != nil {
		return runtime.webUpgradeStmt
	}
	return runtime.metadata.DirectStatement
}

// UpdateMetadata updates lease metadata on the running exposure while preserving
// any active Direct Connect statement published by this runtime.
func (runtime *Runtime) UpdateMetadata(meta types.LeaseMetadata) error {
	if runtime == nil {
		return nil
	}
	runtime.metadataMu.Lock()
	defer runtime.metadataMu.Unlock()
	next := meta.Copy()
	if runtime.Direct != nil && strings.TrimSpace(next.DirectStatement) == "" {
		next.DirectStatement = runtime.metadata.DirectStatement
	}
	runtime.metadata = next
	if runtime.Exposure == nil {
		return nil
	}
	return runtime.Exposure.UpdateMetadata(next)
}

func (runtime *Runtime) clearPublishedDirectStatement() {
	if runtime == nil {
		return
	}
	runtime.metadataMu.Lock()
	defer runtime.metadataMu.Unlock()
	runtime.webUpgradeStmt = ""
	if runtime.metadata.DirectStatement == "" {
		return
	}
	runtime.metadata.DirectStatement = ""
	if runtime.Exposure != nil {
		if err := runtime.Exposure.UpdateMetadata(runtime.metadata.Copy()); err != nil {
			log.Warn().Err(err).Msg("failed to withdraw stopped direct connect statement")
		}
	}
}

func (runtime *Runtime) runDirectStatementRefresh(ctx context.Context) {
	if runtime == nil || runtime.Direct == nil {
		return
	}
	interval := direct.DefaultStatementTTL / 2
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			token, err := runtime.Direct.StatementToken()
			if err != nil {
				log.Warn().Err(err).Msg("failed to refresh direct connect statement")
				continue
			}
			var upgradeToken string
			if runtime.webUpgrade != nil {
				upgradeToken, err = runtime.Direct.StatementTokenForPort(types.WebUpgradeStreamPort)
				if err != nil {
					log.Warn().Err(err).Msg("failed to refresh web upgrade direct statement")
				}
			}
			runtime.metadataMu.Lock()
			if ctx.Err() != nil {
				runtime.metadataMu.Unlock()
				return
			}
			runtime.metadata.DirectStatement = token
			if upgradeToken != "" {
				runtime.webUpgradeStmt = upgradeToken
			}
			next := runtime.metadata.Copy()
			var pubErr error
			if runtime.Exposure != nil {
				pubErr = runtime.Exposure.UpdateMetadata(next)
			}
			runtime.metadataMu.Unlock()
			if pubErr != nil {
				log.Warn().Err(pubErr).Msg("failed to publish refreshed direct connect statement")
			}
		}
	}
}

func (runtime *Runtime) Run(ctx context.Context) error {
	switch {
	case runtime.Direct == nil && runtime.Exposure != nil:
		return runtime.runExposure(ctx)
	case runtime.Direct != nil && runtime.Exposure == nil:
		directCtx, cancelDirect := context.WithCancel(ctx)
		defer cancelDirect()
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.runDirectStatementRefresh(directCtx)
		}()
		err := runtime.runDirect(directCtx)
		cancelDirect()
		wg.Wait()
		return err
	case runtime.Direct == nil && runtime.Exposure == nil:
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	directCtx, cancelDirect := context.WithCancel(runCtx)
	defer cancelDirect()
	var (
		wg          sync.WaitGroup
		refreshWG   sync.WaitGroup
		exposureErr error
		directErr   error
	)
	refreshWG.Add(1)
	go func() {
		defer refreshWG.Done()
		runtime.runDirectStatementRefresh(directCtx)
	}()
	wg.Add(2)
	go func() {
		defer wg.Done()
		exposureErr = runtime.runExposure(runCtx)
		cancel()
	}()
	go func() {
		defer wg.Done()
		directErr = runtime.runDirect(directCtx)
		cancelDirect()
		refreshWG.Wait()
		if ctx.Err() == nil {
			runtime.clearPublishedDirectStatement()
			if directErr != nil {
				log.Warn().Err(directErr).Msg("direct connect listener stopped")
			}
		}
	}()
	wg.Wait()
	cancelDirect()
	refreshWG.Wait()
	if ctx.Err() != nil {
		return nil
	}
	return errors.Join(exposureErr, directErr)
}

// Close stops the exposure, drains/closes any Direct Connect listener, and
// releases the gateway's payment runtime, such as RPC connections and claim logs.
func (runtime *Runtime) Close() error {
	var errs []error
	if runtime.webUpgrade != nil {
		errs = append(errs, runtime.webUpgrade.Close())
	}
	if runtime.Direct != nil {
		drainCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = runtime.Direct.Drain(drainCtx)
		cancel()
		errs = append(errs, runtime.Direct.Close())
	}
	if runtime.Exposure != nil {
		errs = append(errs, runtime.Exposure.Close())
	}
	if runtime.gateway != nil {
		errs = append(errs, runtime.gateway.Close())
	}
	return errors.Join(errs...)
}
