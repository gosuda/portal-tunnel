package tunnel

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/gateway"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/gvx"
	"github.com/gosuda/portal-tunnel/v2/portal/direct"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/portal/namespace"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

// Runtime owns the assembled Portal tunnel, its low-level exposure, any
// parallel Direct Connect IVNP listener, and any supervised gvx workload.
type Runtime struct {
	Identity     types.Identity
	Exposure     *sdk.Exposure
	Direct       *direct.Listener
	InspectorURL string
	workload     *gvx.Workload
	gateway      *gateway.HTTPGateway
	handler      http.Handler
	target       string
	udpTarget    string
	authProvider atomic.Pointer[authProviderCheck]

	metadataMu sync.RWMutex
	metadata   types.LeaseMetadata
}

type authProviderCheck struct{ err error }

var errWorkloadExitedCleanly = errors.New("gvx workload exited")

func buildExposedRoutes(resolved Config) ([]gateway.ExposedHTTPRoute, error) {
	if !resolved.usesHTTP() {
		return nil, nil
	}
	if resolved.Serve != "" {
		root, index, err := utils.ResolveStaticSite(resolved.Serve)
		if err != nil {
			return nil, fmt.Errorf("resolve static site %q: %w", resolved.Serve, err)
		}
		return []gateway.ExposedHTTPRoute{{Prefix: "/", StaticRoot: root, StaticIndex: index}}, nil
	}
	if len(resolved.HTTPRoutes) == 0 {
		return []gateway.ExposedHTTPRoute{{Prefix: "/", Upstream: resolved.TargetAddr}}, nil
	}
	routes := make([]gateway.ExposedHTTPRoute, len(resolved.HTTPRoutes))
	for i, route := range resolved.HTTPRoutes {
		routes[i] = gateway.ExposedHTTPRoute{
			Prefix:   route.Prefix,
			Upstream: route.Upstream,
			Methods:  slices.Clone(route.Methods),
			Amount:   route.Amount,
		}
	}
	return routes, nil
}

func buildExposureOptions(resolved Config) []sdk.Option {
	opts := []sdk.Option{
		sdk.WithMITMProtection(resolved.BanMITMEnabled()),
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

func (runtime *Runtime) composeHTTPHandler(resolved Config, routes []gateway.ExposedHTTPRoute) (http.Handler, error) {
	var err error
	runtime.gateway, err = gateway.ComposeHTTPRoutes(routes, resolved.X402Config)
	if err != nil {
		return nil, err
	}
	if resolved.Inspect {
		runtime.InspectorURL, err = runtime.gateway.StartInspector(resolved.InspectBodies)
		if err != nil {
			return nil, err
		}
		log.Info().Str("inspector_url", runtime.InspectorURL).Bool("capture_bodies", resolved.InspectBodies).
			Msg("local HTTP inspector listening; captures are in memory; bodies may contain secrets when enabled")
	}
	var handler http.Handler = runtime.gateway
	if !resolved.IsZero() {
		auth := resolved.AuthConfig
		auth.PublicHosts = runtime.publicHosts
		handler, err = appauth.New(handler, runtime.Identity, auth)
		if err != nil {
			return nil, err
		}
	}
	if len(resolved.StripRequestHeaders) > 0 {
		handler, err = gateway.NewStripRequestHeaders(handler, resolved.StripRequestHeaders)
		if err != nil {
			return nil, err
		}
	}
	return handler, nil
}

// Start resolves an execution copy and owns its workload, exposure, and HTTP gateway.
func Start(ctx context.Context, config Config) (_ *Runtime, err error) {
	config, err = config.Resolve()
	if err != nil {
		return nil, err
	}
	runtime := &Runtime{
		metadata: config.Copy(),
	}
	defer func() {
		if err != nil {
			_ = runtime.Close()
		}
	}()

	if config.Gvx != nil {
		runtime.workload, err = gvx.Start(ctx, *config.Gvx)
		if err != nil {
			return nil, err
		}
		config.TargetAddr = runtime.workload.UpstreamURL()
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
	if config.Direct {
		var statementToken string
		runtime.Direct, statementToken, err = startDirectListener(ctx, config, listenerIdentity)
		if err != nil {
			return nil, fmt.Errorf("failed to start direct connect listener: %w", err)
		}
		config.DirectStatement = statementToken
		runtime.metadata.DirectStatement = statementToken
	}
	if usesRelayExposure {
		runtime.Exposure, err = sdk.Expose(ctx, listenerIdentity, config.RelayURLs, buildExposureOptions(config)...)
		if err != nil {
			return nil, fmt.Errorf("failed to start relays: %w", err)
		}
	}
	runtime.Identity = listenerIdentity
	runtime.target = config.TargetAddr
	if config.UDPEnabled {
		runtime.udpTarget = cmp.Or(config.UDPAddr, config.TargetAddr)
	}
	if !config.usesHTTP() {
		return runtime, nil
	}
	if runtime.handler, err = runtime.composeHTTPHandler(config, routes); err != nil {
		return nil, err
	}
	if !config.IsZero() {
		go func() {
			checkErr := appauth.Check(ctx, config.AuthConfig)
			if ctx.Err() != nil {
				return
			}
			runtime.authProvider.Store(&authProviderCheck{err: checkErr})
			if checkErr != nil {
				log.Warn().Err(checkErr).Str("address", runtime.Identity.Address).Msg("application auth provider is not usable; visitors cannot sign in until it is")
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
	if runtime.udpTarget == "" || runtime.Direct.PacketPort() == "" {
		return runStream(ctx)
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg        sync.WaitGroup
		streamErr error
		udpErr    error
	)
	wg.Go(func() {
		streamErr = runStream(runCtx)
		cancel()
	})
	wg.Go(func() {
		udpErr = runtime.Direct.ProxyUDP(runCtx, runtime.udpTarget)
		cancel()
	})
	wg.Wait()
	if ctx.Err() != nil {
		return nil
	}
	return errors.Join(streamErr, udpErr)
}

func (runtime *Runtime) serveDirect(ctx context.Context) error {
	directCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var refreshWG sync.WaitGroup
	refreshWG.Go(func() {
		runtime.runDirectStatementRefresh(directCtx)
	})
	err := runtime.runDirect(directCtx)
	cancel()
	refreshWG.Wait()
	if ctx.Err() != nil {
		return nil
	}
	if runtime.Exposure != nil {
		runtime.clearPublishedDirectStatement()
		if err != nil {
			log.Warn().Err(err).Msg("direct connect listener stopped")
		}
	}
	return err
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
			runtime.metadataMu.Lock()
			if ctx.Err() != nil {
				runtime.metadataMu.Unlock()
				return
			}
			runtime.metadata.DirectStatement = token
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
	if runtime.Direct == nil && runtime.Exposure == nil && runtime.workload == nil {
		return nil
	}
	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	if runtime.workload != nil {
		go func() {
			select {
			case <-runCtx.Done():
			case <-runtime.workload.Done():
				cancel(cmp.Or(runtime.workload.ExitErr(), errWorkloadExitedCleanly))
			}
		}()
	}

	var (
		wg          sync.WaitGroup
		exposureErr error
		directErr   error
	)
	if runtime.Exposure != nil {
		wg.Go(func() {
			exposureErr = runtime.runExposure(runCtx)
			cancel(nil)
		})
	}
	if runtime.Direct != nil {
		wg.Go(func() {
			directErr = runtime.serveDirect(runCtx)
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil
	}
	cause := context.Cause(runCtx)
	if errors.Is(cause, errWorkloadExitedCleanly) || errors.Is(cause, context.Canceled) {
		cause = nil
	}
	return errors.Join(cause, exposureErr, directErr)
}

// Close drains/closes any Direct Connect listener, unregisters the exposure,
// releases the gateway runtime, and stops any supervised gvx workload.
func (runtime *Runtime) Close() error {
	if runtime == nil {
		return nil
	}
	var errs []error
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
	if runtime.workload != nil {
		errs = append(errs, runtime.workload.Close())
	}
	return errors.Join(errs...)
}
