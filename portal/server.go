package portal

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gosuda/keyless_tls/relay/l4"
	"github.com/quic-go/quic-go"
	"github.com/rs/zerolog/log"
	"golang.org/x/sync/errgroup"

	"github.com/gosuda/portal-tunnel/v2/portal/acme"
	"github.com/gosuda/portal-tunnel/v2/portal/cache"
	"github.com/gosuda/portal-tunnel/v2/portal/discovery"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/portal/keyless"
	"github.com/gosuda/portal-tunnel/v2/portal/namespace"
	"github.com/gosuda/portal-tunnel/v2/portal/overlay"
	"github.com/gosuda/portal-tunnel/v2/portal/transport"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

const (
	DefaultHTTPRedirectAddr    = ":80"
	DefaultOverlayDrainTimeout = 15 * time.Second
)

// OverlayConfig controls the relay's IVNP-backed overlay runtime.
// The zero value leaves the overlay disabled for hermetic Go callers; the
// relay-server CLI sets Mode to ivnpnet.ModeAuto by default (enabled when
// DiscoveryEnabled is true).
type OverlayConfig struct {
	Mode              ivnpnet.Mode
	Listen            string
	Advertise         string
	Participation     ivnpnet.Participation
	MaxTransitTunnels int
	MaxTransitBPS     int64
	Hops              int
	I2PFallback       bool
	MeshConfigPath    string
	DrainTimeout      time.Duration
	// AllowPrivatePeers and DisableReseed are Go-only test knobs; they are never
	// exposed as relay CLI flags or environment variables.
	AllowPrivatePeers bool
	DisableReseed     bool
}

func (c OverlayConfig) enabled(discoveryEnabled bool) bool {
	switch c.Mode {
	case ivnpnet.ModeOn:
		return true
	case ivnpnet.ModeAuto:
		return discoveryEnabled
	default:
		return false
	}
}

// HTTPRedirectConfig controls the optional canonical-portal HTTP listener.
// The zero value disables redirects and HSTS; an empty Addr defaults to :80.
type HTTPRedirectConfig struct {
	Enabled bool
	Addr    string
	HSTS    bool
}

type ServerConfig struct {
	// TenantCertificates opts into ACME quota use for explicitly approved tenants.
	TenantCertificates bool
	Cache              cache.Config
	Overlay            OverlayConfig
	PortalURL          string
	StateDir           string
	Bootstraps         []string
	DiscoveryEnabled   bool
	SNIPort            int
	HTTPRedirect       HTTPRedirectConfig
	SNIListenAddr      string
	MinPort            int
	MaxPort            int
	ACME               acme.Config
	// UnapprovedLeasesPerSource bounds the leases one source can hold without
	// being routable. Zero disables the bound.
	UnapprovedLeasesPerSource int
	// InspectionsPerSource bounds the public sockets one IPv4 address or IPv6
	// /64 can hold while the relay waits for their ClientHello. Zero leaves
	// only the server-wide inspection budget and lifts the per-source shares of
	// a lease and of the relay, for relays behind a TCP proxy where every visitor
	// shares the proxy's address.
	InspectionsPerSource int
	// DefaultIdentityBPS is the stream budget in bytes/second for identities
	// without an operator override. Zero permits unlimited traffic.
	DefaultIdentityBPS int

	// ApplicationOwnsDomainReport delegates types.PathSDKDomain to the
	// application handler, which can compose Server.DomainReport() itself.
	ApplicationOwnsDomainReport bool
}

// NormalizeHTTPRedirectConfig validates redirect settings without resolving names
// or binding sockets. Listener availability is checked only when the server starts.
func parsePortInRange(portStr string, min, max int, outErr error) (int, error) {
	n, err := strconv.Atoi(portStr)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", outErr, err)
	}
	if n < min || n > max {
		return 0, outErr
	}
	return n, nil
}

func parseRedirectTarget(portalURL string) (*url.URL, error) {
	target, err := url.Parse(strings.TrimSpace(portalURL))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errHTTPRedirectRequiresPortalURLAbsolute, err)
	}
	hasHTTPSOrigin := target.Scheme == "https" && utils.NormalizeHostname(target.Hostname()) != "" && target.Opaque == ""
	if !hasHTTPSOrigin || target.User != nil || strings.HasSuffix(target.Host, ":") {
		return nil, errHTTPRedirectRequiresPortalURLAbsolute
	}
	if port := target.Port(); port != "" {
		if _, err := parsePortInRange(port, 1, 65535, errHTTPRedirectPortalURLPortMust); err != nil {
			return nil, err
		}
	}
	return target, nil
}

func normalizeRedirectAddr(cfg HTTPRedirectConfig) (HTTPRedirectConfig, error) {
	cfg.Addr = cmp.Or(strings.TrimSpace(cfg.Addr), DefaultHTTPRedirectAddr)
	host, port, err := net.SplitHostPort(cfg.Addr)
	if err != nil {
		return HTTPRedirectConfig{}, fmt.Errorf("http redirect HTTP_REDIRECT_ADDR must be a host:port address: %w", err)
	}
	if strings.ContainsAny(host, " \t\r\n/#?@\\") {
		return HTTPRedirectConfig{}, errHTTPRedirectHTTPRedirectAddrHas
	}
	if strings.Contains(host, ":") {
		if _, err := netip.ParseAddr(host); err != nil {
			return HTTPRedirectConfig{}, fmt.Errorf("http redirect HTTP_REDIRECT_ADDR has an invalid IP address: %w", err)
		}
	}
	if _, err := parsePortInRange(port, 0, 65535, errHTTPRedirectHTTPRedirectAddrPort); err != nil {
		return HTTPRedirectConfig{}, err
	}
	return cfg, nil
}

func NormalizeHTTPRedirectConfig(cfg HTTPRedirectConfig, portalURL string) (HTTPRedirectConfig, error) {
	if !cfg.Enabled {
		return cfg, nil
	}
	if _, err := parseRedirectTarget(portalURL); err != nil {
		return HTTPRedirectConfig{}, err
	}
	return normalizeRedirectAddr(cfg)
}

// ValidateServerConfig normalizes server configuration and checks the
// invariants required before runtime resources are created.
func applyValidateServerConfigACME(cfg ServerConfig) (ServerConfig, error) {
	caDirURL, err := acme.NormalizeCADirURL(cfg.ACME.CADirURL)
	if err != nil {
		return ServerConfig{}, err
	}
	cfg.ACME.CADirURL = caDirURL
	if cfg.ACME.PublicIPs, err = acme.NormalizePublicIPs(cfg.ACME.PublicIPs); err != nil {
		return ServerConfig{}, err
	}
	if err := cfg.Cache.Validate(); err != nil {
		return ServerConfig{}, err
	}
	return cfg, nil
}

func applyValidateServerConfigRelayURLs(cfg ServerConfig) (ServerConfig, error) {
	selfRelayURL, err := utils.NormalizeRelayURL(cfg.PortalURL)
	if err != nil {
		return ServerConfig{}, fmt.Errorf("normalize portal url: %w", err)
	}
	if utils.PortalRootHost(selfRelayURL) == "" {
		return ServerConfig{}, errRootHostIsRequired
	}
	bootstraps, err := utils.NormalizeRelayURLs(cfg.Bootstraps...)
	if err != nil {
		return ServerConfig{}, fmt.Errorf("normalize bootstraps: %w", err)
	}
	cfg.PortalURL = selfRelayURL
	cfg.Bootstraps = bootstraps
	cfg.Bootstraps = removeRelayURL(cfg.Bootstraps, selfRelayURL)
	return cfg, nil
}

func ValidateServerConfig(cfg ServerConfig) (ServerConfig, error) {
	if cfg.DefaultIdentityBPS < 0 {
		return ServerConfig{}, errDefaultIdentityBPSMustNonNegative
	}
	if cfg.UnapprovedLeasesPerSource < 0 {
		return ServerConfig{}, errUnapprovedLeaseLimitNegative
	}
	if cfg.InspectionsPerSource < 0 {
		return ServerConfig{}, errInspectionsPerSourceNegative
	}
	cfg.PortalURL = strings.TrimSuffix(strings.TrimSpace(cfg.PortalURL), "/")
	cfg.StateDir = strings.TrimSpace(cfg.StateDir)
	if cfg.StateDir == "" {
		return ServerConfig{}, errStateDirectoryIsRequired
	}
	if strings.TrimSpace(cfg.ACME.KeyDir) == "" {
		cfg.ACME.KeyDir = cfg.StateDir
	}
	next, err := applyValidateServerConfigACME(cfg)
	if err != nil {
		return ServerConfig{}, err
	}
	cfg = next
	if err := validateOverlayConfig(&cfg); err != nil {
		return ServerConfig{}, err
	}
	if cfg.HTTPRedirect, err = NormalizeHTTPRedirectConfig(cfg.HTTPRedirect, cfg.PortalURL); err != nil {
		return ServerConfig{}, err
	}
	next, err = applyValidateServerConfigRelayURLs(cfg)
	if err != nil {
		return ServerConfig{}, err
	}
	cfg = next
	if cfg.TenantCertificates {
		issuanceConfig := cfg.ACME
		issuanceConfig.BaseDomain = utils.PortalRootHost(cfg.PortalURL)
		if err := issuanceConfig.ValidateTenantIssuanceState(); err != nil {
			return ServerConfig{}, fmt.Errorf("TENANT_CERTIFICATES requires usable TENANT_ISSUANCE_STATE_DIR: %w", err)
		}
	}
	if cfg.SNIPort == 0 {
		cfg.SNIPort = DefaultSNIPort(cfg.PortalURL)
	}
	if cfg.SNIPort <= 0 {
		cfg.SNIPort = 443
	}
	cfg.SNIListenAddr = cmp.Or(cfg.SNIListenAddr, fmt.Sprintf(":%d", cfg.SNIPort))
	return cfg, nil
}

// DefaultSNIPort returns the local SNI listener port for a deployment that
// leaves SNI_PORT unset: the explicit PORTAL_URL port when the canonical
// origin names one, otherwise 443.
func DefaultSNIPort(portalURL string) int {
	normalized, err := utils.NormalizeRelayURL(portalURL)
	if err != nil {
		return 443
	}
	parsed, err := url.Parse(normalized)
	if err != nil || parsed.Port() == "" {
		return 443
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || port < 1 || port > 65535 {
		return 443
	}
	return port
}

func (cfg ServerConfig) snapshot() ServerConfig {
	cfg.Bootstraps = slices.Clone(cfg.Bootstraps)
	return cfg
}

// ValidateTransportPolicy checks policy limits and the configured lease port range.
// Runtime availability is checked by Server.ValidateTransportPolicy.
func (cfg ServerConfig) ValidateTransportPolicy(udpEnabled bool, udpMaxLeases int, tcpEnabled bool, tcpMaxLeases int) error {
	if udpMaxLeases < 0 || tcpMaxLeases < 0 {
		return errTransportMaxLeasesMustNonNegative
	}
	if udpEnabled || tcpEnabled {
		minInRange := cfg.MinPort > 0 && cfg.MinPort <= 65535
		maxInRange := cfg.MaxPort > 0 && cfg.MaxPort <= 65535
		if !minInRange || !maxInRange || cfg.MinPort > cfg.MaxPort {
			return errTransportEnablementRequiresLeasePortRange
		}
	}
	return nil
}

var (
	errDefaultIdentityBPSMustNonNegative         = errors.New("default identity bps must be non-negative")
	errHTTPRedirectRequiresPortalURLAbsolute     = errors.New("http redirect requires PORTAL_URL to be an absolute HTTPS URL without credentials")
	errHTTPRedirectPortalURLPortMust             = errors.New("http redirect PORTAL_URL port must be between 1 and 65535")
	errHTTPRedirectHTTPRedirectAddrHas           = errors.New("http redirect HTTP_REDIRECT_ADDR has an invalid host")
	errHTTPRedirectHTTPRedirectAddrPort          = errors.New("http redirect HTTP_REDIRECT_ADDR port must be between 0 and 65535")
	errRelayOverlayRequiresDiscovery             = errors.New("relay overlay requires discovery")
	errStateDirectoryIsRequired                  = errors.New("state directory is required")
	errRootHostIsRequired                        = errors.New("root host is required")
	errTransportMaxLeasesMustNonNegative         = errors.New("transport max leases must be non-negative")
	errUnapprovedLeaseLimitNegative              = errors.New("unapproved leases per source must be non-negative")
	errInspectionsPerSourceNegative              = errors.New("inspections per source must be non-negative")
	errTransportEnablementRequiresLeasePortRange = errors.New("transport enablement requires a lease port range")
	errEnablingUDPRequiresRelayRestart           = errors.New("enabling udp requires a relay restart")
	errServerAlreadyStarted                      = errors.New("server already started")
	errJanitorIntervalMustBePositive             = errors.New("janitor interval must be positive")
)

type Server struct {
	cancel       context.CancelFunc
	group        *errgroup.Group
	shutdownOnce sync.Once

	ingressCtx         context.Context
	ingressMu          sync.Mutex
	ingressClosed      bool
	ingressConns       map[net.Conn]netip.Prefix
	ingressSources     map[netip.Prefix]int
	ingressSourceWarn  time.Time
	ingressInspectWarn time.Time
	ingressInspecting  int
	ingressTenants     int
	tenantSources      map[netip.Prefix]int
	tenantSourceWarn   time.Time
	ingressWorkers     sync.WaitGroup

	cfg         *utils.Snapshot[ServerConfig]
	identity    identity.RelayIdentity
	authority   identity.Authority
	acmeManager *acme.Manager
	proxy       proxy
	signer      *keyless.Signer

	apiHandoff       *handoffListener
	sniListener      net.Listener
	apiServer        *http.Server
	apiTLSClose      io.Closer
	redirectListener net.Listener
	redirectServer   *http.Server
	quicBackhaul     *quic.Listener
	quicBackhaulDone chan struct{}

	relaySet *discovery.RelaySet
	services *discovery.ServiceLookup
	registry *leaseRegistry
	overlay  *overlay.Runtime
}

func (s *Server) config() ServerConfig {
	return s.cfg.Load()
}

// SetTransportPolicy applies relay-owned transport enablement and capacity
// values to lease enforcement. Disabling UDP takes effect immediately: the
// QUIC backhaul listener keeps serving live transports, but the registry
// stops admitting new UDP leases. Enabling UDP at runtime is refused when no
// backhaul listener exists, since a listener cannot be created post-start.
func (s *Server) SetTransportPolicy(udpEnabled bool, udpMaxLeases int, tcpEnabled bool, tcpMaxLeases int) error {
	if err := s.ValidateTransportPolicy(udpEnabled, udpMaxLeases, tcpEnabled, tcpMaxLeases); err != nil {
		return err
	}
	s.registry.setTransportPolicy(udpEnabled, udpMaxLeases, tcpEnabled, tcpMaxLeases)
	return nil
}

// ValidateTransportPolicy checks whether a policy can be applied without
// changing enforcement. The relay can reject unsupported settings before
// persisting them. Runtime UDP availability is fixed once the server starts.
func (s *Server) ValidateTransportPolicy(udpEnabled bool, udpMaxLeases int, tcpEnabled bool, tcpMaxLeases int) error {
	cfg := s.config()
	if err := cfg.ValidateTransportPolicy(udpEnabled, udpMaxLeases, tcpEnabled, tcpMaxLeases); err != nil {
		return err
	}
	if s.group != nil && udpEnabled && s.quicBackhaul == nil {
		return errEnablingUDPRequiresRelayRestart
	}
	return nil
}

func (s *Server) supportsUDP() bool {
	enabled, _ := s.registry.udpPolicy()
	if !enabled {
		return false
	}
	return s.group == nil || s.quicBackhaul != nil
}

func (s *Server) supportsTCP() bool {
	enabled, _ := s.registry.tcpPortPolicy()
	return enabled
}

func (s *Server) Wait() error {
	if s.group == nil {
		return nil
	}
	err := s.group.Wait()
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func (s *Server) closeSNIServer() error {
	if s.sniListener == nil {
		return nil
	}
	if err := s.sniListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

func (s *Server) shutdownRedirectServer(ctx context.Context) error {
	if s.redirectServer == nil {
		return nil
	}
	err := s.redirectServer.Shutdown(ctx)
	if err != nil {
		_ = s.redirectServer.Close()
	}
	_ = s.redirectListener.Close()
	return err
}

func (s *Server) stopShutdownACME(ctx context.Context) error {
	if s.acmeManager == nil {
		return nil
	}
	if err := s.acmeManager.Stop(ctx); err != nil {
		return fmt.Errorf("stop acme manager: %w", err)
	}
	return nil
}

func (s *Server) Shutdown(ctx context.Context) error {
	var shutdownErr error
	s.shutdownOnce.Do(func() {
		records := s.haltRelayTransports(ctx)
		s.deleteHaltedLeaseDNS(ctx, records)
		if err := s.closeRelayServers(ctx); err != nil {
			shutdownErr = err
		}
		if err := s.stopShutdownACME(ctx); err != nil && shutdownErr == nil {
			shutdownErr = err
		}
	})
	return shutdownErr
}

func (s *Server) prepareAPITLS(ctx context.Context) (*tls.Config, error) {
	cfg := s.config()
	acmeCfg := cfg.ACME
	if baseDomain := utils.NormalizeHostname(acmeCfg.BaseDomain); baseDomain != "" && baseDomain != s.identity.Name {
		return nil, fmt.Errorf("acme base domain %q does not match portal root host %q", acmeCfg.BaseDomain, s.identity.Name)
	}
	acmeCfg.BaseDomain = s.identity.Name
	if strings.TrimSpace(acmeCfg.ENSGaslessAddress) == "" {
		acmeCfg.ENSGaslessAddress = s.identity.Address
	}

	manager, err := acme.NewManager(acmeCfg)
	if err != nil {
		return nil, fmt.Errorf("create acme manager: %w", err)
	}

	if err := manager.EnsureTLSMaterial(ctx); err != nil {
		_ = manager.Stop(ctx)
		return nil, fmt.Errorf("ensure relay certificate: %w", err)
	}
	s.acmeManager = manager

	apiTLS := &tls.Config{
		GetCertificate: manager.GetCertificate,
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"http/1.1"},
	}
	return apiTLS, nil
}

func resolveRelaySet(cfg ServerConfig) (ServerConfig, *discovery.RelaySet, error) {
	if !cfg.DiscoveryEnabled {
		return cfg, nil, nil
	}
	bootstraps, err := discovery.ResolveRelayURLs(cfg.Bootstraps, true)
	if err != nil {
		return ServerConfig{}, nil, fmt.Errorf("resolve discovery bootstraps: %w", err)
	}
	cfg.Bootstraps = bootstraps
	cfg.Bootstraps = removeRelayURL(cfg.Bootstraps, cfg.PortalURL)
	return cfg, discovery.NewRelaySet(cfg.Bootstraps), nil
}

func validateOverlayConfig(cfg *ServerConfig) error {
	if cfg.Overlay.Mode == "" {
		return nil
	}
	mode, err := ivnpnet.NormalizeMode(string(cfg.Overlay.Mode))
	if err != nil {
		return err
	}
	cfg.Overlay.Mode = mode
	if cfg.Overlay.DrainTimeout < 0 {
		return errors.New("overlay drain timeout must be non-negative")
	}
	if !cfg.Overlay.enabled(cfg.DiscoveryEnabled) {
		return nil
	}
	if !cfg.DiscoveryEnabled {
		return errRelayOverlayRequiresDiscovery
	}
	if cfg.Overlay.DrainTimeout == 0 {
		cfg.Overlay.DrainTimeout = DefaultOverlayDrainTimeout
	}
	ivnpCfg := buildRelayIVNPConfig(*cfg)
	if _, err := ivnpCfg.Normalize(); err != nil {
		return err
	}
	return nil
}

func buildRelayIVNPConfig(cfg ServerConfig) ivnpnet.Config {
	advertise := strings.TrimSpace(cfg.Overlay.Advertise)
	if advertise == "" && len(cfg.ACME.PublicIPs) > 0 {
		advertise = deriveOverlayAdvertiseFromPublicIPs(cfg.ACME.PublicIPs, cfg.Overlay.Listen)
	}
	return ivnpnet.Config{
		Role:              ivnpnet.RoleRelay,
		StateDir:          cfg.StateDir,
		Listen:            cfg.Overlay.Listen,
		Advertise:         advertise,
		Participation:     cfg.Overlay.Participation,
		MaxTransitTunnels: cfg.Overlay.MaxTransitTunnels,
		MaxTransitBPS:     cfg.Overlay.MaxTransitBPS,
		Hops:              cfg.Overlay.Hops,
		I2PFallback:       cfg.Overlay.I2PFallback,
		RelayedOnly:       true,
		MeshConfigPath:    cfg.Overlay.MeshConfigPath,
		AllowPrivatePeers: cfg.Overlay.AllowPrivatePeers,
		DisableReseed:     cfg.Overlay.DisableReseed,
	}
}

func deriveOverlayAdvertiseFromPublicIPs(publicIPs []string, listen string) string {
	port := "0"
	wantV6 := false
	if strings.TrimSpace(listen) != "" {
		if h, p, err := net.SplitHostPort(strings.TrimSpace(listen)); err == nil {
			if p != "" {
				port = p
			}
			if ip, err := netip.ParseAddr(h); err == nil && ip.Is6() && !ip.Is4In6() {
				wantV6 = true
			}
		}
	}
	for _, raw := range publicIPs {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if ip.Is6() == wantV6 {
			return net.JoinHostPort(ip.String(), port)
		}
	}
	return ""
}

func attachOverlay(server *Server, cfg ServerConfig, relayAuthority identity.Authority) error {
	if !cfg.Overlay.enabled(cfg.DiscoveryEnabled) {
		return nil
	}
	overlayRuntime, err := overlay.New(overlay.Config{
		IVNP:      buildRelayIVNPConfig(cfg),
		Authority: relayAuthority,
		Relays:    server.relaySet,
	})
	if err != nil {
		return err
	}
	server.overlay = overlayRuntime
	server.registry.overlay = overlayRuntime
	return nil
}

func completeNewServer(cfg ServerConfig, registry *leaseRegistry, relayIdentity identity.RelayIdentity, relayAuthority identity.Authority) (*Server, error) {
	resolved, relaySet, err := resolveRelaySet(cfg)
	if err != nil {
		return nil, err
	}
	server := &Server{
		cfg:       utils.NewSnapshot(resolved, ServerConfig.snapshot),
		identity:  relayIdentity,
		authority: relayAuthority,
		registry:  registry,
		relaySet:  relaySet,
		services:  discovery.NewServiceLookup(relaySet),
	}
	if err := attachOverlay(server, resolved, relayAuthority); err != nil {
		return nil, err
	}
	return server, nil
}

func NewServer(cfg ServerConfig) (*Server, error) {
	validated, err := ValidateServerConfig(cfg)
	if err != nil {
		return nil, err
	}
	identityPath := filepath.Join(validated.StateDir, types.RelayIdentityFilename)
	relayIdentity, err := identity.LoadOrCreateRelayIdentity(identityPath, utils.PortalRootHost(validated.PortalURL))
	if err != nil {
		return nil, fmt.Errorf("load relay identity: %w", err)
	}
	relayAuthority := identity.NewLocalAuthority(relayIdentity.Identity)
	registry, err := newLeaseRegistry(validated.MinPort, validated.MaxPort, relayIdentity.Name, relayAuthority, validated.PortalURL, int64(validated.DefaultIdentityBPS))
	if err != nil {
		return nil, err
	}
	registry.unapprovedPerSource = validated.UnapprovedLeasesPerSource
	return completeNewServer(validated, registry, relayIdentity, relayAuthority)
}

func (s *Server) overlayIssueDescriptors(now time.Time) (types.RelayDescriptor, []types.RelayDescriptor, error) {
	if s.overlay == nil || s.relaySet == nil {
		return types.RelayDescriptor{}, nil, nil
	}
	self, err := s.newSelfDescriptor(now)
	if err != nil {
		return types.RelayDescriptor{}, nil, fmt.Errorf("build self overlay descriptor: %w", err)
	}
	return self, s.relaySet.Descriptors(types.RelayDescriptor{}), nil
}

func (s *Server) issueReverseEndpoint(input reverseEndpointInput) (types.ReverseEndpoint, error) {
	var self types.RelayDescriptor
	var descriptors []types.RelayDescriptor
	if input.useOverlay {
		var err error
		self, descriptors, err = s.overlayIssueDescriptors(time.Now().UTC())
		if err != nil {
			if input.overlayRequire {
				return types.ReverseEndpoint{}, errOverlayUnavailable
			}
			log.Warn().Err(err).Str("lease", input.leaseIdentity.Key()).Msg("relay overlay descriptors unavailable; using direct reverse transport")
			input.useOverlay = false
		}
	}
	endpoint, err := s.registry.issueReverseEndpoint(input, self, descriptors)
	if err != nil {
		if _, ok := errors.AsType[*apiError](err); ok {
			return types.ReverseEndpoint{}, err
		}
		if errors.Is(err, errUnauthorized) || errors.Is(err, errLeaseNotFound) {
			return types.ReverseEndpoint{}, err
		}
		return types.ReverseEndpoint{}, &apiError{types.APIErrorCodeInternal, err.Error(), http.StatusInternalServerError}
	}
	return endpoint, nil
}

const (
	defaultClaimTimeout          = 10 * time.Second
	replicaWaitSlice             = 250 * time.Millisecond
	defaultClientHelloWait       = 2 * time.Second
	defaultControlBodyLimit      = 64 << 10
	leaseTokenBodyLimit          = 4 << 20 // Issued tokens include the full configured relay URL.
	reverseOfferAdmissionWorkers = 16
	quicBackhaulPendingLimit     = 64
	quicBackhaulAuthTimeout      = 3 * time.Second
	quicBackhaulPerSourceLimit   = 4
	publicIngressLimit           = 1024
	publicIngressPerSource       = publicIngressLimit / 2
	publicInspectionLimit        = 128
)

// Serve runs the complete relay lifecycle around the composed handler: the
// relay's route table (see the relay package), admin API, and application
// routes all arrive as one handler.
func (s *Server) Serve(ctx context.Context, handler http.Handler) error {
	if err := s.start(ctx, handler); err != nil {
		return fmt.Errorf("start relay server: %w", err)
	}
	return s.Wait()
}

// Start starts the relay and returns after its listeners are ready. Serve is
// the normal lifecycle entry point; Start and Wait remain available to callers
// that need explicit lifecycle control.
func (s *Server) Start(ctx context.Context, handler http.Handler) error {
	return s.start(ctx, handler)
}

func (s *Server) installStartBundle(serverCtx context.Context, bundle serverStartBundle, cancel context.CancelFunc) {
	s.apiHandoff = &handoffListener{addr: bundle.sniListener.Addr(), conns: make(chan net.Conn), done: make(chan struct{})}
	s.sniListener = bundle.sniListener
	s.apiServer = bundle.apiServer
	s.apiTLSClose = bundle.apiCloser
	s.redirectListener = bundle.redirectListener
	s.redirectServer = bundle.redirectServer
	s.ingressCtx = serverCtx
	s.cancel = cancel
	s.group = bundle.group
	s.quicBackhaul = bundle.quicBackhaul
}

func (s *Server) start(ctx context.Context, apiHandler http.Handler) error {
	if s.group != nil {
		return errServerAlreadyStarted
	}
	cfg := s.config()
	cacheManager, cacheErr := cache.New(cfg.Cache, filepath.Join(cfg.StateDir, "static-cache"))
	if cacheErr != nil {
		log.Warn().Err(cacheErr).Msg("relay cache unavailable; using origin tunnels")
	}
	s.registry.cache = cacheManager
	apiTLS, err := s.prepareAPITLS(ctx)
	if err != nil {
		return err
	}
	serverCtx, cancel := context.WithCancel(ctx)
	started := false
	var bundle serverStartBundle
	defer func() {
		if started {
			return
		}
		cancel()
		s.abortStartBundle(ctx, bundle)
	}()
	collected, err := s.collectStartBundle(serverCtx, cfg, apiHandler, apiTLS)
	bundle = collected
	if err != nil {
		return err
	}
	s.installStartBundle(serverCtx, bundle, cancel)
	started = true
	s.serveStartListeners(bundle)
	s.serveStartBackground(serverCtx, bundle, cfg)
	s.emitStartLog(cfg)
	return nil
}

func (s *Server) runPublicIngress(ctx context.Context) error {
	for {
		conn, err := s.sniListener.Accept()
		switch {
		case err == nil:
			if !s.admitIngress(conn, true) {
				_ = conn.Close()
				continue
			}
			go s.servePublicIngressConn(ctx, conn)
		case errors.Is(err, net.ErrClosed):
			return nil
		default:
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			log.Warn().Err(err).Msg("accept public sni connection failed; retrying")
			if !utils.SleepOrDone(ctx, 50*time.Millisecond) {
				return ctx.Err()
			}
		}
	}
}

func (s *Server) handleQUICBackhaulConn(ctx context.Context, conn *quic.Conn) {
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = conn.CloseWithError(1, "backhaul authentication canceled")
		close(closed)
	})
	authenticated := false
	defer func() {
		if !authenticated && !stop() {
			<-closed
		}
	}()
	lease, ok := s.admitBackhaulLease(ctx, conn)
	if !ok {
		return
	}
	if !stop() {
		<-closed
		return
	}
	authenticated = true
	sourceAddr := netip.Addr{}
	if remote := conn.RemoteAddr(); remote != nil {
		if addrPort, err := netip.ParseAddrPort(remote.String()); err == nil {
			sourceAddr = addrPort.Addr().Unmap()
		}
	}
	s.registry.Touch(lease.ServiceKey(), lease.id, sourceAddr, time.Now())
	log.Info().
		Str("component", "quic-backhaul-listener").
		Str("address", lease.Address).
		Str("lease_name", lease.Name).
		Str("remote_addr", conn.RemoteAddr().String()).
		Msg("quic backhaul connected")
}

func (s *Server) drainAndCloseOverlay(ctx context.Context) {
	if s.overlay == nil {
		return
	}
	drainTimeout := s.config().Overlay.DrainTimeout
	if drainTimeout <= 0 {
		drainTimeout = DefaultOverlayDrainTimeout
	}
	drainCtx, drainCancel := context.WithTimeout(ctx, drainTimeout)
	if err := s.overlay.Drain(drainCtx); err != nil && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
		log.Warn().Err(err).Msg("relay overlay drain failed")
	}
	drainCancel()
	s.overlay.Close()
}

func (s *Server) haltRelayTransports(ctx context.Context) []*leaseRecord {
	s.closeIngress()
	s.drainAndCloseOverlay(ctx)
	if s.cancel != nil {
		s.cancel()
	}
	if s.quicBackhaul != nil {
		_ = s.quicBackhaul.Close()
	}
	if s.quicBackhaulDone != nil {
		<-s.quicBackhaulDone
	}
	records := s.registry.CloseAll()
	s.ingressWorkers.Wait()
	return records
}

func (s *Server) deleteHaltedLeaseDNS(ctx context.Context, records []*leaseRecord) {
	for _, record := range records {
		s.deleteLeaseDNS(ctx, record)
	}
}

func (s *Server) closeRelayServers(ctx context.Context) error {
	var firstErr error
	if s.apiHandoff != nil {
		_ = s.apiHandoff.Close()
	}
	if err := s.closeSNIServer(); err != nil && firstErr == nil {
		firstErr = err
	}
	if s.apiServer != nil {
		if err := s.apiServer.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if err := s.shutdownRedirectServer(ctx); err != nil && firstErr == nil {
		firstErr = err
	}
	if s.apiTLSClose != nil {
		_ = s.apiTLSClose.Close()
	}
	return firstErr
}

type serverStartBundle struct {
	sniListener      net.Listener
	apiServer        *http.Server
	apiCloser        io.Closer
	redirectListener net.Listener
	redirectServer   *http.Server
	quicBackhaul     *quic.Listener
	group            *errgroup.Group
	groupCtx         context.Context
}

func (s *Server) buildRedirectServerStart(serverCtx context.Context, cfg ServerConfig) (net.Listener, *http.Server, error) {
	if !cfg.HTTPRedirect.Enabled {
		return nil, nil, nil
	}
	var listenConfig net.ListenConfig
	redirectListener, err := listenConfig.Listen(serverCtx, "tcp", cfg.HTTPRedirect.Addr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen http redirect: %w", err)
	}
	redirectServer := &http.Server{
		DisableGeneralOptionsHandler: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if cfg.HTTPRedirect.HSTS {
				w.Header().Set("Strict-Transport-Security", "max-age=31536000")
			}
			http.Redirect(w, r, cfg.PortalURL, http.StatusMovedPermanently)
		}),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	return redirectListener, redirectServer, nil
}

func (s *Server) buildQUICBackhaulStart(sniAddr net.Addr, apiTLS *tls.Config) (*quic.Listener, error) {
	udpEnabled, _ := s.registry.udpPolicy()
	quicBackhaul, err := s.newQUICBackhaulListener(sniAddr, apiTLS)
	if err != nil {
		if udpEnabled {
			return nil, fmt.Errorf("listen quic backhaul: %w", err)
		}
		log.Warn().Err(err).Msg("quic backhaul listener unavailable; reverse connections will use TCP")
		return nil, nil
	}
	return quicBackhaul, nil
}

func (s *Server) enterOverlayStart(serverCtx context.Context) error {
	if s.overlay == nil {
		return nil
	}
	if err := s.overlay.Start(serverCtx); err != nil {
		return fmt.Errorf("start relay overlay: %w", err)
	}
	return nil
}

func (s *Server) fillBundleFrontListeners(serverCtx context.Context, cfg ServerConfig, apiHandler http.Handler, apiTLS *tls.Config, bundle *serverStartBundle) error {
	var listenConfig net.ListenConfig
	sniListener, err := listenConfig.Listen(serverCtx, "tcp", cfg.SNIListenAddr)
	if err != nil {
		return fmt.Errorf("listen sni: %w", err)
	}
	bundle.sniListener = sniListener
	bundle.group, bundle.groupCtx = errgroup.WithContext(serverCtx)
	apiServer, apiCloser, err := s.newAPIServer(apiHandler, apiTLS)
	if err != nil {
		return err
	}
	bundle.apiServer = apiServer
	bundle.apiCloser = apiCloser
	return nil
}

func (s *Server) fillBundleBackListeners(serverCtx context.Context, cfg ServerConfig, apiTLS *tls.Config, bundle *serverStartBundle) error {
	redirectListener, redirectServer, err := s.buildRedirectServerStart(serverCtx, cfg)
	if err != nil {
		return err
	}
	bundle.redirectListener = redirectListener
	bundle.redirectServer = redirectServer
	quicBackhaul, err := s.buildQUICBackhaulStart(bundle.sniListener.Addr(), apiTLS)
	if err != nil {
		return err
	}
	bundle.quicBackhaul = quicBackhaul
	if err := s.enterOverlayStart(serverCtx); err != nil {
		return err
	}
	return nil
}

func (s *Server) collectStartBundle(serverCtx context.Context, cfg ServerConfig, apiHandler http.Handler, apiTLS *tls.Config) (serverStartBundle, error) {
	var bundle serverStartBundle
	if err := s.fillBundleFrontListeners(serverCtx, cfg, apiHandler, apiTLS, &bundle); err != nil {
		return bundle, err
	}
	if err := s.fillBundleBackListeners(serverCtx, cfg, apiTLS, &bundle); err != nil {
		return bundle, err
	}
	return bundle, nil
}

func (s *Server) abortStartBundle(ctx context.Context, bundle serverStartBundle) {
	s.drainAndCloseOverlay(ctx)
	_ = s.acmeManager.Stop(ctx)
	if bundle.apiServer != nil {
		_ = bundle.apiServer.Close()
	}
	if bundle.redirectServer != nil {
		_ = bundle.redirectServer.Close()
	}
	if bundle.redirectListener != nil {
		_ = bundle.redirectListener.Close()
	}
	if bundle.quicBackhaul != nil {
		_ = bundle.quicBackhaul.Close()
	}
	if bundle.apiCloser != nil {
		_ = bundle.apiCloser.Close()
	}
	if bundle.sniListener != nil {
		_ = bundle.sniListener.Close()
	}
}

func (s *Server) serveStartListeners(bundle serverStartBundle) {
	bundle.group.Go(func() error {
		err := s.apiServer.Serve(tls.NewListener(s.apiHandoff, s.apiServer.TLSConfig))
		if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
			return nil
		}
		return err
	})
	if s.redirectServer != nil {
		bundle.group.Go(func() error {
			err := s.redirectServer.Serve(s.redirectListener)
			if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		})
	}
	bundle.group.Go(func() error { return s.runPublicIngress(bundle.groupCtx) })
	if s.quicBackhaul != nil {
		s.quicBackhaulDone = make(chan struct{})
		bundle.group.Go(func() error {
			defer close(s.quicBackhaulDone)
			return s.runQUICBackhaulListener(bundle.groupCtx)
		})
	}
}

func (s *Server) serveStartBackground(serverCtx context.Context, bundle serverStartBundle, cfg ServerConfig) {
	bundle.group.Go(func() error { return s.runRegistryJanitor(bundle.groupCtx, 5*time.Second) })
	if s.registry.cache != nil {
		bundle.group.Go(func() error { return s.registry.cache.Run(bundle.groupCtx) })
	}
	if cfg.DiscoveryEnabled {
		bundle.group.Go(func() error { return s.runRelayDiscoveryLoop(bundle.groupCtx) })
	}
	if s.overlay != nil {
		s.serveStartOverlay(bundle)
	}
	s.acmeManager.Start(serverCtx)
	bundle.group.Go(func() error {
		<-bundle.groupCtx.Done()
		shutdownTimeout := 5 * time.Second
		if s.overlay != nil {
			drainTimeout := cfg.Overlay.DrainTimeout
			if drainTimeout <= 0 {
				drainTimeout = DefaultOverlayDrainTimeout
			}
			shutdownTimeout = max(shutdownTimeout, drainTimeout+5*time.Second)
		}
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer shutdownCancel()
		return s.Shutdown(shutdownCtx)
	})
}

func (s *Server) serveStartOverlay(bundle serverStartBundle) {
	bundle.group.Go(func() error {
		if err := s.overlay.Run(bundle.groupCtx); err != nil && bundle.groupCtx.Err() == nil {
			log.Error().Err(err).Msg("relay overlay stopped; direct reverse transport remains available")
			s.overlay.Close()
		}
		return nil
	})
	for range reverseOfferAdmissionWorkers {
		bundle.group.Go(func() error {
			for {
				select {
				case <-bundle.groupCtx.Done():
					return nil
				case offer := <-s.overlay.ReverseOffers():
					s.admitReverseOffer(offer)
				}
			}
		})
	}
}

func (s *Server) emitStartLog(cfg ServerConfig) {
	logEvent := log.Info().
		Str("sni_addr", s.sniListener.Addr().String()).
		Str("root_host", s.identity.Name).
		Str("acme_dns_provider", cfg.ACME.DNSProvider).
		Int("min_port", cfg.MinPort).
		Int("max_port", cfg.MaxPort).
		Bool("discovery_enabled", cfg.DiscoveryEnabled).
		Bool("udp_enabled", s.supportsUDP()).
		Bool("tcp_enabled", s.supportsTCP())
	if s.redirectListener != nil {
		logEvent = logEvent.Str("http_redirect_addr", s.redirectListener.Addr().String())
	}
	if s.quicBackhaul != nil {
		logEvent = logEvent.Str("internal_quic_backhaul_addr", s.quicBackhaul.Addr().String())
	}
	if s.overlay != nil {
		ivnpCfg := s.overlay.IVNPConfig()
		logEvent = logEvent.
			Str("overlay_mode", string(cfg.Overlay.Mode)).
			Str("overlay_participation", string(ivnpCfg.Participation)).
			Int("overlay_max_transit_tunnels", ivnpCfg.MaxTransitTunnels).
			Int64("overlay_max_transit_bps", ivnpCfg.MaxTransitBPS).
			Int("overlay_hops", ivnpCfg.Hops).
			Bool("overlay_i2p_fallback", ivnpCfg.I2PFallback)
	}
	logEvent.Msg("relay server started")
}

// OverlayStats returns a point-in-time observability snapshot from the relay's
// IVNP overlay runtime, or a zero Stats when the overlay is disabled.
func (s *Server) OverlayStats() ivnpnet.Stats {
	if s == nil || s.overlay == nil {
		return ivnpnet.Stats{}
	}
	return s.overlay.Stats()
}

// ApplyServicePolicy updates routing and reconciles lease-owned resources as
// one operator transaction. The caller serializes it with verified registration.
func (s *Server) ApplyServicePolicy(key types.ServiceIdentityKey, access types.LeaseAccess, revision uint64) {
	if s == nil || s.registry == nil || !s.SetServiceIdentityAccess(key, access, revision) {
		return
	}
	r := s.registry
	r.mu.Lock()
	if access != types.LeasePending {
		delete(r.pending, key)
	}
	if access == types.LeaseRoutable {
		r.mu.Unlock()
		return
	}
	var removed []*leaseRecord
	for i := len(r.records) - 1; i >= 0; i-- {
		record := r.records[i]
		if record.reverse != nil && record.ServiceKey() == key {
			r.deleteRecord(i)
			removed = append(removed, record)
		}
	}
	for _, pool := range []*portPool{&r.udpPorts, &r.tcpPorts} {
		if reserved, ok := pool.reserved[key]; ok {
			pool.available = append(pool.available, reserved.port)
			delete(pool.reserved, key)
		}
		for port, owner := range pool.inUse {
			if owner.record.ServiceKey() == key {
				owner.discard = true
				owner.reservation = portReservation{}
				pool.inUse[port] = owner
			}
		}
	}
	r.mu.Unlock()
	for _, record := range removed {
		r.closeRecord(record)
		s.deleteLeaseDNS(context.Background(), record)
	}
}

func (s *Server) PendingApprovals() []types.PendingApproval {
	if s == nil || s.registry == nil {
		return nil
	}
	return s.registry.PendingApprovals(time.Now())
}

func (s *Server) SetServiceIdentityAccess(key types.ServiceIdentityKey, access types.LeaseAccess, revision uint64) bool {
	if s == nil || s.registry == nil {
		return true
	}
	return s.registry.setIdentityAccess(key, access, revision)
}

// DiscoveryEnabled and ApplicationOwnsDomainReport report the routing flags
// the relay's composed route table dispatches on.
func (s *Server) DiscoveryEnabled() bool {
	return s.config().DiscoveryEnabled
}

func (s *Server) ApplicationOwnsDomainReport() bool {
	return s.config().ApplicationOwnsDomainReport
}

// BPSManager is the portal-owned per-identity traffic shaper configured by
// the relay's operator surface.
func (s *Server) BPSManager() *BPSManager {
	if s == nil || s.registry == nil {
		return nil
	}
	return s.registry.bps
}

func (s *Server) PortalURL() string {
	if s == nil {
		return ""
	}
	return s.config().PortalURL
}

func (s *Server) PublicLeases() []types.Lease {
	if s == nil || s.registry == nil {
		return nil
	}
	return s.registry.PublicLeases(time.Now())
}

func (s *Server) PolicyLeases() []types.PolicyLease {
	if s == nil || s.registry == nil {
		return nil
	}
	return s.registry.PolicyLeases(time.Now())
}

// ServerStats is a point-in-time operational snapshot. Active leases exclude
// expired registrations; active connections count currently bridged HTTP/SNI
// and raw TCP streams, including overlay streams. ActiveUDPFlows counts tracked
// flows on active leases, including idle flows until their normal expiry.
// ForwardedBytes counts successful HTTP/SNI and raw TCP stream writes in both
// directions (including overlay), excluding UDP payloads. It is cumulative
// for this Server instance and resets when a new Server is created.
// Fields are read independently, so concurrent traffic may advance between
// reads; the snapshot is not an atomic transaction.
type ServerStats struct {
	ActiveLeases      int64
	ActiveConnections int64
	ActiveUDPFlows    int64
	ForwardedBytes    int64
}

// Stats returns bounded, aggregate relay state without tenant identifiers.
// A nil or uninitialized Server has zero stats.
func (s *Server) Stats() ServerStats {
	if s == nil {
		return ServerStats{}
	}
	var stats ServerStats
	if s.registry != nil {
		stats.ActiveLeases, stats.ActiveUDPFlows = s.registry.stats(time.Now())
	}
	stats.ActiveConnections = s.proxy.activeConnectionCount()
	stats.ForwardedBytes = s.proxy.tcpBytes.Load()
	return stats
}

// AccessProjectionKeys returns identities whose live lease or retained cache
// content needs the relay's current access decision.
func (s *Server) AccessProjectionKeys() []types.ServiceIdentityKey {
	if s == nil || s.registry == nil {
		return nil
	}
	keys := make(map[types.ServiceIdentityKey]struct{})
	s.registry.mu.RLock()
	for _, record := range s.registry.records {
		if record != nil && record.reverse != nil {
			keys[record.ServiceKey()] = struct{}{}
		}
	}
	for key := range s.registry.pending {
		keys[key] = struct{}{}
	}
	for _, pool := range []*portPool{&s.registry.tcpPorts, &s.registry.udpPorts} {
		for key := range pool.reserved {
			keys[key] = struct{}{}
		}
		for _, owner := range pool.inUse {
			keys[owner.record.ServiceKey()] = struct{}{}
		}
	}
	s.registry.mu.RUnlock()
	for _, owner := range s.registry.cache.Owners() {
		keys[owner] = struct{}{}
	}
	out := make([]types.ServiceIdentityKey, 0, len(keys))
	for key := range keys {
		out = append(out, key)
	}
	slices.SortFunc(out, func(a, b types.ServiceIdentityKey) int {
		return strings.Compare(a.String(), b.String())
	})
	return out
}

func (s *Server) RelayIdentity() identity.RelayIdentity {
	if s == nil {
		return identity.RelayIdentity{}
	}
	return s.identity
}

func (s *Server) admitBackhaulLease(ctx context.Context, conn *quic.Conn) (*leaseRecord, bool) {
	control, err := transport.AcceptQUICBackhaulControl(ctx, conn)
	if err != nil {
		_ = conn.CloseWithError(1, "control read failed")
		return nil, false
	}
	lease, err := s.registry.admitLeaseByToken(control.AccessToken, !control.Streams)
	if err == nil && control.Streams {
		var reverseLease *leaseRecord
		reverseLease, err = s.registry.admitReverseCapability(control.ReverseCapability)
		if err == nil && reverseLease != lease {
			err = errUnauthorized
		}
	}
	if err != nil {
		code := types.APIErrorCodeInvalidRequest
		switch {
		case errors.Is(err, errLeaseNotFound):
			code = types.APIErrorCodeLeaseNotFound
		case errors.Is(err, errLeaseDenied):
			code = types.APIErrorCodeLeaseDenied
		case errors.Is(err, errLeaseRejected):
			code = types.APIErrorCodeLeaseRejected
		case errors.Is(err, errUnauthorized):
			code = types.APIErrorCodeUnauthorized
		case errors.Is(err, errTransportMismatch):
			code = types.APIErrorCodeTransportMismatch
		}
		_ = control.Reject(code)
		return nil, false
	}
	if lease.datagram != nil {
		if err := lease.datagram.BindBackhaul(conn); err != nil {
			_ = control.Reject("broker_closed")
			return nil, false
		}
	}
	if control.Streams {
		if err := lease.reverse.AttachQUIC(conn); err != nil {
			code := types.APIErrorCodeLeaseNotFound
			if !errors.Is(err, net.ErrClosed) {
				code = types.APIErrorCodeLeaseRejected
			}
			_ = control.Reject(code)
			return nil, false
		}
	}
	if err := control.Accept(control.Streams); err != nil {
		_ = conn.CloseWithError(1, "control response failed")
		return nil, false
	}
	return lease, true
}

type backhaulPendingSources struct {
	mu     sync.Mutex
	counts map[netip.Prefix]int
}

func newBackhaulPendingSources() *backhaulPendingSources {
	return &backhaulPendingSources{counts: make(map[netip.Prefix]int)}
}

func (p *backhaulPendingSources) acquire(remote net.Addr) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	prefix, ok := remoteSourcePrefix(remote)
	if !ok {
		return true
	}
	if p.counts[prefix] >= quicBackhaulPerSourceLimit {
		return false
	}
	p.counts[prefix]++
	return true
}

func (p *backhaulPendingSources) release(remote net.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	prefix, ok := remoteSourcePrefix(remote)
	if !ok {
		return
	}
	if p.counts[prefix]--; p.counts[prefix] <= 0 {
		delete(p.counts, prefix)
	}
}

func remoteSourcePrefix(remote net.Addr) (netip.Prefix, bool) {
	if remote == nil {
		return netip.Prefix{}, false
	}
	addrPort, err := netip.ParseAddrPort(remote.String())
	if err != nil {
		return netip.Prefix{}, false
	}
	return utils.SourcePrefix(addrPort.Addr()), true
}

func (s *Server) rejectAdmitReverseOffer(offer overlay.ReverseOffer, admitErr error) {
	switch {
	case errors.Is(admitErr, errLeaseRejected):
		offer.RejectPending()
	case errors.Is(admitErr, errLeaseDenied):
		offer.RejectDenied()
	default:
		offer.RejectUnavailable()
	}
}

func (s *Server) completeAdmitReverseOffer(lease *leaseRecord, offer overlay.ReverseOffer) {
	reservation, err := lease.reverse.ReserveOffer(offer.Connection())
	if err != nil {
		offer.RejectCapacity()
		offer.Close()
		return
	}
	defer reservation.Cancel()
	if err := offer.Accept(); err != nil {
		offer.Close()
		return
	}
	_ = offer.Connection().SetDeadline(time.Time{})
	if err := reservation.Commit(); err != nil {
		offer.Close()
		return
	}
}

func (s *Server) admitReverseOffer(offer overlay.ReverseOffer) {
	lease, err := s.registry.admitLeaseIdentity(offer.ServiceIdentity, offer.LeaseID, time.Now().UTC(), false)
	if err != nil {
		s.rejectAdmitReverseOffer(offer, err)
		offer.Close()
		return
	}
	s.completeAdmitReverseOffer(lease, offer)
}

func (s *Server) startTCP(record *leaseRecord) {
	s.registry.mu.Lock()
	defer s.registry.mu.Unlock()
	if record.tcpListener != nil && !record.tcpServing {
		record.tcpServing = true
		go s.serveTCP(record.tcpListener, record.ServiceKey())
	}
}

func (s *Server) serveTCP(listener *net.TCPListener, key types.ServiceIdentityKey) {
	for {
		inbound, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if !s.admitIngress(inbound, false) {
			_ = inbound.Close()
			continue
		}
		// Resolve ownership after Accept, in the same critical section as
		// admission. The listener may have changed hands while we waited.
		source := s.visitorSource(inbound)
		s.registry.mu.RLock()
		record := s.registry.portOwnerLocked(key)
		if record != nil && record.tcpListener != listener {
			record = nil
		}
		bridge, err := s.registry.admitBridgeLocked(s.ingressCtx, record, source, inbound)
		s.registry.mu.RUnlock()
		if err != nil {
			_ = inbound.Close()
			s.releaseIngress(inbound, false)
			continue
		}
		go func() {
			defer s.releaseIngress(inbound, false)
			defer record.releaseBridge(bridge)
			s.bridgeTCPConn(record, bridge, inbound)
		}()
	}
}

func (s *Server) bridgeTCPConn(record *leaseRecord, bridge *leaseBridge, inbound net.Conn) {
	ctx, cancel := context.WithTimeout(bridge.ctx, defaultClaimTimeout)
	defer cancel()
	for {
		reverse, err := record.reverse.Acquire(ctx)
		if err != nil {
			return
		}
		if err := s.registry.activateBridge(record, bridge, reverse, inbound); err != nil {
			_ = reverse.Close()
			return
		}
		if err := transport.WriteRawStart(reverse); err != nil {
			_ = reverse.Close()
			continue
		}
		s.proxy.bridge(bridge.ctx, inbound, reverse, record.ServiceKey(), s.registry.bps)
		return
	}
}

func (s *Server) admitIngress(conn net.Conn, inspecting bool) bool {
	s.ingressMu.Lock()
	defer s.ingressMu.Unlock()
	if s.ingressClosed {
		return false
	}
	source, _ := remoteSourcePrefix(conn.RemoteAddr())
	if inspecting {
		if s.ingressInspecting >= publicInspectionLimit {
			if now := time.Now(); now.Sub(s.ingressInspectWarn) >= time.Minute {
				s.ingressInspectWarn = now
				log.Warn().Str("source", source.String()).Int("limit", publicInspectionLimit).
					Msg("public ingress reached the aggregate inspection budget; closing new connections until handshakes finish")
			}
			return false
		}
		if limit := s.config().InspectionsPerSource; limit > 0 && s.ingressSources[source] >= limit {
			if now := time.Now(); now.Sub(s.ingressSourceWarn) >= time.Minute {
				s.ingressSourceWarn = now
				log.Warn().Str("source", source.String()).Int("limit", limit).
					Msg("public ingress source reached INSPECTIONS_PER_SOURCE; closing new connections until its handshakes finish")
			}
			return false
		}
		if s.ingressSources == nil {
			s.ingressSources = make(map[netip.Prefix]int)
		}
		s.ingressSources[source]++
		s.ingressInspecting++
	} else if !s.admitTenantLocked(source) {
		return false
	}
	if s.ingressConns == nil {
		s.ingressConns = make(map[net.Conn]netip.Prefix)
	}
	s.ingressConns[conn] = source
	s.ingressWorkers.Add(1)
	return true
}

// admitTenantLocked takes one of the relay's tenant places. One source gets at
// most half of them, or it could shut out the visitors of every tunnel.
func (s *Server) admitTenantLocked(source netip.Prefix) bool {
	if s.ingressTenants >= publicIngressLimit {
		return false
	}
	if source.IsValid() && s.tenantSources[source] >= publicIngressPerSource && s.config().InspectionsPerSource > 0 {
		if now := time.Now(); now.Sub(s.tenantSourceWarn) >= time.Minute {
			s.tenantSourceWarn = now
			log.Warn().Str("source", source.String()).Int("limit", publicIngressPerSource).
				Msg("one visitor source reached its share of the relay's tunnel connections; refusing it new ones until others finish")
		}
		return false
	}
	if s.tenantSources == nil {
		s.tenantSources = make(map[netip.Prefix]int)
	}
	s.tenantSources[source]++
	s.ingressTenants++
	return true
}

// visitorSource is the address that a lease holds to its share. It is zero, and
// has no share, where all visitors have the address of a proxy.
func (s *Server) visitorSource(conn net.Conn) netip.Prefix {
	if s.config().InspectionsPerSource == 0 {
		return netip.Prefix{}
	}
	source, _ := remoteSourcePrefix(conn.RemoteAddr())
	return source
}

func (s *Server) promoteIngress(conn net.Conn) bool {
	s.ingressMu.Lock()
	defer s.ingressMu.Unlock()
	source := s.ingressConns[conn]
	if s.ingressClosed || !s.admitTenantLocked(source) {
		return false
	}
	s.releaseInspectionLocked(source)
	return true
}

func (s *Server) releaseIngress(conn net.Conn, inspecting bool) {
	s.ingressMu.Lock()
	source := s.ingressConns[conn]
	delete(s.ingressConns, conn)
	if inspecting {
		s.releaseInspectionLocked(source)
	} else {
		s.ingressTenants--
		if s.tenantSources[source]--; s.tenantSources[source] <= 0 {
			delete(s.tenantSources, source)
		}
	}
	s.ingressMu.Unlock()
	s.ingressWorkers.Done()
}

func (s *Server) releaseInspectionLocked(source netip.Prefix) {
	s.ingressInspecting--
	if s.ingressSources[source]--; s.ingressSources[source] <= 0 {
		delete(s.ingressSources, source)
	}
}

func (s *Server) closeIngress() {
	s.ingressMu.Lock()
	s.ingressClosed = true
	conns := make([]net.Conn, 0, len(s.ingressConns))
	for conn := range s.ingressConns {
		conns = append(conns, conn)
	}
	s.ingressMu.Unlock()
	if s.sniListener != nil {
		_ = s.sniListener.Close()
	}
	for _, conn := range conns {
		_ = conn.Close()
	}
}

func (s *Server) bridgeLeaseConn(ctx context.Context, conn net.Conn, source netip.Prefix, record *leaseRecord, helloSpan []byte) error {
	deadline := time.Now().Add(defaultClaimTimeout)
	key, namespace, replica := record.ServiceKey(), record.Namespace, record.replica
	// full holds the replicas without a place for this connection, and refusal
	// the last reason.
	var tried, full map[string]bool
	var refusal error
	if replica {
		tried, full = make(map[string]bool), make(map[string]bool)
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
		// waitUntil is zero while ready replicas are tried without waiting.
		var waitUntil time.Time
		if replica {
			next := s.registry.selectReplica(key, namespace, tried, true)
			if next == nil {
				// No untried replica is ready. Wait one slice on a live replica,
				// then rescan all of them: a crashed client keeps its lease until
				// expiry, so one wait target must not hold the whole deadline.
				if next = s.registry.selectReplica(key, namespace, full, false); next == nil {
					if refusal != nil {
						return refusal
					}
					return errLeaseNotFound
				}
				clear(tried)
				waitUntil = time.Now().Add(replicaWaitSlice)
				if waitUntil.After(deadline) {
					waitUntil = deadline
				}
			}
			record = next
			tried[record.id] = true
		}
		// Until framing succeeds, only this function owns the inbound connection.
		// Losing one candidate must leave it available to another replica.
		bridge, err := s.registry.admitBridge(ctx, record, source, nil)
		if err != nil {
			if !replica {
				return err
			}
			if errors.Is(err, errLeaseSourceLimit) || errors.Is(err, errLeaseRejected) {
				full[record.id], refusal = true, err
				continue
			}
			// A failed wait still lasts its slice, so an unusable wait
			// target cannot turn the rescan into a busy loop.
			if !waitUntil.IsZero() && !utils.SleepOrDone(ctx, time.Until(waitUntil)) {
				return ctx.Err()
			}
			continue
		}
		delete(full, record.id)
		claimDeadline := deadline
		if attempt := time.Now().Add(replicaWaitSlice); replica && attempt.Before(claimDeadline) {
			claimDeadline = attempt
		}
		if !waitUntil.IsZero() {
			claimDeadline = waitUntil
		}
		claimCtx, cancel := context.WithDeadline(bridge.ctx, claimDeadline)
		var session net.Conn
		if replica && waitUntil.IsZero() {
			session, err = record.reverse.TryAcquire(claimCtx)
		} else {
			session, err = record.reverse.Acquire(claimCtx)
		}
		cancel()
		if err != nil || session == nil {
			record.releaseBridge(bridge)
			if !replica {
				return fmt.Errorf("acquire lease connection: %w", err)
			}
			if !waitUntil.IsZero() && !utils.SleepOrDone(ctx, time.Until(waitUntil)) {
				return ctx.Err()
			}
			continue
		}
		binding := s.registry.bindings.Issue(record.id, helloSpan)
		err = s.registry.activateBridge(record, bridge, session, nil)
		if err == nil {
			err = transport.WriteTLSStart(session, binding, claimDeadline)
		}
		if err == nil && !time.Now().Before(deadline) {
			err = context.DeadlineExceeded
		}
		if err == nil {
			err = s.registry.activateBridge(record, bridge, session, conn)
		}
		if err != nil {
			s.registry.bindings.Discard(binding)
			_ = session.Close()
			record.releaseBridge(bridge)
			continue
		}
		s.proxy.bridge(bridge.ctx, conn, session, record.ServiceKey(), s.registry.bps)
		s.registry.bindings.Discard(binding)
		record.releaseBridge(bridge)
		return nil
	}
}

func (s *Server) runRegistryJanitor(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		return errJanitorIntervalMustBePositive
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			now := time.Now()
			records := s.registry.cleanupExpired(now)
			s.registry.bindings.SweepExpired(now)
			for _, record := range records {
				s.deleteLeaseDNS(ctx, record)
			}
		}
	}
}

func (s *Server) newQUICBackhaulListener(sniAddr net.Addr, apiTLS *tls.Config) (*quic.Listener, error) {
	if apiTLS.GetCertificate == nil {
		return nil, fmt.Errorf("quic backhaul requires api tls certificate")
	}
	return transport.ListenQUICBackhaul(quicListenAddr(s.config().SNIListenAddr, sniAddr), apiTLS.GetCertificate)
}

func quicListenAddr(configured string, sniAddr net.Addr) string {
	host, port, err := net.SplitHostPort(configured)
	if err != nil || port != "0" {
		return configured
	}
	if tcpAddr, ok := sniAddr.(*net.TCPAddr); ok && tcpAddr.Port > 0 {
		return net.JoinHostPort(host, strconv.Itoa(tcpAddr.Port))
	}
	return configured
}

func (s *Server) runQUICBackhaulListener(ctx context.Context) error {
	if s.quicBackhaul == nil {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	var handlers sync.WaitGroup
	defer func() {
		cancel()
		handlers.Wait()
	}()
	pending := make(chan struct{}, quicBackhaulPendingLimit)
	sources := newBackhaulPendingSources()

	for {
		conn, err := s.quicBackhaul.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, quic.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			log.Warn().Err(err).Msg("accept quic backhaul connection failed; retrying")
			if !utils.SleepOrDone(ctx, 50*time.Millisecond) {
				return nil
			}
			continue
		}
		if !sources.acquire(conn.RemoteAddr()) {
			_ = conn.CloseWithError(1, "backhaul authentication busy")
			continue
		}
		select {
		case pending <- struct{}{}:
			remote := conn.RemoteAddr()
			authCtx, authCancel := context.WithTimeout(ctx, quicBackhaulAuthTimeout)
			handlers.Go(func() {
				defer authCancel()
				defer sources.release(remote)
				defer func() { <-pending }()
				s.handleQUICBackhaulConn(authCtx, conn)
			})
		default:
			sources.release(conn.RemoteAddr())
			_ = conn.CloseWithError(1, "backhaul authentication busy")
		}
	}
}

func (s *Server) runRelayDiscoveryLoop(ctx context.Context) error {
	if s.relaySet == nil {
		<-ctx.Done()
		return nil
	}
	refresher := discovery.NewRefresher(s.relaySet)
	ticker := time.NewTicker(discovery.DiscoveryPollInterval)
	defer ticker.Stop()

	for {
		self, err := s.newSelfDescriptor(time.Now().UTC())
		if err != nil {
			return fmt.Errorf("build relay discovery descriptor: %w", err)
		}
		if refreshErr := refresher.Refresh(ctx, &self); refreshErr != nil && ctx.Err() == nil {
			return refreshErr
		}
		if ctx.Err() != nil {
			return nil
		}

		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (s *Server) newSelfDescriptor(now time.Time) (types.RelayDescriptor, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	cfg := s.config()

	ivnpDestination := ""
	if s.overlay != nil {
		ivnpDestination = s.overlay.Destination()
	}
	return discovery.SignRelayDescriptor(types.RelayDescriptor{
		Address:           s.identity.Address,
		Version:           types.DiscoveryVersion,
		IssuedAt:          now,
		ExpiresAt:         now.Add(discovery.DiscoveryDescriptorTTL),
		APIHTTPSAddr:      cfg.PortalURL,
		IVNPDestination:   ivnpDestination,
		SupportsUDP:       s.supportsUDP(),
		SupportsTCP:       s.supportsTCP(),
		ActiveConnections: s.proxy.activeConnectionCount(),
		TCPBPS:            s.proxy.currentTCPBPS(now),
	}, s.authority)
}

func removeRelayURL(inputs []string, target string) []string {
	var filtered []string
	for _, input := range inputs {
		if input != target {
			filtered = append(filtered, input)
		}
	}
	return filtered
}

func (s *Server) servePublicIngressConn(ctx context.Context, conn net.Conn) {
	inspecting := true
	defer func() { s.releaseIngress(conn, inspecting) }()
	clientHello, wrappedConn, err := l4.InspectClientHello(conn, defaultClientHelloWait)
	if err != nil {
		if wrappedConn != nil {
			_ = wrappedConn.Close()
		} else {
			_ = conn.Close()
		}
		return
	}
	helloSpan := clientHello.HandshakeMessage
	serverName := utils.NormalizeHostname(clientHello.ServerName)
	localTLS := namespace.IsLocalTLSHostname(serverName, s.registry.rootHostname)
	relayAPI := serverName == "" || serverName == s.identity.Name
	if !localTLS && (relayAPI || s.registry.cache.Has(serverName)) {
		select {
		case s.apiHandoff.conns <- wrappedConn:
		case <-s.apiHandoff.done:
			_ = wrappedConn.Close()
		case <-ctx.Done():
			_ = wrappedConn.Close()
		}
		return
	}
	if !s.promoteIngress(conn) {
		_ = wrappedConn.Close()
		return
	}
	inspecting = false
	record, ok := s.registry.Lookup(serverName)
	if !ok {
		log.Warn().
			Str("server_name", serverName).
			Str("remote_addr", wrappedConn.RemoteAddr().String()).
			Msg("unknown public ingress hostname")
		_ = wrappedConn.Close()
		return
	}
	if err := s.bridgeLeaseConn(ctx, wrappedConn, s.visitorSource(conn), record, helloSpan); err != nil {
		if !errors.Is(err, errLeaseSourceLimit) {
			log.Warn().Err(err).Msg("bridge public ingress")
		}
		_ = wrappedConn.Close()
		return
	}
}
