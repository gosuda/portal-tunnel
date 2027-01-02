package tunnel

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	nanoscheme "github.com/gosuda/x402-facilitator/scheme/nano"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/gateway"
	"github.com/gosuda/portal-tunnel/v2/portal/certmonitor"
	"github.com/gosuda/portal-tunnel/v2/portal/discovery"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/portal/namespace"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

const (
	ProtocolHTTP = "http"
	ProtocolTCP  = "tcp"
	ProtocolUDP  = "udp"
)

// Config is one tunnel as its user describes it: the flags of portal http/tcp/udp,
// a [[tunnels]] entry of the agent config, or an Agent API request. A Config
// holds what was set and nothing else; nil and zero values stand for defaults
// that Resolve fills in on an execution copy. The TOML keys are those of the agent config.
type Config struct {
	Protocol              string `toml:"protocol,omitempty"`
	TLSMonitorStateDir    string `toml:"tls_monitor_state_dir,omitempty"`
	TLSMonitorBaseline    string `toml:"tls_monitor_baseline,omitempty"`
	TLSMonitorDNSResolver string `toml:"tls_monitor_dns_resolver,omitempty"`
	TLSAuto               bool   `toml:"tls_auto,omitempty"`
	TLSStateDir           string `toml:"tls_state_dir,omitempty"`
	TLSRequireLocal       bool   `toml:"tls_require_local,omitempty"`
	TLSCert               string `toml:"tls_cert,omitempty"`
	TLSKey                string `toml:"tls_key,omitempty"`
	Name                  string `toml:"name,omitempty"`
	IdentityPath          string `toml:"identity_path,omitempty"`
	IdentityJSON          string `toml:"identity_json,omitempty"`

	TargetAddr          string      `toml:"target,omitempty"`
	Serve               string      `toml:"serve,omitempty"`
	HTTPRoutes          []HTTPRoute `toml:"http_routes,omitempty"`
	StripRequestHeaders []string    `toml:"strip_request_headers,omitempty"`
	Replica             bool        `toml:"replica,omitempty"`
	Inspect             bool        `toml:"inspect,omitempty"`
	InspectBodies       bool        `toml:"inspect_bodies,omitempty"`
	// Cache comes from portal http --cache; the agent config has no key for it.
	Cache *CacheConfig `toml:"-"`

	// Relays. A nil Discovery means on, a nil BanMITM means off, and a zero
	// MaxActiveRelays means discovery.DefaultMaxActiveRelays.
	RelayURLs       []string `toml:"relays,omitempty"`
	Discovery       *bool    `toml:"discovery,omitempty"`
	MaxActiveRelays int      `toml:"max_active_relays,omitempty"`
	Overlay         bool     `toml:"overlay,omitempty"`
	OverlayRequire  bool     `toml:"overlay_require,omitempty"`
	BanMITM         *bool    `toml:"ban_mitm,omitempty"`

	// Direct Connect Stack (parallel IVNP transport alongside the HTTPS relay path).
	Direct              bool   `toml:"direct,omitempty"`
	DirectRelayedOnly   bool   `toml:"direct_relayed_only,omitempty"`
	DirectLAN           *bool  `toml:"direct_lan,omitempty"`
	DirectListen        string `toml:"direct_listen,omitempty"`
	DirectStateDir      string `toml:"direct_state_dir,omitempty"`
	DirectParticipation string `toml:"direct_participation,omitempty"`
	DirectMeshConfig    string `toml:"direct_mesh_config,omitempty"`

	types.LeaseMetadata
	AuthConfig
	gateway.X402Config
}

// AuthConfig is the application auth component of a tunnel.
type AuthConfig = appauth.Config

// ParseHTTPRoute parses one PATH=UPSTREAM [METHOD[,METHOD...]:AMOUNT] entry.
// An amount without methods applies payment to every method.
func ParseHTTPRoute(value string) (HTTPRoute, error) {
	prefix, rest, ok := strings.Cut(value, "=")
	if !ok {
		return HTTPRoute{}, fmt.Errorf("expected PATH=UPSTREAM [METHOD[,METHOD...]:AMOUNT]")
	}
	prefix = strings.TrimSpace(prefix)
	if !strings.HasPrefix(prefix, "/") {
		return HTTPRoute{}, fmt.Errorf("route path %q must start with /", prefix)
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 || len(fields) > 2 {
		return HTTPRoute{}, fmt.Errorf("expected an upstream and optional payment amount")
	}
	route := HTTPRoute{Prefix: utils.NormalizeURLPath(prefix), Upstream: fields[0]}
	if len(fields) == 2 {
		methods, amount, hasMethods := strings.Cut(fields[1], ":")
		if !hasMethods {
			amount = fields[1]
		}
		if amount == "" {
			return HTTPRoute{}, fmt.Errorf("payment amount is required")
		}
		route.Amount = amount
		if hasMethods {
			var err error
			route.Methods, err = gateway.NormalizePaymentMethods(strings.Split(methods, ","))
			if err != nil {
				return HTTPRoute{}, err
			}
		}
	}
	return route, nil
}

// Normalize puts c in the form a config stores: values without surrounding
// spaces, relay URLs in their canonical form, the methods of an HTTP route in
// upper case and once each, and each component as its owner normalizes it. Paths
// stay as they are; a frontend resolves a relative one against its own base.
func (c *Config) Normalize() error {
	c.Protocol = strings.ToLower(strings.TrimSpace(c.Protocol))
	c.Name = strings.TrimSpace(c.Name)
	c.TargetAddr = strings.TrimSpace(c.TargetAddr)
	c.Serve = strings.TrimSpace(c.Serve)
	c.HTTPRoutes = slices.Clone(c.HTTPRoutes)
	for i := range c.HTTPRoutes {
		route := &c.HTTPRoutes[i]
		methods, err := gateway.NormalizePaymentMethods(route.Methods)
		if err != nil {
			return fmt.Errorf("HTTP route %q: %w", route.Prefix, err)
		}
		route.Prefix, route.Upstream, route.Amount = strings.TrimSpace(route.Prefix), strings.TrimSpace(route.Upstream), strings.TrimSpace(route.Amount)
		route.Methods = methods
	}
	c.StripRequestHeaders = slices.Clone(c.StripRequestHeaders)
	relays, err := utils.NormalizeRelayURLs(c.RelayURLs...)
	if err != nil {
		return err
	}
	c.RelayURLs = relays
	c.Overlay = c.Overlay || c.OverlayRequire
	c.Direct = c.Direct || c.DirectRelayedOnly
	c.DirectListen = strings.TrimSpace(c.DirectListen)
	c.DirectStateDir = strings.TrimSpace(c.DirectStateDir)
	c.DirectParticipation = strings.TrimSpace(c.DirectParticipation)
	c.DirectMeshConfig = strings.TrimSpace(c.DirectMeshConfig)
	c.Description = strings.TrimSpace(c.Description)
	c.Owner = strings.TrimSpace(c.Owner)
	c.Thumbnail = strings.TrimSpace(c.Thumbnail)
	c.Tags = utils.CompactStrings(c.Tags)
	if c.AuthConfig, err = c.AuthConfig.Normalize(); err != nil {
		return err
	}
	c.X402Config = c.X402Config.Normalize()
	return nil
}

// Resolve returns an execution copy without changing the stored settings.
func (c Config) Resolve() (Config, error) {
	if err := c.Normalize(); err != nil {
		return Config{}, err
	}
	c.Protocol = c.ProtocolOrDefault()
	c.Discovery = new(c.DiscoveryEnabled())
	c.BanMITM = new(c.BanMITMEnabled())
	c.MaxActiveRelays = c.RelayLimit()
	if c.TLSAuto && c.TLSStateDir == "" && c.IdentityJSON == "" && c.IdentityPath != "" {
		c.TLSStateDir = c.IdentityPath + ".tls"
	}
	return c, c.validate()
}

func (c Config) certificateMonitor() *certmonitor.MonitorConfig {
	if c.TLSMonitorStateDir == "" && c.TLSMonitorBaseline == "" && c.TLSMonitorDNSResolver == "" {
		return nil
	}
	return &certmonitor.MonitorConfig{StateDir: c.TLSMonitorStateDir, BaselineFile: c.TLSMonitorBaseline, DNSResolver: c.TLSMonitorDNSResolver}
}

func (c Config) hasHTTPOnlySettings() bool {
	return c.Serve != "" || len(c.HTTPRoutes) > 0 || len(c.StripRequestHeaders) > 0 ||
		c.Replica || c.Inspect || c.InspectBodies || c.Cache != nil ||
		c.TLSAuto || c.TLSStateDir != "" || c.TLSRequireLocal || c.TLSCert != "" || c.TLSKey != "" ||
		c.certificateMonitor() != nil || !c.IsZero() ||
		c.Testnet || c.Network != "" || c.Asset != "" || c.PayTo != "" ||
		len(c.Endpoints) != 0 || c.FacilitatorToken != "" || len(c.Options) != 0
}

type HTTPRoute struct {
	Prefix   string   `json:"prefix" toml:"prefix,omitempty"`
	Upstream string   `json:"upstream" toml:"upstream,omitempty"`
	Methods  []string `json:"methods,omitempty" toml:"methods,omitempty"`
	Amount   string   `json:"amount,omitempty" toml:"amount,omitempty"`
}

type CacheConfig struct{ TTL time.Duration }

var (
	errReplicaRequiresHTTP    = errors.New("replicas require HTTP without relay cache or overlay")
	errReplicaApplicationAuth = errors.New("replicas cannot use email or SAML authentication: one-time login consumption is local to each gateway")
	errReplicaNanoPayments    = errors.New("replicas cannot use Nano payments: payment proof consumption is local to each gateway")
)

func (c Config) validate() error {
	protocol := c.ProtocolOrDefault()
	switch protocol {
	case ProtocolHTTP, ProtocolTCP, ProtocolUDP:
	default:
		return fmt.Errorf("unsupported tunnel protocol %q (supported: http, tcp, udp)", c.Protocol)
	}
	if c.MaxActiveRelays < 0 {
		return errors.New("max_active_relays cannot be negative")
	}
	if c.Name != "" {
		if _, err := namespace.NormalizeServiceName(c.Name); err != nil {
			return fmt.Errorf("tunnel name: %w", err)
		}
	}
	if c.Direct {
		var part ivnpnet.Participation
		if c.DirectParticipation != "" {
			var err error
			if part, err = ivnpnet.NormalizeParticipation(c.DirectParticipation); err != nil {
				return err
			}
			if part == ivnpnet.ParticipationClient {
				return errors.New("direct_participation cannot be client for an inbound direct connect listener")
			}
		}
		if _, err := (ivnpnet.Config{Role: ivnpnet.RoleAgent, Listen: c.DirectListen, Participation: part}).Normalize(); err != nil {
			return err
		}
	}
	if protocol != ProtocolHTTP {
		if protocol == ProtocolUDP && c.OverlayRequire {
			return errors.New("strict relay overlay cannot be combined with UDP transport")
		}
		if c.hasHTTPOnlySettings() {
			return fmt.Errorf("HTTP settings require protocol = %q", ProtocolHTTP)
		}
		if c.TargetAddr == "" {
			return errors.New("tunnel target is required")
		}
		if _, err := utils.NormalizeLoopbackTarget(c.TargetAddr); err != nil {
			return fmt.Errorf("target: %w", err)
		}
		return nil
	}

	if c.InspectBodies && !c.Inspect {
		return errors.New("inspect_bodies requires inspect")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("tls_cert and tls_key must be configured together")
	}
	if c.TLSAuto {
		if c.TLSCert != "" {
			return errors.New("tls_auto cannot be combined with tls_cert or tls_key")
		}
		if c.TLSStateDir == "" {
			return errors.New("tls_auto requires tls_state_dir when no file-backed identity is configured")
		}
	} else if c.TLSStateDir != "" {
		return errors.New("tls_state_dir requires tls_auto")
	}
	if c.TLSRequireLocal && !c.TLSAuto && c.TLSCert == "" {
		return errors.New("tls_require_local requires tls_auto or local certificate files")
	}
	if monitor := c.certificateMonitor(); monitor != nil {
		if c.Cache != nil {
			return errors.New("TLS certificate monitoring cannot be combined with relay cache")
		}
		if err := monitor.Validate(); err != nil {
			return err
		}
	}
	if c.Replica {
		if c.Cache != nil || c.Overlay || c.OverlayRequire {
			return errReplicaRequiresHTTP
		}
		if nanoscheme.IsNanoNetwork(c.Network) && slices.ContainsFunc(c.HTTPRoutes, func(r HTTPRoute) bool { return r.Amount != "" }) {
			return errReplicaNanoPayments
		}
		if c.Provider == appauth.ProviderEmail || c.Provider == appauth.ProviderSAML {
			return errReplicaApplicationAuth
		}
	}
	if c.Cache != nil {
		switch {
		case c.Serve == "":
			return errors.New("relay cache requires a static site")
		case c.Direct:
			return errors.New("direct connect cannot be combined with relay cache")
		case c.Inspect:
			return errors.New("HTTP inspection cannot be combined with relay cache")
		case c.BanMITMEnabled():
			return errors.New("relay cache permits TLS termination and cannot be combined with MITM protection")
		case !c.IsZero():
			return errors.New("application auth cannot be combined with relay cache")
		}
	}
	switch {
	case c.Serve != "":
		if c.TargetAddr != "" || len(c.HTTPRoutes) > 0 {
			return errors.New("static serving cannot be combined with a target or HTTP routes")
		}
	case c.TargetAddr != "" && len(c.HTTPRoutes) > 0:
		return errors.New("HTTP tunnel cannot combine a target and routes")
	case c.TargetAddr == "" && len(c.HTTPRoutes) == 0:
		return errors.New("HTTP tunnel requires a target, route, or static site")
	}
	if c.TargetAddr != "" {
		if _, err := utils.NormalizeHTTPUpstream(c.TargetAddr); err != nil {
			return fmt.Errorf("target: %w", err)
		}
	}
	for _, route := range c.HTTPRoutes {
		if route.Prefix == "" || route.Upstream == "" {
			return errors.New("HTTP routes require a prefix and upstream")
		}
		if !strings.HasPrefix(route.Prefix, "/") {
			return fmt.Errorf("HTTP route %q prefix must start with /", route.Prefix)
		}
		if route.Amount != "" && c.PayTo == "" {
			return fmt.Errorf("HTTP route %q payment amount requires a payment recipient", route.Prefix)
		}
		if route.Amount == "" && len(route.Methods) > 0 {
			return fmt.Errorf("HTTP route %q methods require a payment amount", route.Prefix)
		}
	}
	if len(c.StripRequestHeaders) > 0 {
		if c.Serve != "" {
			return errors.New("strip request headers cannot be combined with static serving (--serve); static sites do not proxy request headers")
		}
		if err := gateway.ValidateStripRequestHeaders(c.StripRequestHeaders); err != nil {
			return err
		}
	}
	if !c.IsZero() {
		return appauth.Validate(c.AuthConfig)
	}
	return nil
}

// ProtocolOrDefault, DiscoveryEnabled, BanMITMEnabled, RelayLimit, and DirectLANEnabled apply defaults without changing stored intent.
func (c Config) ProtocolOrDefault() string {
	return cmp.Or(strings.ToLower(strings.TrimSpace(c.Protocol)), ProtocolHTTP)
}
func (c Config) DiscoveryEnabled() bool { return c.Discovery == nil || *c.Discovery }
func (c Config) BanMITMEnabled() bool   { return c.BanMITM != nil && *c.BanMITM }
func (c Config) RelayLimit() int        { return cmp.Or(c.MaxActiveRelays, discovery.DefaultMaxActiveRelays) }
func (c Config) DirectLANEnabled() bool {
	if c.DirectRelayedOnly {
		return false
	}
	if c.DirectLAN == nil {
		return c.DiscoveryEnabled()
	}
	return *c.DirectLAN
}
