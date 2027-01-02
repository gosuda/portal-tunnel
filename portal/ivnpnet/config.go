package ivnpnet

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/gosuda/portal-tunnel/v2/utils"
)

const (
	// NetworkNameIVNP is the canonical context handle for the official IVNP
	// dedicated overlay network (netId=105).
	NetworkNameIVNP = "ivnp_net"
	// NetworkNamePublicI2P is the canonical context handle for public I2P (netId=2).
	NetworkNamePublicI2P = "i2p"
	// NetworkNameLAN is the canonical context handle for Portal's local direct LAN network.
	NetworkNameLAN = "lan"

	// NetworkIDPublicI2P is the official public I2P network ID.
	NetworkIDPublicI2P uint32 = 2
	// NetworkIDIVNP is the official IVNP dedicated network ID.
	NetworkIDIVNP uint32 = 105
	// NetworkIDIVNPTestnet is reserved for the official IVNP testnet.
	NetworkIDIVNPTestnet uint32 = 106
	// NetworkIDLAN is Portal's local direct LAN network ID.
	NetworkIDLAN uint32 = 109

	// DefaultRelayMaxTransitTunnels bounds public relay transit contribution by default.
	DefaultRelayMaxTransitTunnels = 512
	// DefaultRelayMaxTransitBPS bounds public relay transit bandwidth (1 MiB/s) by default.
	DefaultRelayMaxTransitBPS int64 = 1 << 20
	// DefaultAgentMaxTransitTunnels bounds desktop/agent "light" transit contribution.
	DefaultAgentMaxTransitTunnels = 32
	// DefaultAgentMaxTransitBPS bounds desktop/agent "light" transit bandwidth (1 MiB/s).
	DefaultAgentMaxTransitBPS int64 = 1 << 20

	// DefaultOverlayHops is the default hop count per direction on ivnp_net overlays.
	DefaultOverlayHops = 1
	// MaxOverlayHops bounds configured overlay hops per direction.
	MaxOverlayHops = 3

	// DefaultLANPort is the default local direct LAN IVNP listen port.
	DefaultLANPort = 4243

	// MigrationDomainName joins direct-capable networks for live roaming.
	MigrationDomainName = "portal-direct"

	// MaxDatagram3Size is the maximum IVNP Datagram3 (protocol 20) send payload
	// size in bytes (32,768 - 34 byte Datagram3 header).
	MaxDatagram3Size = 32734

	maxMeshConfigBytes = 2 << 20
	maxMeshSeedBytes   = 64 << 10
	maxMeshCertBytes   = 256 << 10
)

// Role identifies the operating profile of an embedded IVNP node.
type Role string

const (
	RoleRelay        Role = "relay"
	RoleAgent        Role = "agent"
	RoleEphemeralCLI Role = "ephemeral_cli"
)

// Mode controls whether a Portal relay activates its IVNP overlay.
type Mode string

const (
	ModeAuto Mode = "auto"
	ModeOn   Mode = "on"
	ModeOff  Mode = "off"
)

// Participation controls how much an IVNP node contributes to ivnp_net (netId=105).
// Public I2P (netId=2) fallback never inherits transit contribution and stays on-demand.
type Participation string

const (
	ParticipationOff         Participation = "off"
	ParticipationLight       Participation = "light"
	ParticipationWarm        Participation = "warm"
	ParticipationContributor Participation = "contributor"
	ParticipationClient      Participation = "client"
)

const (
	MeshAdmissionOpen      = "open"
	MeshAdmissionAllowlist = "allowlist"
)

var (
	ErrInvalidMode          = errors.New("ivnpnet: overlay mode must be auto, on, or off")
	ErrInvalidParticipation = errors.New("ivnpnet: participation must be off, light, warm, contributor, or client")
	ErrInvalidDestination   = errors.New("ivnpnet: destination must be a canonical 32-byte .b32.i2p address")
	ErrInvalidMeshConfig    = errors.New("ivnpnet: invalid dedicated mesh configuration")
	ErrUnsupportedPlatform  = errors.New("ivnpnet: embedded IVNP router is unavailable on js/wasm")
	ErrMissingPeerIdentity  = errors.New("ivnpnet: connection lacks authenticated IVNP peer identity")
)

// MeshConfig configures an optional self-hosted dedicated IVNP network.
// Decoding is fail-closed: malformed configs or unknown/duplicate JSON keys
// return an error rather than falling back to public ivnp_net.
type MeshConfig struct {
	NetID        uint32   `json:"net_id"`
	Name         string   `json:"name,omitempty"`
	Advertise    string   `json:"advertise,omitempty"`
	Floodfills   []string `json:"floodfills,omitempty"`
	ReseedURLs   []string `json:"reseed_urls,omitempty"`
	ReseedCerts  []string `json:"reseed_certs,omitempty"`
	AllowRouters []string `json:"allow_routers,omitempty"`
	Admission    string   `json:"admission,omitempty"`
	// Exclusive disables public ivnp_net/i2p when true. Nil defaults to true
	// (fail-closed) so a dedicated private relay mesh never accidentally leaks
	// onto public overlays unless explicitly opted out.
	Exclusive *bool `json:"exclusive,omitempty"`
}

// ExclusiveEffective reports whether this mesh excludes public overlays.
func (m MeshConfig) ExclusiveEffective() bool {
	return m.Exclusive == nil || *m.Exclusive
}

// NetworkName returns the IVNP context handle for this mesh.
func (m MeshConfig) NetworkName() string {
	name := strings.TrimSpace(m.Name)
	if name != "" {
		return name
	}
	return fmt.Sprintf("mesh_%d", m.NetID)
}

// Config configures one Portal-managed embedded IVNP node.
type Config struct {
	Role Role
	// StateDir persists router NetDB/keys under <StateDir>/ivnp and destination.key.
	// Empty keeps router state in memory.
	StateDir string
	// Listen is the shared TCP+UDP bind address ("host:port"). Empty defaults to ":0".
	Listen string
	// Advertise is the explicit public "host:port" (port may be 0 when Listen port is 0).
	Advertise string
	// DisableAutoNAT disables NAT-PMP/UPnP port mapping when Advertise is unset.
	DisableAutoNAT bool
	// PrivateOnly restricts Direct Connect to explicit LAN and dedicated mesh networks.
	PrivateOnly bool
	// Participation sets ivnp_net contribution policy. Empty selects the role default:
	// RoleRelay -> contributor (with DefaultRelayMaxTransitTunnels / DefaultRelayMaxTransitBPS),
	// RoleAgent and inbound CLI -> off, outbound-only CLI -> client.
	Participation Participation
	// MaxTransitTunnels bounds concurrent transit tunnels when transit is enabled.
	// Zero uses the role default (512 on RoleRelay, 32 on RoleAgent light; uncapped on warm).
	MaxTransitTunnels int
	// MaxTransitBPS bounds transit bandwidth in bytes/second when transit is enabled.
	// Zero uses the role default (1 MiB/s on RoleRelay and RoleAgent light; uncapped on warm).
	MaxTransitBPS int64
	// Hops sets per-direction hop count on ivnp_net (default 1, range 1..3).
	Hops int
	// I2PFallback enables public I2P (netId=2) as a staggered fallback network.
	// Public I2P always runs as ParticipationOnDemand (or ParticipationClient on CLI)
	// and never contributes transit by default.
	I2PFallback bool
	// LAN enables the local direct LAN network (netId=109) for listeners and inbound CLI.
	LAN bool
	// RelayedOnly disables 0-hop direct shortcuts and live roaming across LAN/ivnp_net.
	// Always enforced on RoleRelay.
	RelayedOnly bool
	// EnableInboundDirect allows RoleEphemeralCLI to open a listener + AutoNAT for
	// direct inbound P2P streams instead of staying OutboundOnly.
	EnableInboundDirect bool
	// Mesh configures an optional self-hosted dedicated IVNP network.
	Mesh *MeshConfig
	// MeshConfigPath loads Mesh from a JSON file when Mesh is nil.
	MeshConfigPath string
	// AllowPrivatePeers permits private/loopback RouterInfo peer addresses on ivnp_net.
	// Intended exclusively for hermetic loopback tests; never exposed as a public relay flag.
	AllowPrivatePeers bool
	// DisableReseed disables SU3 reseed on ivnp_net/i2p. Intended for hermetic tests.
	DisableReseed bool
}

// NetworkMetrics captures point-in-time observability for one IVNP network context.
type NetworkMetrics struct {
	Network                string `json:"network"`
	Running                bool   `json:"running"`
	Draining               bool   `json:"draining"`
	Reachable              bool   `json:"reachable"`
	NetDBRouters           uint64 `json:"netdb_routers"`
	NetDBFloodfills        uint64 `json:"netdb_floodfills"`
	Sessions               uint64 `json:"sessions"`
	NTCP2Sessions          uint64 `json:"ntcp2_sessions"`
	SSU2Sessions           uint64 `json:"ssu2_sessions"`
	VTLSSessions           uint64 `json:"vtls_sessions"`
	VQUICSessions          uint64 `json:"vquic_sessions"`
	SentBytes              uint64 `json:"sent_bytes"`
	ReceivedBytes          uint64 `json:"received_bytes"`
	ActiveTunnels          uint64 `json:"active_tunnels"`
	ParticipatingTunnels   uint64 `json:"participating_tunnels"`
	ParticipatingForwarded uint64 `json:"participating_forwarded"`
	RouteMigrations        uint64 `json:"route_migrations"`
	RouteFailovers         uint64 `json:"route_failovers"`
	RouteUpgrades          uint64 `json:"route_upgrades"`
}

// Stats summarizes a running IVNP node across all configured networks.
type Stats struct {
	Destination   string           `json:"destination,omitempty"`
	Ready         bool             `json:"ready"`
	Participation Participation    `json:"participation,omitempty"`
	Floodfill     bool             `json:"floodfill"`
	Networks      []NetworkMetrics `json:"networks,omitempty"`
}

// NormalizeMode validates and canonicalizes an overlay mode string.
func NormalizeMode(raw string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(ModeAuto):
		return ModeAuto, nil
	case string(ModeOn), "true", "enabled":
		return ModeOn, nil
	case string(ModeOff), "false", "disabled":
		return ModeOff, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidMode, raw)
	}
}

// NormalizeParticipation validates and canonicalizes a participation mode string.
func NormalizeParticipation(raw string) (Participation, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "", nil
	case string(ParticipationOff):
		return ParticipationOff, nil
	case string(ParticipationLight):
		return ParticipationLight, nil
	case string(ParticipationWarm):
		return ParticipationWarm, nil
	case string(ParticipationContributor):
		return ParticipationContributor, nil
	case string(ParticipationClient):
		return ParticipationClient, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidParticipation, raw)
	}
}

// ParseDestination validates and returns a canonical lowercase 32-byte .b32.i2p address.
func ParseDestination(raw string) (string, error) {
	dest, err := utils.ParseIVNPDestination(raw)
	if err != nil {
		return "", ErrInvalidDestination
	}
	return dest, nil
}

// LoadMeshConfig reads and strictly validates a dedicated mesh JSON file.
func LoadMeshConfig(path string) (*MeshConfig, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: stat %s: %w", ErrInvalidMeshConfig, path, err)
	}
	if info.Size() > maxMeshConfigBytes {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", ErrInvalidMeshConfig, path, maxMeshConfigBytes)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %w", ErrInvalidMeshConfig, path, err)
	}
	mesh, err := ParseMeshConfig(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	baseDir := filepath.Dir(path)
	mesh.Floodfills = resolveRelativeEntries(baseDir, mesh.Floodfills)
	mesh.ReseedCerts = resolveRelativeEntries(baseDir, mesh.ReseedCerts)
	return mesh, nil
}

// ParseMeshConfig strictly decodes a dedicated mesh JSON document, rejecting
// unknown fields, trailing tokens, and duplicate object keys (fail-closed).
func ParseMeshConfig(raw []byte) (*MeshConfig, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("%w: empty mesh JSON", ErrInvalidMeshConfig)
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidMeshConfig, err)
	}
	var mesh MeshConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&mesh); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidMeshConfig, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: must contain exactly one JSON object", ErrInvalidMeshConfig)
	}
	if err := mesh.Validate(); err != nil {
		return nil, err
	}
	return &mesh, nil
}

// Validate checks MeshConfig invariants fail-closed.
func (m *MeshConfig) Validate() error {
	if m == nil {
		return nil
	}
	if m.NetID < 1 || m.NetID > 255 {
		return fmt.Errorf("%w: net_id must be in 1..255", ErrInvalidMeshConfig)
	}
	switch m.NetID {
	case NetworkIDPublicI2P, NetworkIDIVNP, NetworkIDIVNPTestnet, NetworkIDLAN:
		return fmt.Errorf("%w: net_id %d is reserved", ErrInvalidMeshConfig, m.NetID)
	}
	if name := strings.TrimSpace(m.Name); name != "" {
		if !isValidNetworkName(name) || name == NetworkNameIVNP || name == NetworkNamePublicI2P || name == NetworkNameLAN {
			return fmt.Errorf("%w: invalid mesh name %q", ErrInvalidMeshConfig, name)
		}
	}
	if adv := strings.TrimSpace(m.Advertise); adv != "" {
		if _, err := parseHostPort(adv, true); err != nil {
			return fmt.Errorf("%w: invalid advertise %q: %w", ErrInvalidMeshConfig, adv, err)
		}
	}
	switch strings.ToLower(strings.TrimSpace(m.Admission)) {
	case "", MeshAdmissionOpen, MeshAdmissionAllowlist:
	default:
		return fmt.Errorf("%w: admission must be open or allowlist", ErrInvalidMeshConfig)
	}
	for i, rawURL := range m.ReseedURLs {
		parsed, err := url.Parse(strings.TrimSpace(rawURL))
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return fmt.Errorf("%w: reseed_urls[%d] must be an https URL", ErrInvalidMeshConfig, i)
		}
	}
	if len(m.ReseedURLs) > 0 && len(m.ReseedCerts) == 0 {
		return fmt.Errorf("%w: reseed_urls requires at least one trusted reseed_certs entry", ErrInvalidMeshConfig)
	}
	for i, h := range m.AllowRouters {
		if _, err := decodeI2PHash(h); err != nil {
			return fmt.Errorf("%w: allow_routers[%d]: %w", ErrInvalidMeshConfig, i, err)
		}
	}
	return nil
}

// Clone returns a deep copy of MeshConfig.
func (m *MeshConfig) Clone() *MeshConfig {
	if m == nil {
		return nil
	}
	cp := *m
	if m.Exclusive != nil {
		v := *m.Exclusive
		cp.Exclusive = &v
	}
	cp.Floodfills = slices.Clone(m.Floodfills)
	cp.ReseedURLs = slices.Clone(m.ReseedURLs)
	cp.ReseedCerts = slices.Clone(m.ReseedCerts)
	cp.AllowRouters = slices.Clone(m.AllowRouters)
	return &cp
}

// Normalize resolves defaults and validates Config without starting a router.
func (c Config) Normalize() (Config, error) {
	if c.Role == "" {
		c.Role = RoleRelay
	}
	switch c.Role {
	case RoleRelay, RoleAgent, RoleEphemeralCLI:
	default:
		return Config{}, fmt.Errorf("ivnpnet: unknown role %q", c.Role)
	}

	c.StateDir = strings.TrimSpace(c.StateDir)
	c.Listen = strings.TrimSpace(c.Listen)
	c.Advertise = strings.TrimSpace(c.Advertise)
	c.MeshConfigPath = strings.TrimSpace(c.MeshConfigPath)

	part, err := NormalizeParticipation(string(c.Participation))
	if err != nil {
		return Config{}, err
	}
	if c.Role == RoleRelay {
		c.RelayedOnly = true
		if part == ParticipationClient {
			return Config{}, fmt.Errorf("%w: relay role cannot use client participation", ErrInvalidParticipation)
		}
		if part == "" {
			part = ParticipationContributor
		}
	}
	if c.RelayedOnly {
		c.LAN = false
	}
	if part == "" {
		part = ParticipationOff
	}
	if c.Role == RoleEphemeralCLI {
		c.EnableInboundDirect = c.EnableInboundDirect && !c.RelayedOnly && part != ParticipationClient
		if !c.EnableInboundDirect {
			if c.LAN {
				return Config{}, errors.New("ivnpnet: LAN discovery requires inbound Direct Connect")
			}
			if part != ParticipationClient && part != ParticipationOff {
				return Config{}, fmt.Errorf("%w: outbound-only CLI cannot participate in transit", ErrInvalidParticipation)
			}
			part = ParticipationClient
		}
	}
	c.Participation = part

	if c.MaxTransitTunnels < 0 {
		return Config{}, errors.New("ivnpnet: max transit tunnels must be non-negative")
	}
	if c.MaxTransitBPS < 0 {
		return Config{}, errors.New("ivnpnet: max transit bandwidth must be non-negative")
	}
	switch c.Role {
	case RoleRelay:
		if c.Participation == ParticipationContributor || c.Participation == ParticipationLight {
			if c.MaxTransitTunnels == 0 {
				c.MaxTransitTunnels = DefaultRelayMaxTransitTunnels
			}
			if c.MaxTransitBPS == 0 {
				c.MaxTransitBPS = DefaultRelayMaxTransitBPS
			}
		}
	case RoleAgent, RoleEphemeralCLI:
		if c.Participation == ParticipationLight {
			if c.MaxTransitTunnels == 0 {
				c.MaxTransitTunnels = DefaultAgentMaxTransitTunnels
			}
			if c.MaxTransitBPS == 0 {
				c.MaxTransitBPS = DefaultAgentMaxTransitBPS
			}
		}
	}

	if c.Hops == 0 {
		c.Hops = DefaultOverlayHops
	}
	if c.Hops < 1 || c.Hops > MaxOverlayHops {
		return Config{}, fmt.Errorf("ivnpnet: overlay hops must be in 1..%d", MaxOverlayHops)
	}

	if c.Listen != "" {
		if _, err := parseHostPort(c.Listen, true); err != nil {
			return Config{}, fmt.Errorf("ivnpnet: invalid listen %q: %w", c.Listen, err)
		}
	}
	if c.Advertise != "" {
		if _, err := parseHostPort(c.Advertise, true); err != nil {
			return Config{}, fmt.Errorf("ivnpnet: invalid advertise %q: %w", c.Advertise, err)
		}
	}

	if c.Mesh != nil {
		c.Mesh = c.Mesh.Clone()
		if err := c.Mesh.Validate(); err != nil {
			return Config{}, err
		}
	} else if c.MeshConfigPath != "" {
		mesh, err := LoadMeshConfig(c.MeshConfigPath)
		if err != nil {
			return Config{}, err
		}
		c.Mesh = mesh
	}
	if c.PrivateOnly {
		if c.I2PFallback {
			return Config{}, errors.New("ivnpnet: private Direct Connect cannot use public I2P fallback")
		}
		if c.Mesh != nil && !c.Mesh.ExclusiveEffective() {
			return Config{}, errors.New("ivnpnet: private Direct Connect requires an exclusive mesh")
		}
		if c.Mesh == nil && !c.LAN {
			return Config{}, errors.New("ivnpnet: private Direct Connect requires an explicit LAN or exclusive mesh")
		}
	}

	return c, nil
}

// EffectiveTransit reports whether this config accepts transit tunnels on any network.
func (c Config) EffectiveTransit() bool {
	if c.Mesh != nil && c.Role != RoleEphemeralCLI {
		return true
	}
	switch c.Participation {
	case ParticipationLight, ParticipationWarm, ParticipationContributor:
		return true
	default:
		return false
	}
}

func isValidNetworkName(name string) bool {
	if name == "" || len(name) > 32 {
		return false
	}
	for i := range len(name) {
		ch := name[i]
		valid := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_'
		if !valid {
			return false
		}
	}
	return true
}

func parseHostPort(raw string, allowZeroPort bool) (netip.AddrPort, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return netip.AddrPort{}, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 || (!allowZeroPort && port == 0) {
		return netip.AddrPort{}, fmt.Errorf("invalid port %q", portStr)
	}
	var ip netip.Addr
	if host == "" {
		ip = netip.IPv4Unspecified()
	} else {
		parsed, err := netip.ParseAddr(host)
		if err != nil {
			return netip.AddrPort{}, err
		}
		ip = parsed.Unmap()
	}
	return netip.AddrPortFrom(ip, uint16(port)), nil
}

var i2pBase64 = base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~")

func decodeI2PHash(raw string) ([32]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return [32]byte{}, errors.New("empty router hash")
	}
	decoded, err := i2pBase64.DecodeString(trimmed)
	if err != nil {
		decoded, err = i2pBase64.WithPadding(base64.NoPadding).DecodeString(trimmed)
	}
	if err != nil || len(decoded) != 32 {
		return [32]byte{}, errors.New("router hash must decode to 32 bytes in I2P base64")
	}
	var hash [32]byte
	copy(hash[:], decoded)
	return hash, nil
}

func resolveRelativeEntries(baseDir string, entries []string) []string {
	if len(entries) == 0 {
		return nil
	}
	out := make([]string, len(entries))
	for i, entry := range entries {
		trimmed := strings.TrimSpace(entry)
		if trimmed != "" && !strings.HasPrefix(trimmed, "-----BEGIN ") && !filepath.IsAbs(trimmed) {
			candidate := filepath.Join(baseDir, trimmed)
			if _, err := os.Stat(candidate); err == nil {
				out[i] = candidate
				continue
			}
		}
		out[i] = trimmed
	}
	return out
}

func rejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	return checkJSONValue(dec)
}

func checkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("expected string JSON key")
			}
			lower := strings.ToLower(key)
			if _, dup := seen[lower]; dup {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[lower] = struct{}{}
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token() // '}'
		return err
	case '[':
		for dec.More() {
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token() // ']'
		return err
	default:
		return nil
	}
}
