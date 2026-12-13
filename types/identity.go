package types

import (
	"fmt"
	"strings"
	"time"
)

// RegisterLeaseSIWEStatement is the canonical purpose signed for Portal lease registration.
const RegisterLeaseSIWEStatement = "Register a portal lease"

const (
	IdentityKeySeparator    = ":"
	RelayIdentityFilename   = "identity.json"
	RelayPolicyFilename     = "policy.json"
	RelayReputationFilename = "reputation.json"
	DNSSECKeyFileName       = "dnssec-csk.json"
)

// Identity-bound TLS channel binding runs on a native client's own TLS
// connection to a canonical hostname, before any application data, between a
// client and a tunnel that may run different versions. The client sends the
// request magic and a fresh nonce. The tunnel answers with the answer tag, its
// exporter under TLSChannelBindingExporterLabel, and a compact secp256k1
// signature, made with the identity embedded in the hostname, over
// TLSChannelBindingDomain || 0 || hostname || 0 || nonce || exporter. The tag
// tells an answer apart from the reply of a tunnel that passed the request to
// its application instead.
//
// A stream whose first five bytes are the request magic is taken for a binding
// request, so an application that opens with exactly these bytes would be
// answered as one. TLS and HTTP never start that way, and the magic is not a
// secret.
const (
	TLSChannelBindingExporterLabel = "EXPORTER-Portal-TLS-Channel-Binding-v1"
	TLSChannelBindingDomain        = "portal-tls-channel-binding-v1"
	TLSChannelBindingRequestMagic  = "PTCB\x01"
	TLSChannelBindingAnswerTag     = "PTCA\x01"
	TLSChannelBindingNonceSize     = 32
	TLSChannelBindingExporterSize  = 32
	TLSChannelBindingSignatureSize = 65
	TLSChannelBindingRequestSize   = len(TLSChannelBindingRequestMagic) + TLSChannelBindingNonceSize
	TLSChannelBindingAnswerSize    = len(TLSChannelBindingAnswerTag) + TLSChannelBindingExporterSize + TLSChannelBindingSignatureSize
)

type Identity struct {
	Name           string `json:"name,omitempty"`
	Address        string `json:"address,omitempty"`
	PublicKey      string `json:"-"`
	PrivateKey     string `json:"-"`
	Mnemonic       string `json:"-"`
	DerivationPath string `json:"-"`
	TokenSecret    string `json:"-"`
}

// ServiceIdentityKey is the comparable in-process identity of a service.
// String serialization belongs at API, persistence, token, and log boundaries.
type ServiceIdentityKey struct {
	name    string
	address string
}

func NewServiceIdentityKey(name, address string) ServiceIdentityKey {
	return ServiceIdentityKey{
		name:    strings.TrimSpace(strings.ToLower(name)),
		address: strings.TrimSpace(strings.ToLower(address)),
	}
}

func ParseServiceIdentityKey(raw string) (ServiceIdentityKey, error) {
	name, address, ok := strings.Cut(raw, IdentityKeySeparator)
	if !ok || strings.Contains(address, IdentityKeySeparator) {
		return ServiceIdentityKey{}, fmt.Errorf("invalid identity key %q: expected \"name%saddress\" or \"%saddress\" with non-empty lowercase address", raw, IdentityKeySeparator, IdentityKeySeparator)
	}
	key := NewServiceIdentityKey(name, address)
	if !key.Valid() {
		return ServiceIdentityKey{}, fmt.Errorf("invalid identity key %q: expected \"name%saddress\" or \"%saddress\" with non-empty lowercase address", raw, IdentityKeySeparator, IdentityKeySeparator)
	}
	return key, nil
}

func (k ServiceIdentityKey) Valid() bool {
	return k.address != ""
}

func (k ServiceIdentityKey) String() string {
	if k.name == "" && k.address == "" {
		return ""
	}
	return k.name + IdentityKeySeparator + k.address
}

func (i Identity) ServiceKey() ServiceIdentityKey {
	return NewServiceIdentityKey(i.Name, i.Address)
}

func (i Identity) Key() string {
	return i.ServiceKey().String()
}

// MaxDirectStatementBytes bounds an optional signed Direct Connect statement
// carried in LeaseMetadata.
const MaxDirectStatementBytes = 2048

// LeaseMetadata is public service metadata. Its TOML keys are those of the
// agent config. TOML decoding ignores the case of keys, so a config that an
// older agent wrote with the Go field names, such as Description, still loads.
type LeaseMetadata struct {
	Description     string   `json:"description,omitempty" toml:"description,omitempty"`
	Owner           string   `json:"owner,omitempty" toml:"owner,omitempty"`
	Thumbnail       string   `json:"thumbnail,omitempty" toml:"thumbnail,omitempty"`
	Tags            []string `json:"tags,omitempty" toml:"tags,omitempty"`
	Hide            bool     `json:"hide,omitempty" toml:"hide,omitempty"`
	DirectStatement string   `json:"direct_statement,omitempty" toml:"-"`
}

// Validate bounds metadata retained by the relay, including unauthenticated challenges.
func (m LeaseMetadata) Validate() error {
	if len(m.Description) > 4096 || len(m.Owner) > 256 || len(m.Thumbnail) > 2048 || len(m.Tags) > 32 || len(m.DirectStatement) > MaxDirectStatementBytes {
		return fmt.Errorf("lease metadata exceeds limits")
	}
	total := len(m.Description) + len(m.Owner) + len(m.Thumbnail) + len(m.DirectStatement)
	for _, tag := range m.Tags {
		if len(tag) > 128 {
			return fmt.Errorf("lease metadata tag exceeds limit")
		}
		total += len(tag)
	}
	if total > 8192 {
		return fmt.Errorf("lease metadata exceeds aggregate limit")
	}
	return nil
}

func (m LeaseMetadata) Copy() LeaseMetadata {
	return LeaseMetadata{
		Description:     m.Description,
		Owner:           m.Owner,
		Thumbnail:       m.Thumbnail,
		Tags:            append([]string(nil), m.Tags...),
		Hide:            m.Hide,
		DirectStatement: m.DirectStatement,
	}
}

type Lease struct {
	// CanonicalReady describes Local TLS material, independently of Ready's
	// reverse transport count. Legacy namespaces do not use this field.
	CanonicalReady    bool          `json:"canonical_ready,omitempty"`
	Namespace         string        `json:"namespace,omitempty"`
	Name              string        `json:"name,omitempty"`
	Address           string        `json:"address"`
	ExpiresAt         time.Time     `json:"expires_at"`
	FirstSeenAt       time.Time     `json:"first_seen_at"`
	LastSeenAt        time.Time     `json:"last_seen_at"`
	Hostname          string        `json:"hostname"`
	CanonicalHostname string        `json:"canonical_hostname"`
	UDPEnabled        bool          `json:"udp_enabled,omitempty"`
	UDPAddr           string        `json:"udp_addr,omitempty"`
	TCPEnabled        bool          `json:"tcp_enabled,omitempty"`
	TCPAddr           string        `json:"tcp_addr,omitempty"`
	Metadata          LeaseMetadata `json:"metadata"`
	Ready             int           `json:"ready"`
}

type PolicyLease struct {
	Lease
	LeaseID            string `json:"lease_id"`
	IdentityKey        string `json:"identity_key,omitempty"`
	BPS                int64  `json:"bps"`
	ClientIP           string `json:"client_ip"`
	ReportedIP         string `json:"reported_ip,omitempty"`
	ExplicitlyApproved bool   `json:"explicitly_approved"`
	IsApproved         bool   `json:"is_approved"`
	IsBanned           bool   `json:"is_banned"`
	IsDenied           bool   `json:"is_denied"`
}

// Relay descriptor addresses must stay small enough to share the discovery budget.
const (
	MaxRelayDescriptorURLBytes         = 2048
	MaxRelayDescriptorDestinationBytes = 60 // 52-character hash plus .b32.i2p.
	MaxRelayDescriptorSignatureBytes   = 88 // Base64-encoded 65-byte compact signature.
)

// RelayDescriptor is a signed statement. For the same Address and APIHTTPSAddr,
// changing signed contents requires a newer IssuedAt; identical retransmissions
// remain valid until ExpiresAt.
type RelayDescriptor struct {
	Address           string    `json:"address"`
	Version           string    `json:"version"`
	IssuedAt          time.Time `json:"issued_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	APIHTTPSAddr      string    `json:"api_https_addr"`
	IVNPDestination   string    `json:"ivnp_destination,omitempty"`
	SupportsUDP       bool      `json:"supports_udp,omitempty"`
	SupportsTCP       bool      `json:"supports_tcp,omitempty"`
	ActiveConnections int64     `json:"active_connections,omitempty"`
	TCPBPS            float64   `json:"tcp_bps,omitempty"`
	Signature         string    `json:"signature,omitempty"`
}

const CommentMaxLength = 2000

// AppComment is an anonymous, relay-local comment on a stable app identity.
type AppComment struct {
	ID         string    `json:"id"`
	Text       string    `json:"text"`
	CreatedAt  time.Time `json:"created_at"`
	Up         int       `json:"up"`
	Down       int       `json:"down"`
	ViewerVote string    `json:"viewer_vote,omitempty"`
	CanDelete  bool      `json:"can_delete,omitempty"`
}

type CommentListResponse struct {
	Comments []AppComment `json:"comments"`
	Address  string       `json:"address,omitempty"`
	Name     string       `json:"name"`
}

type CreateCommentRequest struct {
	Hostname string `json:"hostname"`
	Text     string `json:"text"`
}

type DeleteCommentRequest struct {
	Hostname string `json:"hostname"`
	ID       string `json:"id"`
}

// VoteRequest targets an app, or one of its comments when ID is required by the route.
type VoteRequest struct {
	Hostname string `json:"hostname"`
	ID       string `json:"id,omitempty"`
	Vote     string `json:"vote"`
}
