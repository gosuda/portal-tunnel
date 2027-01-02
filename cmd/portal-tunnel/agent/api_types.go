package agent

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/gateway"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
	"github.com/gosuda/portal-tunnel/v2/types"
)

// Agent control-plane DTOs.

type AgentStatusResponse struct {
	ConfigPath    string              `json:"config_path,omitempty"`
	ControlAddr   string              `json:"control_addr"`
	WalletAddress string              `json:"wallet_address,omitempty"`
	Tunnels       []AgentTunnelStatus `json:"tunnels,omitempty"`
}

// AgentTunnelStatus reports a tunnel: its settings as the agent resolved them,
// without secrets, and its runtime state.
type AgentTunnelStatus struct {
	ID                string              `json:"id"`
	Name              string              `json:"name,omitempty"`
	Address           string              `json:"address,omitempty"`
	State             string              `json:"state"`
	TargetAddr        string              `json:"target_addr,omitempty"`
	Serve             string              `json:"serve,omitempty"`
	Inspect           bool                `json:"inspect,omitempty"`
	InspectBodies     bool                `json:"inspect_bodies,omitempty"`
	InspectorURL      string              `json:"inspector_url,omitempty"`
	LastError         string              `json:"last_error,omitempty"`
	Discovery         bool                `json:"discovery"`
	Overlay           bool                `json:"overlay"`
	OverlayRequire    bool                `json:"overlay_require,omitempty"`
	Direct            bool                `json:"direct,omitempty"`
	DirectRelayedOnly bool                `json:"direct_relayed_only,omitempty"`
	DirectDestination string              `json:"direct_destination,omitempty"`
	DirectStatement   string              `json:"direct_statement,omitempty"`
	Replica           bool                `json:"replica"`
	MaxActiveRelays   int                 `json:"max_active_relays,omitempty"`
	Metadata          types.LeaseMetadata `json:"metadata"`
	// The auth settings come without their secrets (see
	// appauth.Config.Public). The OIDC client secret and the
	// SMTP password are write-only: AuthOIDCClientSecretSet and
	// AuthSMTPPasswordSet say whether one is configured.
	tunnel.AuthConfig
	AuthOIDCClientSecretSet bool `json:"auth_oidc_client_secret_set,omitempty"`
	AuthSMTPPasswordSet     bool `json:"auth_smtp_password_set,omitempty"`
	// The provider fields report the startup check of the OIDC or SAML
	// identity provider, or of the SMTP server of email, of a running tunnel:
	// both are empty until the check finishes, and the error stays empty while
	// the provider is usable.
	AuthProviderChecked bool   `json:"auth_provider_checked,omitempty"`
	AuthProviderError   string `json:"auth_provider_error,omitempty"`
	gateway.X402Config
	X402FacilitatorTokenSet bool               `json:"x402_facilitator_token_set,omitempty"`
	HTTPRoutes              []tunnel.HTTPRoute `json:"http_routes,omitempty"`
	Relays                  []AgentRelayStatus `json:"relays,omitempty"`
}

// RelayDisconnected is the state of a relay that the tunnel's config names
// and that the running tunnel does not use, because it was disconnected. A
// connect request brings it back.
const RelayDisconnected sdk.RelayState = "disconnected"

type AgentRelayStatus struct {
	RelayURL         string           `json:"relay_url"`
	PublicURL        string           `json:"public_url,omitempty"`
	AliasURL         string           `json:"alias_url,omitempty"`
	TCPAddr          string           `json:"tcp_addr,omitempty"`
	Version          string           `json:"version,omitempty"`
	State            sdk.RelayState   `json:"state"`
	Failure          sdk.RelayFailure `json:"failure,omitempty"`
	CertificateError string           `json:"certificate_error,omitempty"`
	// Approval is pending or refused while the relay refuses this tunnel's
	// lease. Empty never means approved.
	Approval sdk.RelayApproval `json:"approval,omitempty"`
}

// Label is the name people know the tunnel by: its name, or its ID when it
// has none.
func (t AgentTunnelStatus) Label() string {
	if name := strings.TrimSpace(t.Name); name != "" {
		return t.Name
	}
	return t.ID
}

// TargetSummary says what the tunnel serves: the directory or file it serves,
// the address it forwards to, or how many HTTP routes it has.
func (t AgentTunnelStatus) TargetSummary() string {
	if t.Serve != "" {
		return t.Serve
	}
	if target := strings.TrimSpace(t.TargetAddr); target != "" {
		return target
	}
	if len(t.HTTPRoutes) == 0 {
		return "-"
	}
	paid := 0
	for _, route := range t.HTTPRoutes {
		if strings.TrimSpace(route.Amount) != "" {
			paid++
		}
	}
	if paid == 0 {
		return fmt.Sprintf("%d routes", len(t.HTTPRoutes))
	}
	return fmt.Sprintf("%d routes, %d paid", len(t.HTTPRoutes), paid)
}

// Mode says how the relay carries the tunnel, approval first: a relay that
// waits for or refused approval carries nothing whatever its state.
func (r AgentRelayStatus) Mode() string {
	switch {
	case r.Approval == sdk.RelayApprovalPending:
		return "waiting"
	case r.Approval == sdk.RelayApprovalRefused:
		return "refused"
	case r.State == sdk.RelayFailed:
		return "failed"
	case r.State == sdk.RelayReady && r.PublicURL == "" && r.CertificateError != "":
		return "legacy TLS"
	case r.State == sdk.RelayReady:
		return "direct"
	case r.State == sdk.RelayConnecting:
		return "connecting..."
	case r.State == RelayDisconnected:
		return "disconnected"
	default:
		return "-"
	}
}

// URL is the address people open to reach the tunnel through the relay: the
// friendly alias when the relay granted one, else the public URL, without
// credentials, query or fragment. It is empty unless that address is an http
// or https URL with a host, so a caller can hand it to a browser.
func (r AgentRelayStatus) URL() string {
	parsed, err := url.Parse(strings.TrimSpace(cmp.Or(r.AliasURL, r.PublicURL)))
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
	default:
		return ""
	}
	host := parsed.Hostname()
	if port := parsed.Port(); port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return (&url.URL{Scheme: strings.ToLower(parsed.Scheme), Host: host, Path: parsed.Path, RawPath: parsed.RawPath}).String()
}

// AgentTunnelRequest adds a tunnel. The auth and payment components are the
// ones the agent config stores, under the same keys.
type AgentTunnelRequest struct {
	ID                  string             `json:"id"`
	Name                string             `json:"name,omitempty"`
	TargetAddr          string             `json:"target_addr,omitempty"`
	Serve               string             `json:"serve,omitempty"`
	HTTPRoutes          []tunnel.HTTPRoute `json:"http_routes,omitempty"`
	StripRequestHeaders []string           `json:"strip_request_headers,omitempty"`
	Inspect             bool               `json:"inspect,omitempty"`
	InspectBodies       bool               `json:"inspect_bodies,omitempty"`
	RelayURLs           []string           `json:"relays,omitempty"`
	Discovery           *bool              `json:"discovery,omitempty"`
	Overlay             bool               `json:"overlay,omitempty"`
	OverlayRequire      bool               `json:"overlay_require,omitempty"`
	Direct              bool               `json:"direct,omitempty"`
	DirectRelayedOnly   bool               `json:"direct_relayed_only,omitempty"`
	Replica             bool               `json:"replica,omitempty"`
	MaxActiveRelays     int                `json:"max_active_relays,omitempty"`
	tunnel.AuthConfig
	gateway.X402Config
	X402FacilitatorToken string `json:"x402_facilitator_token,omitempty"`
}

type AgentRelayRequest struct {
	RelayURL string `json:"relay_url"`
}

// AgentTunnelUpdateRequest changes the fields it names; an omitted field, or one
// sent as null, stays as it is. Auth holds the auth and auth_* fields as sent,
// and they are decoded over the stored auth settings, so a setting added to
// appauth.Config can be updated without a field of its own here.
// An empty auth turns application sign-in off and clears the other auth
// settings. The OIDC client secret, SMTP password, and x402 facilitator token
// are write-only: an empty value clears one.
type AgentTunnelUpdateRequest struct {
	MaxActiveRelays      *int                       `json:"max_active_relays,omitempty"`
	Metadata             *AgentMetadataRequest      `json:"metadata,omitempty"`
	X402FacilitatorToken *string                    `json:"x402_facilitator_token,omitempty"`
	Auth                 map[string]json.RawMessage `json:"-"`
}

type agentTunnelUpdateFields AgentTunnelUpdateRequest

func (r *AgentTunnelUpdateRequest) UnmarshalJSON(data []byte) error {
	var named agentTunnelUpdateFields
	if err := json.Unmarshal(data, &named); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	auth, err := collectTunnelUpdateAuth(fields)
	if err != nil {
		return err
	}
	if len(auth) > 0 {
		named.Auth = auth
	}
	*r = AgentTunnelUpdateRequest(named)
	return nil
}

func collectTunnelUpdateAuth(fields map[string]json.RawMessage) (map[string]json.RawMessage, error) {
	auth := make(map[string]json.RawMessage)
	for key, value := range fields {
		key = strings.ToLower(key)
		if key != "auth" && !strings.HasPrefix(key, "auth_") {
			continue
		}
		if _, ok := auth[key]; ok {
			return nil, fmt.Errorf("auth field %q is sent more than once", key)
		}
		auth[key] = value
	}
	maps.DeleteFunc(auth, func(_ string, value json.RawMessage) bool { return bytes.Equal(value, []byte("null")) })
	return auth, nil
}

func (r AgentTunnelUpdateRequest) MarshalJSON() ([]byte, error) {
	data, err := json.Marshal(agentTunnelUpdateFields(r))
	if err != nil || len(r.Auth) == 0 {
		return data, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	maps.Copy(fields, r.Auth)
	return json.Marshal(fields)
}

func (r AgentTunnelUpdateRequest) Empty() bool {
	return r.MaxActiveRelays == nil && (r.Metadata == nil || r.Metadata.Empty()) && r.X402FacilitatorToken == nil && len(r.Auth) == 0
}

func (r AgentTunnelUpdateRequest) applyAuth(auth *appauth.Config) error {
	if len(r.Auth) == 0 {
		return nil
	}
	if raw, ok := r.Auth["auth"]; ok {
		var provider string
		if err := json.Unmarshal(raw, &provider); err == nil && strings.TrimSpace(provider) == "" {
			if len(r.Auth) > 1 {
				return errAuthEmptyWhichTurnsSignOff
			}
			*auth = appauth.Config{}
			return nil
		}
	}
	data, err := json.Marshal(r.Auth)
	if err != nil {
		return err
	}
	next := *auth
	next.Allow, next.EmailList = slices.Clone(next.Allow), slices.Clone(next.EmailList)
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&next); err != nil {
		return err
	}
	*auth = next
	return nil
}

func AuthChanges(stored, desired appauth.Config) map[string]json.RawMessage {
	fields := func(auth appauth.Config) map[string]json.RawMessage {
		data, _ := json.Marshal(auth.Public())
		var out map[string]json.RawMessage
		_ = json.Unmarshal(data, &out)
		return out
	}

	from, to := fields(stored), fields(desired)
	changes := changedAuthFields(from, to)
	maps.Copy(changes, clearedAuthFields(from, to))
	if len(changes) == 0 {
		return nil
	}
	return changes
}

// AgentAuthSecretDraft carries write-only provider secrets from a frontend.
// An empty secret means keep the stored one unless the matching clear flag
// is set or the provider changes away from its owner.
type AgentAuthSecretDraft struct {
	OIDCClientSecret      string
	ClearOIDCClientSecret bool
	SMTPPassword          string
	ClearSMTPPassword     bool
}

func (d AgentAuthSecretDraft) Changes(provider string, stored AgentTunnelStatus) map[string]json.RawMessage {
	var changes map[string]json.RawMessage
	put := func(key, secret string) {
		if changes == nil {
			changes = make(map[string]json.RawMessage)
		}
		changes[key], _ = json.Marshal(secret)
	}
	if secret := strings.TrimSpace(d.OIDCClientSecret); provider == appauth.ProviderOIDC && secret != "" {
		put("auth_oidc_client_secret", secret)
	} else if stored.AuthOIDCClientSecretSet && (provider != appauth.ProviderOIDC || d.ClearOIDCClientSecret) {
		put("auth_oidc_client_secret", "")
	}
	if secret := strings.TrimSpace(d.SMTPPassword); provider == appauth.ProviderEmail && secret != "" {
		put("auth_smtp_password", secret)
	} else if stored.AuthSMTPPasswordSet && (provider != appauth.ProviderEmail || d.ClearSMTPPassword) {
		put("auth_smtp_password", "")
	}
	return changes
}

func changedAuthFields(from, to map[string]json.RawMessage) map[string]json.RawMessage {
	changes := make(map[string]json.RawMessage)
	for key, value := range to {
		if !bytes.Equal(from[key], value) {
			changes[key] = value
		}
	}
	return changes
}

func clearedAuthFields(from, to map[string]json.RawMessage) map[string]json.RawMessage {
	changes := make(map[string]json.RawMessage)
	for key, value := range from {
		if _, ok := to[key]; ok {
			continue
		}
		var storedValue any
		_ = json.Unmarshal(value, &storedValue)
		switch storedValue.(type) {
		case string:
			changes[key] = json.RawMessage(`""`)
		case float64:
			changes[key] = json.RawMessage(`0`)
		case bool:
			changes[key] = json.RawMessage(`false`)
		case []any:
			changes[key] = json.RawMessage(`[]`)
		}
	}
	return changes
}

type AgentMetadataRequest struct {
	Description *string   `json:"description,omitempty"`
	Owner       *string   `json:"owner,omitempty"`
	Thumbnail   *string   `json:"thumbnail,omitempty"`
	Tags        *[]string `json:"tags,omitempty"`
	Hide        *bool     `json:"hide,omitempty"`
}

func (r AgentMetadataRequest) Empty() bool {
	return r.Description == nil &&
		r.Owner == nil &&
		r.Thumbnail == nil &&
		r.Tags == nil &&
		r.Hide == nil
}
