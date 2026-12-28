package main

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/agent"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

// displayAddress keeps paths and host:port shorthands, but never the
// credentials, query or fragment of a configured URL. It is for text only.
func displayAddress(raw string) string {
	raw, _, _ = strings.Cut(raw, "?")
	raw, _, _ = strings.Cut(raw, "#")
	if !strings.Contains(raw, "://") && !strings.HasPrefix(raw, "//") {
		return raw[strings.LastIndexByte(raw, '@')+1:]
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	u.User = nil
	return u.String()
}

// Agent and provider diagnostics can quote a configured URL or a credential.
// Keep the useful address, but withhold messages containing secret assignments.
var (
	diagnosticURL = regexp.MustCompile(`(?i)https?://[^\s"'<>]+`)
	secretField   = regexp.MustCompile(`(?i)\bbearer\s+|(?:token|password|secret|authorization|credential|direct_statement|api[_-]?key)["']?\s*[:=]`)
)

func diagnostic(text string) string {
	text = diagnosticURL.ReplaceAllStringFunc(text, displayAddress)
	if secretField.MatchString(text) {
		return "Check the agent configuration. Sensitive error details are hidden."
	}
	return text
}

// The agent's inspector listens on loopback. Only an HTTP(S) URL to that
// listener belongs in the browser, never a destination or statement.
func inspectorURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !utils.IsLoopbackHost(u.Hostname()) ||
		u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return ""
	}
	if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
		return ""
	}
	return u.String()
}

// Render only the public settings that are in use. The agent supplies
// separate presence flags for write-only credentials.
func tunnelSettings(t agent.AgentTunnelStatus) []string {
	var lines, options []string
	if t.ID != "" && t.ID != t.Label() {
		lines = append(lines, "Tunnel ID: "+t.ID)
	}
	if t.Address != "" {
		lines = append(lines, "Identity: "+t.Address)
	}
	if t.OverlayRequire {
		options = append(options, "overlay required")
	} else if t.Overlay {
		options = append(options, "overlay")
	}
	if t.Replica {
		options = append(options, "replica")
	}
	if t.InspectBodies {
		options = append(options, "inspection with request bodies")
	} else if t.Inspect {
		options = append(options, "inspection")
	}
	if t.DirectRelayedOnly {
		options = append(options, "Direct Connect via relays only")
	} else if t.Direct {
		options = append(options, "Direct Connect")
	}
	if len(options) != 0 {
		lines = append(lines, "Options: "+strings.Join(options, " · "))
	}
	for _, route := range t.HTTPRoutes {
		line := "Route: " + route.Prefix + " → " + displayAddress(route.Upstream)
		if len(route.Methods) != 0 {
			line += " · " + strings.Join(route.Methods, ", ")
		}
		if route.Amount != "" {
			line += " · costs " + route.Amount
		}
		lines = append(lines, line)
	}
	var payment []string
	if t.PayTo != "" {
		payment = append(payment, "to "+t.PayTo)
	}
	if t.Network != "" {
		payment = append(payment, "network "+t.Network)
	}
	if t.Asset != "" {
		payment = append(payment, "asset "+t.Asset)
	}
	if t.Testnet {
		payment = append(payment, "testnet")
	}
	for _, endpoint := range t.Endpoints {
		payment = append(payment, "endpoint "+displayAddress(endpoint))
	}
	// Other network options may contain credentials. Only show known
	// non-secret settings, in a stable order.
	for _, key := range []string{"nano_claims_file", "nano_require_binding"} {
		if value := t.Options[key]; value != "" {
			payment = append(payment, key+"="+value)
		}
	}
	if len(payment) != 0 {
		lines = append(lines, "Payments: "+strings.Join(payment, " · "))
	}
	if t.Provider != "" {
		lines = append(lines, signInDetails(t))
	}
	return lines
}

func signInDetails(t agent.AgentTunnelStatus) string {
	parts := []string{t.Provider}
	if allowed := t.Allowed(); len(allowed) != 0 {
		parts = append(parts, "allowed "+strings.Join(allowed, ", "))
	}
	if t.IdentityHeaders {
		parts = append(parts, "identity headers")
	}
	switch t.Provider {
	case appauth.ProviderOIDC:
		parts = append(parts, "issuer "+displayAddress(t.OIDCIssuerURL), "client ID "+t.OIDCClientID)
		if t.AuthOIDCClientSecretSet {
			parts = append(parts, "client secret set")
		}
	case appauth.ProviderSAML:
		if t.SAMLMetadataURL != "" {
			parts = append(parts, "metadata "+displayAddress(t.SAMLMetadataURL))
		}
		if t.SAMLMetadataFile != "" {
			parts = append(parts, "metadata file "+t.SAMLMetadataFile)
		}
		if t.SAMLEntityID != "" {
			parts = append(parts, "entity ID "+displayAddress(t.SAMLEntityID))
		}
		if t.SAMLSubjectAttribute != "" {
			parts = append(parts, "subject "+t.SAMLSubjectAttribute)
		}
	case appauth.ProviderEmail:
		parts = append(parts, "SMTP "+displayAddress(t.SMTPAddr), "sender "+t.SMTPFrom)
		if t.SMTPUsername != "" {
			parts = append(parts, "user "+t.SMTPUsername)
		}
		if t.AuthSMTPPasswordSet {
			parts = append(parts, "SMTP password set")
		}
	}
	if t.AuthProviderChecked && t.AuthProviderError == "" {
		parts = append(parts, "provider checked")
	}
	return "Sign-in: " + strings.Join(parts, " · ")
}
