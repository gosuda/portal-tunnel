package tunnel

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/gateway"
	"github.com/gosuda/portal-tunnel/v2/portal/discovery"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
)

func TestParseHTTPRoute(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  HTTPRoute
	}{
		{input: "/api=3000", want: HTTPRoute{Prefix: "/api", Upstream: "3000"}},
		{input: " /api/ = http://localhost:3000/base?q=1 ", want: HTTPRoute{Prefix: "/api", Upstream: "http://localhost:3000/base?q=1"}},
		{input: "/paid=3000 0.01", want: HTTPRoute{Prefix: "/paid", Upstream: "3000", Amount: "0.01"}},
		{input: "/paid=3000 post,GET,POST:0.01", want: HTTPRoute{Prefix: "/paid", Upstream: "3000", Amount: "0.01", Methods: []string{"GET", "POST"}}},
	} {
		t.Run(tc.input, func(t *testing.T) {
			got, err := ParseHTTPRoute(tc.input)
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ParseHTTPRoute() = %+v, %v; want %+v", got, err, tc.want)
			}
		})
	}
	for _, input := range []string{"", "/api", "=3000", "api=3000", "/api=", "/api=3000 GET:", "/api=3000 :0.01", "/api=3000 GET,:0.01", "/api=3000 0.01 extra"} {
		t.Run("invalid "+input, func(t *testing.T) {
			if _, err := ParseHTTPRoute(input); err == nil {
				t.Fatal("ParseHTTPRoute() accepted invalid syntax")
			}
		})
	}
}

func TestInspectorRequiresLocalHTTPHandling(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config Config
		valid  bool
	}{
		{"http target", Config{TargetAddr: "3000", Inspect: true}, true},
		{"http routes", Config{HTTPRoutes: []HTTPRoute{{Prefix: "/hooks", Upstream: "3000"}}, Inspect: true}, true},
		{"explicit bodies", Config{TargetAddr: "3000", Inspect: true, InspectBodies: true}, true},
		{"bodies without inspector", Config{TargetAddr: "3000", InspectBodies: true}, false},
		{"raw tcp", Config{Protocol: ProtocolTCP, TargetAddr: "3000", Inspect: true}, false},
		{"raw udp", Config{Protocol: ProtocolUDP, TargetAddr: "3000", Inspect: true}, false},
		{"relay cache", Config{Serve: ".", Inspect: true, Cache: &CacheConfig{}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.config.Resolve()
			if (err == nil) != tc.valid {
				t.Fatalf("Resolve() error = %v; valid = %t", err, tc.valid)
			}
		})
	}
}

func TestConfigResolveRejectsBlankPaymentMethods(t *testing.T) {
	for _, methods := range [][]string{{""}, {" "}, {"GET", " "}} {
		cfg := Config{HTTPRoutes: []HTTPRoute{{
			Prefix: "/paid", Upstream: "127.0.0.1:3000", Amount: "0.01", Methods: methods,
		}}}
		cfg.PayTo = "recipient"
		if _, err := cfg.Resolve(); err == nil || !strings.Contains(err.Error(), "payment method is required") {
			t.Errorf("methods %q: Resolve() error = %v, want a blank-method error", methods, err)
		}
	}
}

func TestUnresolvedConfigDoesNotPanic(t *testing.T) {
	cfg := Config{Serve: "site", Cache: &CacheConfig{}}
	if err := cfg.validate(); err != nil {
		t.Fatalf("validate() = %v", err)
	}
	_ = buildExposureOptions(cfg)
}

func TestRawProtocolsRejectPaymentSettings(t *testing.T) {
	for _, protocol := range []string{ProtocolTCP, ProtocolUDP} {
		for _, payment := range []gateway.X402Config{
			{Testnet: true}, {Network: "nano:mainnet"}, {Asset: "USDC"}, {PayTo: "recipient"},
			{Endpoints: []string{"https://rpc.example"}}, {FacilitatorToken: "token"},
			{Options: map[string]string{"nano_require_binding": "true"}},
		} {
			cfg := Config{Protocol: protocol, TargetAddr: "3000", X402Config: payment}
			if _, err := cfg.Resolve(); err == nil || !strings.Contains(err.Error(), "HTTP settings") {
				t.Errorf("%s with %+v: %v", protocol, payment, err)
			}
		}
	}
}

func TestConfigResolveModes(t *testing.T) {
	const wallet = "0x0000000000000000000000000000000000000001"
	routes := []HTTPRoute{{Prefix: "/", Upstream: "http://localhost:3000"}}
	for _, tc := range []struct {
		name  string
		edit  func(*Config)
		valid bool
	}{
		{name: "target", edit: func(c *Config) { c.TargetAddr = "localhost:3000" }, valid: true},
		{name: "explicit http protocol", edit: func(c *Config) { c.Protocol, c.TargetAddr = " HTTP ", "localhost:3000" }, valid: true},
		{name: "unknown protocol", edit: func(c *Config) { c.Protocol, c.TargetAddr = "quic", "localhost:3000" }},
		{name: "target host without port", edit: func(c *Config) { c.TargetAddr = "abc" }, valid: true},
		{name: "target port 65535", edit: func(c *Config) { c.TargetAddr = "localhost:65535" }, valid: true},
		{name: "target port above 65535", edit: func(c *Config) { c.TargetAddr = "localhost:65536" }},
		{name: "bare port above 65535", edit: func(c *Config) { c.TargetAddr = "65536" }},
		{name: "HTTP target with a path", edit: func(c *Config) { c.TargetAddr = "http://localhost:3000/api" }, valid: true},
		{name: "raw TCP", edit: func(c *Config) { c.Protocol, c.TargetAddr = ProtocolTCP, "localhost:25565" }, valid: true},
		{name: "raw UDP", edit: func(c *Config) { c.Protocol, c.TargetAddr = ProtocolUDP, "localhost:19132" }, valid: true},
		{name: "raw UDP rejects overlay_require", edit: func(c *Config) { c.Protocol, c.TargetAddr, c.OverlayRequire = ProtocolUDP, "19132", true }},
		{name: "raw TCP cannot forward a URL path", edit: func(c *Config) {
			c.Protocol, c.TargetAddr = ProtocolTCP, "https://localhost:8443/api"
		}},
		{name: "raw UDP cannot forward a URL query", edit: func(c *Config) {
			c.Protocol, c.TargetAddr = ProtocolUDP, "http://localhost:3000?tenant=a"
		}},
		{name: "HTTP target with a base path and query", edit: func(c *Config) {
			c.TargetAddr, c.Inspect = "http://localhost:3000/api?tenant=a", true
		}, valid: true},
		{name: "HTTP target port above 65535", edit: func(c *Config) {
			c.TargetAddr = "http://localhost:65536/api"
		}},
		{name: "name of 63 characters", edit: func(c *Config) { c.TargetAddr, c.Name = "localhost:3000", strings.Repeat("a", 63) }, valid: true},
		{name: "name over 63 characters", edit: func(c *Config) { c.TargetAddr, c.Name = "localhost:3000", strings.Repeat("a", 64) }},
		{name: "missing source", edit: func(c *Config) {}},
		{name: "static", edit: func(c *Config) { c.Serve = "./dist" }, valid: true},
		{name: "static and target", edit: func(c *Config) { c.Serve, c.TargetAddr = "./dist", "localhost:3000" }},
		{name: "static and routes", edit: func(c *Config) { c.Serve, c.HTTPRoutes = "./dist", routes }},
		{name: "static and tcp", edit: func(c *Config) { c.Protocol, c.Serve = ProtocolTCP, "./dist" }},
		{name: "static and udp", edit: func(c *Config) { c.Protocol, c.Serve = ProtocolUDP, "./dist" }},
		{name: "routes", edit: func(c *Config) { c.HTTPRoutes = routes }, valid: true},
		{name: "routes and tcp", edit: func(c *Config) { c.Protocol, c.HTTPRoutes = ProtocolTCP, routes }},
		{name: "routes and udp", edit: func(c *Config) { c.Protocol, c.HTTPRoutes = ProtocolUDP, routes }},
		{name: "paid route", edit: func(c *Config) {
			c.PayTo, c.HTTPRoutes = "recipient", []HTTPRoute{{Prefix: "/paid", Upstream: "http://localhost:4000", Methods: []string{"GET"}, Amount: "1"}}
		}, valid: true},
		{name: "payment without recipient", edit: func(c *Config) {
			c.HTTPRoutes = []HTTPRoute{{Prefix: "/paid", Upstream: "http://localhost:4000", Amount: "1"}}
		}},
		{name: "cache static", edit: func(c *Config) { c.Serve, c.Cache = "./dist", &CacheConfig{} }, valid: true},
		{name: "cache target", edit: func(c *Config) { c.TargetAddr, c.Cache = "localhost:3000", &CacheConfig{} }},
		{name: "strip request headers", edit: func(c *Config) { c.HTTPRoutes, c.StripRequestHeaders = routes, []string{"X-Tenant-User"} }, valid: true},
		{name: "strip Host", edit: func(c *Config) { c.TargetAddr, c.StripRequestHeaders = "3000", []string{"Host"} }},
		{name: "strip trusted scheme", edit: func(c *Config) { c.TargetAddr, c.StripRequestHeaders = "3000", []string{"X-Forwarded-Proto"} }},
		{name: "strip identity headers", edit: func(c *Config) {
			c.TargetAddr, c.Provider, c.StripRequestHeaders = "3000", "siwe", []string{"X-Portal-User", "X-Portal-Auth"}
		}, valid: true},
		{name: "strip invalid header syntax", edit: func(c *Config) { c.TargetAddr, c.StripRequestHeaders = "3000", []string{"X Tenant"} }},
		{name: "negative max active relays", edit: func(c *Config) { c.TargetAddr, c.MaxActiveRelays = "3000", -1 }},
		{name: "strip request headers on static", edit: func(c *Config) { c.Serve, c.StripRequestHeaders = "./dist", []string{"X-Tenant-User"} }},
		{name: "strip request headers without upstream", edit: func(c *Config) { c.Provider, c.StripRequestHeaders = "siwe", []string{"X-Tenant-User"} }},
		{name: "siwe", edit: func(c *Config) { c.TargetAddr, c.Provider = "localhost:3000", "siwe" }, valid: true},
		{name: "credential", edit: func(c *Config) { c.TargetAddr, c.Provider = "localhost:3000", "credential" }, valid: true},
		{name: "unknown provider", edit: func(c *Config) { c.TargetAddr, c.Provider = "localhost:3000", "unknown" }},
		{name: "credential allowlist", edit: func(c *Config) {
			c.TargetAddr, c.Provider, c.Allow = "localhost:3000", "credential", []string{"alice"}
		}, valid: true},
		{name: "credential invalid allowlist", edit: func(c *Config) {
			c.TargetAddr, c.Provider, c.Allow = "localhost:3000", "credential", []string{""}
		}},
		{name: "siwe invalid allowlist", edit: func(c *Config) {
			c.TargetAddr, c.Provider, c.Allow = "localhost:3000", "siwe", []string{"alice"}
		}},
		{name: "static siwe", edit: func(c *Config) { c.Serve, c.Provider, c.Allow = "./dist", "siwe", []string{wallet} }, valid: true},
		{name: "allowlist without provider", edit: func(c *Config) { c.TargetAddr, c.Allow = "localhost:3000", []string{wallet} }},
		{name: "headers without provider", edit: func(c *Config) { c.TargetAddr, c.IdentityHeaders = "localhost:3000", true }},
		{name: "auth and tcp", edit: func(c *Config) { c.Protocol, c.TargetAddr, c.Provider = ProtocolTCP, "localhost:3000", "siwe" }},
		{name: "auth and udp", edit: func(c *Config) { c.Protocol, c.TargetAddr, c.Provider = ProtocolUDP, "localhost:3000", "siwe" }},
		{name: "oidc", edit: func(c *Config) {
			c.TargetAddr, c.Provider, c.Allow = "localhost:3000", "oidc", []string{"alice@example.com"}
			c.OIDCIssuerURL, c.OIDCClientID = "https://accounts.google.com", "client-123"
		}, valid: true},
		{name: "oidc without issuer", edit: func(c *Config) {
			c.TargetAddr, c.Provider, c.Allow, c.OIDCClientID = "localhost:3000", "oidc", []string{"alice@example.com"}, "client-123"
		}},
		{name: "saml", edit: func(c *Config) {
			c.TargetAddr, c.Provider, c.Allow = "localhost:3000", "saml", []string{"@example.com"}
			c.SAMLMetadataURL = "https://idp.example/metadata"
		}, valid: true},
		{name: "saml with both metadata sources", edit: func(c *Config) {
			c.TargetAddr, c.Provider, c.Allow = "localhost:3000", "saml", []string{"@example.com"}
			c.SAMLMetadataURL, c.SAMLMetadataFile = "https://idp.example/metadata", "/idp.xml"
		}},
		{name: "oidc settings under siwe", edit: func(c *Config) {
			c.TargetAddr, c.Provider, c.OIDCIssuerURL = "localhost:3000", "siwe", "https://accounts.google.com"
		}},
		{name: "saml settings under oidc", edit: func(c *Config) {
			c.TargetAddr, c.Provider, c.Allow = "localhost:3000", "oidc", []string{"alice@example.com"}
			c.OIDCIssuerURL, c.OIDCClientID, c.SAMLEntityID = "https://accounts.google.com", "client-123", "urn:portal"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg Config
			tc.edit(&cfg)
			if _, err := cfg.Resolve(); (err == nil) != tc.valid {
				t.Fatalf("Resolve() = %v, want valid=%v", err, tc.valid)
			}
		})
	}
}

func TestReplicaConfigResolvesHTTPAndRejectsUnsupportedModes(t *testing.T) {
	cfg := Config{Replica: true, TargetAddr: "localhost:3000"}
	resolved, err := cfg.Resolve()
	if err != nil || resolved.Protocol != ProtocolHTTP || !resolved.Replica {
		t.Fatalf("replica did not resolve to HTTP: %+v, %v", resolved, err)
	}
	for _, invalid := range []Config{
		{Replica: true, TargetAddr: "localhost:3000", Overlay: true},
		{Protocol: ProtocolTCP, Replica: true, TargetAddr: "localhost:3000"},
		{Protocol: ProtocolUDP, Replica: true, TargetAddr: "localhost:3000"},
		{Replica: true, Serve: ".", Cache: &CacheConfig{}},
	} {
		if _, err := invalid.Resolve(); err == nil {
			t.Fatalf("unsupported replica mode accepted: %+v", invalid)
		}
	}
}

func TestReplicaAuthCompatibility(t *testing.T) {
	for _, auth := range []appauth.Config{
		{Provider: appauth.ProviderSIWE},
		{Provider: appauth.ProviderCredential},
		{Provider: appauth.ProviderOIDC, Allow: []string{"alice@example.com"}, OIDCConfig: appauth.OIDCConfig{OIDCIssuerURL: "https://idp.example", OIDCClientID: "client"}},
		{Provider: appauth.ProviderSAML, Allow: []string{"alice@example.com"}, SAMLConfig: appauth.SAMLConfig{SAMLMetadataURL: "https://idp.example/metadata"}},
		{Provider: appauth.ProviderEmail, EmailList: []string{"alice@example.com"}, EmailConfig: appauth.EmailConfig{SMTPAddr: "smtp.example.com:465", SMTPFrom: "signin@example.com"}},
	} {
		t.Run(auth.Provider, func(t *testing.T) {
			cfg := Config{TargetAddr: "localhost:3000", AuthConfig: auth}
			if _, err := cfg.Resolve(); err != nil {
				t.Fatalf("exclusive auth config rejected: %v", err)
			}
			cfg.Replica = true
			_, err := cfg.Resolve()
			reject := auth.Provider == appauth.ProviderEmail || auth.Provider == appauth.ProviderSAML
			if reject {
				if !errors.Is(err, errReplicaApplicationAuth) {
					t.Fatalf("replica %s config: got %v, want %v", auth.Provider, err, errReplicaApplicationAuth)
				}
			} else if err != nil {
				t.Fatalf("replica %s config: unexpected error: %v", auth.Provider, err)
			}
		})
	}
}

func TestReplicaRejectsPaidNanoRoutes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		network string
		replica bool
		amount  string
		reject  bool
	}{
		{name: "Nano replica", network: "nano:mainnet", replica: true, amount: "0.01", reject: true},
		{name: "normalized Nano replica", network: " NANO:MAINNET ", replica: true, amount: "0.01", reject: true},
		{name: "exclusive Nano", network: "nano:mainnet", amount: "0.01"},
		{name: "unpaid replica", network: "nano:mainnet", replica: true},
		{name: "Sui replica", network: "sui:mainnet", replica: true, amount: "0.01"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{
				Replica:    tc.replica,
				HTTPRoutes: []HTTPRoute{{Prefix: "/", Upstream: "localhost:3000", Amount: tc.amount}},
				X402Config: gateway.X402Config{Network: tc.network, PayTo: "recipient"},
			}
			_, err := cfg.Resolve()
			if tc.reject {
				if !errors.Is(err, errReplicaNanoPayments) {
					t.Fatalf("got %v, want incompatible-Nano error", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestConfigResolveDefaults(t *testing.T) {
	off, on := false, true
	for _, tc := range []struct {
		name               string
		cfg                Config
		discovery, banMITM bool
		maxActive          int
	}{
		{name: "omitted", cfg: Config{TargetAddr: "localhost:3000"}, discovery: true, maxActive: discovery.DefaultMaxActiveRelays},
		{name: "explicit", cfg: Config{TargetAddr: "localhost:3000", Discovery: &off, BanMITM: &on, MaxActiveRelays: 5}, banMITM: true, maxActive: 5},
		{name: "explicit default values", cfg: Config{TargetAddr: "localhost:3000", Discovery: &on, BanMITM: &off}, discovery: true, maxActive: discovery.DefaultMaxActiveRelays},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolved, err := tc.cfg.Resolve()
			if err != nil {
				t.Fatal(err)
			}
			if got := resolved; got.Protocol != ProtocolHTTP || *got.Discovery != tc.discovery || *got.BanMITM != tc.banMITM || got.MaxActiveRelays != tc.maxActive {
				t.Fatalf("relays = %+v, want protocol=http discovery=%v ban_mitm=%v max_active=%d", got, tc.discovery, tc.banMITM, tc.maxActive)
			}
		})
	}
}

func TestConfigResolveOIDC(t *testing.T) {
	t.Setenv("CSPR_CLOUD_API_KEY", "")
	cfg := Config{TargetAddr: " localhost:3000 "}
	cfg.Provider, cfg.Allow = " OIDC ", []string{"Bob@Example.com", "bob@example.com"}
	cfg.OIDCIssuerURL, cfg.OIDCClientID, cfg.OIDCClientSecret = " https://accounts.google.com ", " client-123 ", " secret "
	resolved, err := cfg.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	want := appauth.Config{
		Provider:   appauth.ProviderOIDC,
		Allow:      []string{"bob@example.com"},
		OIDCConfig: appauth.OIDCConfig{OIDCIssuerURL: "https://accounts.google.com", OIDCClientID: "client-123", OIDCClientSecret: "secret"},
	}
	if resolved.TargetAddr != "localhost:3000" || !reflect.DeepEqual(resolved.AuthConfig, want) {
		t.Fatalf("target = %q, auth = %+v", resolved.TargetAddr, resolved.AuthConfig)
	}
	fresh := Config{TargetAddr: " localhost:3000 "}
	fresh.Provider, fresh.Allow = " OIDC ", []string{"Bob@Example.com", "bob@example.com"}
	fresh.OIDCIssuerURL, fresh.OIDCClientID, fresh.OIDCClientSecret = " https://accounts.google.com ", " client-123 ", " secret "
	if !reflect.DeepEqual(cfg, fresh) {
		t.Fatalf("Resolve changed the config it resolved: %+v", cfg)
	}
}

func TestConfigResolveSAML(t *testing.T) {
	t.Setenv("CSPR_CLOUD_API_KEY", "")
	cfg := Config{TargetAddr: "localhost:3000"}
	cfg.Provider, cfg.Allow, cfg.IdentityHeaders = "saml", []string{"@example.com", "sub:G-7f3a"}, true
	cfg.SAMLMetadataURL, cfg.SAMLSubjectAttribute = " https://idp.example/metadata ", " email "
	resolved, err := cfg.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	want := appauth.Config{
		Provider:        appauth.ProviderSAML,
		Allow:           []string{"@example.com", "sub:G-7f3a"},
		IdentityHeaders: true,
		SAMLConfig:      appauth.SAMLConfig{SAMLMetadataURL: "https://idp.example/metadata", SAMLSubjectAttribute: "email"},
	}
	if !reflect.DeepEqual(resolved.AuthConfig, want) {
		t.Fatalf("auth = %+v", resolved.AuthConfig)
	}
	fresh := Config{TargetAddr: "localhost:3000"}
	fresh.Provider, fresh.Allow, fresh.IdentityHeaders = "saml", []string{"@example.com", "sub:G-7f3a"}, true
	fresh.SAMLMetadataURL, fresh.SAMLSubjectAttribute = " https://idp.example/metadata ", " email "
	if !reflect.DeepEqual(cfg, fresh) {
		t.Fatalf("Resolve changed the config it resolved: %+v", cfg)
	}
}

func TestConfigResolveX402(t *testing.T) {
	t.Setenv("CSPR_CLOUD_API_KEY", "")
	cfg := Config{HTTPRoutes: []HTTPRoute{{Prefix: " /paid ", Upstream: "127.0.0.1:3001", Methods: []string{"get", "GET", " post "}, Amount: " 0.01 "}}}
	cfg.PayTo, cfg.Network, cfg.Endpoints = " 0x1234 ", " SUI:TESTNET ", []string{" https://rpc.example ", ""}
	cfg.FacilitatorToken = " token "
	resolved, err := cfg.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	wantRoutes := []HTTPRoute{{Prefix: "/paid", Upstream: "127.0.0.1:3001", Methods: []string{"GET", "POST"}, Amount: "0.01"}}
	wantPayment := gateway.X402Config{PayTo: "0x1234", Network: "sui:testnet", Endpoints: []string{"https://rpc.example"}, FacilitatorToken: "token"}
	if !reflect.DeepEqual(resolved.HTTPRoutes, wantRoutes) || !reflect.DeepEqual(resolved.X402Config, wantPayment) || !resolved.IsZero() {
		t.Fatalf("routes = %+v, payment = %+v, auth = %+v", resolved.HTTPRoutes, resolved.X402Config, resolved.AuthConfig)
	}
	fresh := Config{HTTPRoutes: []HTTPRoute{{Prefix: " /paid ", Upstream: "127.0.0.1:3001", Methods: []string{"get", "GET", " post "}, Amount: " 0.01 "}}}
	fresh.PayTo, fresh.Network, fresh.Endpoints = " 0x1234 ", " SUI:TESTNET ", []string{" https://rpc.example ", ""}
	fresh.FacilitatorToken = " token "
	if !reflect.DeepEqual(cfg, fresh) {
		t.Fatalf("Resolve changed the config it resolved: %+v", cfg)
	}
}

func TestConfigResolveDoesNotReadEnvironment(t *testing.T) {
	t.Setenv("CSPR_CLOUD_API_KEY", " env-token ")
	cfg := Config{HTTPRoutes: []HTTPRoute{{Prefix: "/", Upstream: "127.0.0.1:3001"}}}
	resolved, err := cfg.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if got := resolved.FacilitatorToken; got != "" {
		t.Fatalf("token = %q, want empty explicit input", got)
	}
	cfg.FacilitatorToken = "config-token"
	if resolved, _ = cfg.Resolve(); resolved.FacilitatorToken != "config-token" {
		t.Fatalf("token = %q, want the config one", resolved.FacilitatorToken)
	}
}

func TestConfigNormalizeKeepsProofAndPaths(t *testing.T) {
	cfg := Config{IdentityPath: "relative/identity.json"}
	cfg.IdentityProof = " proof-with-spaces-kept "
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	if cfg.IdentityPath != "relative/identity.json" || cfg.IdentityProof != " proof-with-spaces-kept " {
		t.Fatalf("normalized = %+v", cfg)
	}
}

func TestLocalTLSCertificateConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name      string
		config    Config
		wantError bool
	}{
		{"paired", Config{TargetAddr: "3000", TLSCert: " cert.pem ", TLSKey: " key.pem "}, false},
		{"certificate only", Config{TargetAddr: "3000", TLSCert: "cert.pem"}, true},
		{"key only", Config{TargetAddr: "3000", TLSKey: "key.pem"}, true},
		{"raw TCP", Config{Protocol: ProtocolTCP, TargetAddr: "3000", TLSCert: "cert.pem", TLSKey: "key.pem"}, true},
		{"relay cache", Config{Serve: "site", TLSCert: "cert.pem", TLSKey: "key.pem", Cache: &CacheConfig{}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolved, err := tc.config.Resolve()
			if (err != nil) != tc.wantError {
				t.Fatalf("Resolve() error = %v, want error %v", err, tc.wantError)
			}
			if !tc.wantError && (resolved.TLSCert != tc.config.TLSCert || resolved.TLSKey != tc.config.TLSKey) {
				t.Fatalf("certificate paths = %q, %q", resolved.TLSCert, resolved.TLSKey)
			}
		})
	}
}

func TestLocalTLSPathsAreNotNormalizedAway(t *testing.T) {
	cfg := Config{TargetAddr: "3000", TLSCert: " ", TLSKey: " "}
	resolved, err := cfg.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if resolved.TLSCert != " " || resolved.TLSKey != " " {
		t.Fatal("configured local TLS file paths were silently removed")
	}
}

func TestAutomaticTLSConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name      string
		config    Config
		wantDir   string
		wantError bool
	}{
		{"identity default", Config{TargetAddr: "3000", IdentityPath: "identity.json", TLSAuto: true}, "identity.json.tls", false},
		{"explicit", Config{TargetAddr: "3000", IdentityJSON: "{}", TLSAuto: true, TLSStateDir: " certs ", TLSRequireLocal: true}, " certs ", false},
		{"memory identity requires directory", Config{TargetAddr: "3000", IdentityJSON: "{}", IdentityPath: "unused.json", TLSAuto: true}, "", true},
		{"missing identity and directory", Config{TargetAddr: "3000", TLSAuto: true}, "", true},
		{"directory does not enable automatic", Config{TargetAddr: "3000", TLSStateDir: "certs"}, "", true},
		{"policy needs a mode", Config{TargetAddr: "3000", TLSRequireLocal: true}, "", true},
		{"manual policy", Config{TargetAddr: "3000", TLSCert: "cert.pem", TLSKey: "key.pem", TLSRequireLocal: true}, "", false},
		{"manual automatic conflict", Config{TargetAddr: "3000", TLSAuto: true, TLSStateDir: "certs", TLSCert: "cert.pem", TLSKey: "key.pem"}, "", true},
		{"raw TCP", Config{Protocol: ProtocolTCP, TargetAddr: "3000", TLSAuto: true, TLSStateDir: "certs"}, "", true},
		{"cache", Config{Serve: "site", TLSAuto: true, TLSStateDir: "certs", Cache: &CacheConfig{}}, "certs", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolved, err := tc.config.Resolve()
			if (err != nil) != tc.wantError {
				t.Fatalf("Resolve() = %v, want error %v", err, tc.wantError)
			}
			if !tc.wantError && resolved.TLSStateDir != tc.wantDir {
				t.Fatalf("state directory = %q, want %q", resolved.TLSStateDir, tc.wantDir)
			}
			if resolved.TLSRequireLocal != tc.config.TLSRequireLocal {
				t.Fatal("require-local policy was lost")
			}
		})
	}
}

func TestCertificateMonitoringConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name      string
		config    Config
		wantError bool
	}{
		{"disabled by default", Config{TargetAddr: "3000"}, false},
		{"keyless", Config{TargetAddr: "3000", TLSMonitorStateDir: "evidence"}, false},
		{"manual", Config{TargetAddr: "3000", TLSCert: "cert.pem", TLSKey: "key.pem", TLSMonitorStateDir: "evidence"}, false},
		{"automatic", Config{TargetAddr: "3000", TLSAuto: true, TLSStateDir: "certs", TLSMonitorStateDir: "evidence"}, false},
		{"explicit baseline and resolver", Config{TargetAddr: "3000", TLSMonitorStateDir: " evidence ", TLSMonitorBaseline: " baseline.json ", TLSMonitorDNSResolver: "[2606:4700:4700::1111]:53"}, false},
		{"baseline alone", Config{TargetAddr: "3000", TLSMonitorBaseline: "baseline.json"}, true},
		{"resolver alone", Config{TargetAddr: "3000", TLSMonitorDNSResolver: "9.9.9.9:53"}, true},
		{"invalid resolver", Config{TargetAddr: "3000", TLSMonitorStateDir: "evidence", TLSMonitorDNSResolver: "resolver.example:53"}, true},
		{"raw TCP", Config{Protocol: ProtocolTCP, TargetAddr: "3000", TLSMonitorStateDir: "evidence"}, true},
		{"relay cache", Config{Serve: "site", TLSMonitorStateDir: "evidence", Cache: &CacheConfig{}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolved, err := tc.config.Resolve()
			if (err != nil) != tc.wantError {
				t.Fatalf("Resolve() error = %v, want error %v", err, tc.wantError)
			}
			if tc.wantError {
				return
			}
			monitor := resolved.certificateMonitor()
			if tc.config.TLSMonitorStateDir == "" {
				if monitor != nil {
					t.Fatal("monitoring enabled without an explicit request")
				}
				return
			}
			if monitor == nil || monitor.StateDir != tc.config.TLSMonitorStateDir || monitor.BaselineFile != tc.config.TLSMonitorBaseline || monitor.DNSResolver != tc.config.TLSMonitorDNSResolver {
				t.Fatalf("monitoring configuration was changed: %+v", monitor)
			}
			if resolved.TLSAuto != tc.config.TLSAuto || resolved.TLSRequireLocal != tc.config.TLSRequireLocal {
				t.Fatal("monitoring changed certificate provisioning policy")
			}
		})
	}
}
