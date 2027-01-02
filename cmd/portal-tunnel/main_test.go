package main

import (
	"bytes"
	"errors"
	"testing"

	"github.com/gosuda/portal-tunnel/v2/cmd/internal/cli"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
)

func httpConfig(t *testing.T, args ...string) (tunnel.Config, error) {
	t.Helper()
	cfg, _, err := parseHTTPCommand(args, nil)
	if err != nil {
		return tunnel.Config{}, err
	}
	return cfg.Resolve()
}

func rawConfig(t *testing.T, protocol string, args ...string) (tunnel.Config, error) {
	t.Helper()
	cfg, _, err := parseRawTunnelCommand(protocol, args, nil)
	if err != nil {
		return tunnel.Config{}, err
	}
	return cfg.Resolve()
}

func TestExposeCommandIsHardRemoved(t *testing.T) {
	for _, args := range [][]string{{"expose", "3000"}, {"expose", "--help"}, {"expose", "--tcp", "25565"}} {
		var out bytes.Buffer
		if err := runRootCommand(args, &out, &out); !errors.Is(err, errExposeRemoved) {
			t.Fatalf("portal %v error = %v, want %v", args, err, errExposeRemoved)
		}
	}
	var out bytes.Buffer
	if err := runRootCommand([]string{"help", "expose"}, &out, &out); err == nil {
		t.Fatal("portal help expose succeeded; expected unknown help topic")
	}
	for _, topic := range []string{"http", "tcp", "udp"} {
		out.Reset()
		if err := runRootCommand([]string{"help", topic}, &out, &out); err != nil {
			t.Fatalf("portal help %s failed: %v", topic, err)
		}
	}
}

func TestProtocolCommandsIsolateFlags(t *testing.T) {
	if cfg, err := httpConfig(t, "3000"); err != nil || cfg.Protocol != tunnel.ProtocolHTTP || cfg.TargetAddr != "3000" {
		t.Fatalf("portal http 3000 = %+v, %v", cfg, err)
	}
	if cfg, err := httpConfig(t, "--route", "/api=3001", "--route", "/=5173"); err != nil || len(cfg.HTTPRoutes) != 2 {
		t.Fatalf("portal http --route = %+v, %v", cfg, err)
	}
	if cfg, err := rawConfig(t, tunnel.ProtocolTCP, "25565"); err != nil || cfg.Protocol != tunnel.ProtocolTCP || cfg.TargetAddr != "25565" {
		t.Fatalf("portal tcp 25565 = %+v, %v", cfg, err)
	}
	if cfg, err := rawConfig(t, tunnel.ProtocolUDP, "--overlay", "19132"); err != nil || cfg.Protocol != tunnel.ProtocolUDP || !cfg.Overlay {
		t.Fatalf("portal udp --overlay 19132 = %+v, %v", cfg, err)
	}

	for _, args := range [][]string{{}, {"--tcp", "3000"}, {"--udp", "3000"}, {"--udp-addr", "127.0.0.1:5353", "3000"}, {"--http-route", "/=3000"}, {"--metrics-addr", "127.0.0.1:9090", "3000"}, {"--tls-cert", "a.pem", "3000"}} {
		if _, err := httpConfig(t, args...); err == nil {
			t.Errorf("portal http %v unexpectedly succeeded", args)
		}
	}
	for _, args := range [][]string{{}, {"--auth", "siwe", "25565"}, {"--serve", "./dist"}, {"--route", "/=3000"}, {"--tls-auto", "25565"}, {"--udp", "25565"}} {
		if _, err := rawConfig(t, tunnel.ProtocolTCP, args...); err == nil {
			t.Errorf("portal tcp %v unexpectedly succeeded", args)
		}
	}
	for _, args := range [][]string{{}, {"--overlay-require", "19132"}, {"--auth", "siwe", "19132"}, {"--udp-addr", "127.0.0.1:5353", "19132"}} {
		if _, err := rawConfig(t, tunnel.ProtocolUDP, args...); err == nil {
			t.Errorf("portal udp %v unexpectedly succeeded", args)
		}
	}

	if _, flags, err := parseHTTPCommand([]string{"--health-addr", "127.0.0.1:9090", "3000"}, nil); err != nil || flags.healthAddr != "127.0.0.1:9090" {
		t.Fatalf("portal http --health-addr: flags=%+v err=%v", flags, err)
	}
	for _, proto := range []string{tunnel.ProtocolTCP, tunnel.ProtocolUDP} {
		if _, flags, err := parseRawTunnelCommand(proto, []string{"--health-addr", "127.0.0.1:9090", "25565"}, nil); err != nil || flags.healthAddr != "127.0.0.1:9090" {
			t.Fatalf("portal %s --health-addr: flags=%+v err=%v", proto, flags, err)
		}
	}
}

func TestHTTPAuthOIDCEnv(t *testing.T) {
	t.Setenv("AUTH_OIDC_ISSUER", "https://issuer.example.com")
	t.Setenv("AUTH_OIDC_CLIENT_ID", "client-id")
	t.Setenv("AUTH_OIDC_CLIENT_SECRET", "client-secret")

	for _, args := range [][]string{{"3000"}, {"--auth", "siwe", "3000"}, {"--auth", "credential", "3000"}} {
		resolved, err := httpConfig(t, args...)
		if err != nil {
			t.Fatalf("portal http %v: %v", args, err)
		}
		if resolved.OIDCIssuerURL != "" || resolved.OIDCClientID != "" {
			t.Errorf("portal http %v carried AUTH_OIDC_* into %+v", args, resolved.AuthConfig)
		}
	}
	if resolved, err := rawConfig(t, tunnel.ProtocolTCP, "3000"); err != nil || !resolved.IsZero() {
		t.Errorf("portal tcp carried AUTH_OIDC_*: err=%v auth=%+v", err, resolved.AuthConfig)
	}

	resolved, err := httpConfig(t, "--auth", "OIDC", "--auth-allow", "alice@example.com", "3000")
	if err != nil {
		t.Fatal(err)
	}
	if resolved.OIDCIssuerURL != "https://issuer.example.com" || resolved.OIDCClientID != "client-id" || resolved.OIDCClientSecret != "client-secret" {
		t.Fatalf("--auth oidc config = %+v, want AUTH_OIDC_*", resolved.AuthConfig)
	}
	for _, args := range [][]string{{"--auth-oidc-issuer", "https://issuer.example.com", "3000"}, {"--auth", "siwe", "--auth-oidc-client-id", "client-id", "3000"}} {
		if _, err := httpConfig(t, args...); err == nil {
			t.Errorf("portal http %v started without --auth oidc", args)
		}
	}
}

func TestHTTPAuthSAMLEnv(t *testing.T) {
	t.Setenv("AUTH_SAML_METADATA_URL", "https://idp.example/metadata")
	t.Setenv("AUTH_SAML_ENTITY_ID", "urn:portal:app")
	t.Setenv("AUTH_SAML_SUBJECT_ATTRIBUTE", "email")

	for _, args := range [][]string{{"3000"}, {"--auth", "siwe", "3000"}} {
		resolved, err := httpConfig(t, args...)
		if err != nil {
			t.Fatalf("portal http %v: %v", args, err)
		}
		if resolved.SAMLMetadataURL != "" || resolved.SAMLEntityID != "" {
			t.Errorf("portal http %v carried AUTH_SAML_* into %+v", args, resolved.AuthConfig)
		}
	}
	resolved, err := httpConfig(t, "--auth", "saml", "--auth-email-list", "@example.com", "3000")
	if err != nil {
		t.Fatal(err)
	}
	if resolved.SAMLMetadataURL != "https://idp.example/metadata" || resolved.SAMLEntityID != "urn:portal:app" || resolved.SAMLSubjectAttribute != "email" {
		t.Fatalf("--auth saml config = %+v, want AUTH_SAML_*", resolved.AuthConfig)
	}
	if _, err := httpConfig(t, "--auth", "siwe", "--auth-saml-entity-id", "urn:portal:app", "3000"); err == nil {
		t.Error("portal http started with --auth-saml-entity-id without --auth saml")
	}
}

func TestHTTPAuthEmailEnv(t *testing.T) {
	t.Setenv("AUTH_SMTP_ADDR", "smtp.example:587")
	t.Setenv("AUTH_SMTP_USERNAME", "portal")
	t.Setenv("AUTH_SMTP_PASSWORD", "smtp-secret")
	t.Setenv("AUTH_SMTP_FROM", "login@example.com")

	for _, args := range [][]string{{"3000"}, {"--auth", "siwe", "3000"}} {
		if resolved, err := httpConfig(t, args...); err != nil || resolved.EmailConfig != (appauth.EmailConfig{}) {
			t.Fatalf("portal http %v carried AUTH_SMTP_*: err=%v cfg=%+v", args, err, resolved.EmailConfig)
		}
	}
	resolved, err := httpConfig(t, "--auth", "email", "--auth-email-list", "alice@example.com", "3000")
	if err != nil {
		t.Fatal(err)
	}
	want := appauth.EmailConfig{SMTPAddr: "smtp.example:587", SMTPUsername: "portal", SMTPPassword: "smtp-secret", SMTPFrom: "login@example.com"}
	if resolved.EmailConfig != want {
		t.Fatal("--auth email did not take AUTH_SMTP_* values")
	}
	for _, bad := range [][]string{
		{"--auth", "siwe", "--auth-smtp-from", "login@example.com", "3000"},
		{"--auth", "email", "3000"},
		{"--auth", "email", "--auth-email-list", "alice@example.com", "--auth-smtp-addr", " ", "3000"},
	} {
		if _, err := httpConfig(t, bad...); err == nil {
			t.Errorf("portal http %v unexpectedly succeeded", bad)
		}
	}
}

func TestHTTPIdentityProofEnv(t *testing.T) {
	const proof = "test-proof-0123456789"
	t.Setenv("AUTH_IDENTITY_PROOF", proof)

	for _, args := range [][]string{{"3000"}, {"--auth", "siwe", "3000"}} {
		if resolved, err := httpConfig(t, args...); err != nil || resolved.IdentityProof != "" {
			t.Fatalf("portal http %v carried AUTH_IDENTITY_PROOF: err=%v", args, err)
		}
	}
	if resolved, err := rawConfig(t, tunnel.ProtocolTCP, "3000"); err != nil || resolved.IdentityProof != "" {
		t.Fatalf("portal tcp carried AUTH_IDENTITY_PROOF: err=%v", err)
	}
	if resolved, err := httpConfig(t, "--auth", "siwe", "--auth-identity-headers", "3000"); err != nil || resolved.IdentityProof != proof {
		t.Fatalf("identity proof = %q, err=%v; want %q", resolved.IdentityProof, err, proof)
	}
	for _, bad := range [][]string{{"--auth", "siwe", "--auth-identity-proof", proof, "3000"}, {"--auth-identity-proof", proof, "3000"}} {
		if _, err := httpConfig(t, bad...); err == nil {
			t.Errorf("portal http %v started without --auth-identity-headers", bad)
		}
	}
}

func TestHTTPTLSAndMonitoringFlags(t *testing.T) {
	if resolved, err := httpConfig(t, "--tls-cert", "cert.pem", "--tls-key", "key.pem", "3000"); err != nil || resolved.TLSCert != "cert.pem" || resolved.TLSKey != "key.pem" {
		t.Fatalf("manual TLS = %+v, %v", resolved, err)
	}
	if resolved, err := httpConfig(t, "--tls-auto", "--tls-require-local", "3000"); err != nil || !resolved.TLSAuto || !resolved.TLSRequireLocal || resolved.TLSStateDir != "identity.json.tls" {
		t.Fatalf("automatic TLS = %+v, %v", resolved, err)
	}
	if resolved, err := httpConfig(t, "--tls-monitor-state-dir", "evidence", "--tls-monitor-baseline", "baseline.json", "--tls-monitor-dns-resolver", "9.9.9.9:53", "3000"); err != nil || resolved.TLSMonitorStateDir != "evidence" {
		t.Fatalf("monitoring = %+v, %v", resolved, err)
	}
	for _, bad := range [][]string{
		{"--tls-cert", "cert.pem", "3000"},
		{"--tls-state-dir", "certs", "3000"},
		{"--tls-auto", "--identity-json", "{}", "3000"},
		{"--tls-monitor-baseline", "baseline.json", "3000"},
		{"--tls-monitor-dns-resolver", "9.9.9.9:53", "3000"},
	} {
		if _, err := httpConfig(t, bad...); err == nil {
			t.Errorf("portal http %v unexpectedly succeeded", bad)
		}
	}
}

func TestPrivateHTTPRequiresExplicitLAN(t *testing.T) {
	for _, tc := range []struct {
		env  string
		args []string
		want bool
	}{
		{"", nil, false},
		{"", []string{"--direct-lan"}, true},
		{"true", nil, true},
		{"true", []string{"--direct-lan=false"}, false},
	} {
		t.Setenv("DIRECT_LAN", tc.env)
		cfg, err := httpConfig(t, append(append([]string{"--direct", "--discovery=false"}, tc.args...), "3000")...)
		if err != nil || cfg.DirectLANEnabled() != tc.want {
			t.Fatalf("DIRECT_LAN=%q %v: got %v (err %v), want %v", tc.env, tc.args, cfg.DirectLANEnabled(), err, tc.want)
		}
	}
}

func TestTunnelAndConnectCLIGuards(t *testing.T) {
	t.Setenv("DIRECT_PARTICIPATION", "client")
	if _, err := httpConfig(t, "3000"); err != nil {
		t.Fatalf("plain portal http failed with DIRECT_PARTICIPATION=client: %v", err)
	}
	if _, err := httpConfig(t, "--direct", "3000"); err == nil {
		t.Fatal("portal http --direct accepted DIRECT_PARTICIPATION=client")
	}

	t.Setenv("OVERLAY_REQUIRE", "true")
	if _, err := rawConfig(t, tunnel.ProtocolUDP, "19132"); err != nil {
		t.Fatalf("portal udp failed with OVERLAY_REQUIRE=true in env: %v", err)
	}

	var cf connectFlags
	registerConnectFlags(cli.NewFlagSet("connect", printConnectUsage), &cf, cli.NewEnv(nil))
	if cf.lan {
		t.Fatal("portal connect --lan defaulted to true, want false")
	}

	badEnv := cli.NewEnv([]string{"DIRECT_LAN=notabool"})
	registerConnectFlags(cli.NewFlagSet("connect", printConnectUsage), &connectFlags{}, badEnv)
	if badEnv.Err() == nil {
		t.Fatal("env.Err() accepted malformed DIRECT_LAN=notabool")
	}

	if _, err := httpConfig(t, "--name", "my-app", "--", "http://[::1]:8080/"); err != nil {
		t.Fatalf("portal http with -- option terminator failed: %v", err)
	}
	if cfg, err := httpConfig(t, "--", "--serve=."); err != nil || cfg.Serve != "" {
		t.Fatalf("portal http -- --serve=. parsed as flag instead of target: cfg=%+v err=%v", cfg, err)
	}
}
