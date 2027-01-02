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

func tcpConfig(t *testing.T, args ...string) (tunnel.Config, error) {
	t.Helper()
	cfg, _, err := parseRawTunnelCommand("tcp", true, args, nil)
	if err != nil {
		return tunnel.Config{}, err
	}
	return cfg.Resolve()
}

func udpConfig(t *testing.T, args ...string) (tunnel.Config, error) {
	t.Helper()
	cfg, _, err := parseRawTunnelCommand("udp", false, args, nil)
	if err != nil {
		return tunnel.Config{}, err
	}
	return cfg.Resolve()
}

func TestExposeCommandIsHardRemoved(t *testing.T) {
	for _, args := range [][]string{
		{"expose", "3000"},
		{"expose", "--help"},
		{"expose", "--tcp", "25565"},
	} {
		var stdout, stderr bytes.Buffer
		err := runRootCommand(args, &stdout, &stderr)
		if !errors.Is(err, errExposeRemoved) {
			t.Fatalf("portal %v error = %v, want %v", args, err, errExposeRemoved)
		}
	}
	var stdout, stderr bytes.Buffer
	if err := runRootCommand([]string{"help", "expose"}, &stdout, &stderr); err == nil {
		t.Fatal("portal help expose succeeded; expected unknown help topic")
	}
	for _, topic := range []string{"http", "tcp", "udp"} {
		stdout.Reset()
		stderr.Reset()
		if err := runRootCommand([]string{"help", topic}, &stdout, &stderr); err != nil {
			t.Fatalf("portal help %s failed: %v", topic, err)
		}
	}
}

func TestProtocolCommandsIsolateFlagsAndNormalizeTargets(t *testing.T) {
	resolvedHTTP, err := httpConfig(t, "3000")
	if err != nil {
		t.Fatalf("portal http 3000: %v", err)
	}
	if resolvedHTTP.TargetAddr != "http://127.0.0.1:3000/" || resolvedHTTP.TCPEnabled || resolvedHTTP.UDPEnabled {
		t.Fatalf("portal http 3000 resolved = %+v", resolvedHTTP)
	}

	resolvedRoute, err := httpConfig(t, "--route", "/api=3001", "--route", "/=5173")
	if err != nil {
		t.Fatalf("portal http --route: %v", err)
	}
	if len(resolvedRoute.HTTPRoutes) != 2 {
		t.Fatalf("portal http --route count = %d, want 2", len(resolvedRoute.HTTPRoutes))
	}

	for _, badHTTP := range [][]string{
		{},
		{"--tcp", "3000"},
		{"--udp", "3000"},
		{"--udp-addr", "127.0.0.1:5353", "3000"},
		{"--http-route", "/=3000"},
		{"--tls-cert", "a.pem", "3000"},
	} {
		if _, err := httpConfig(t, badHTTP...); err == nil {
			t.Errorf("portal http %v unexpectedly succeeded", badHTTP)
		}
	}

	resolvedTCP, err := tcpConfig(t, "25565")
	if err != nil {
		t.Fatalf("portal tcp 25565: %v", err)
	}
	if !resolvedTCP.TCPEnabled || resolvedTCP.UDPEnabled || resolvedTCP.TargetAddr != "25565" {
		t.Fatalf("portal tcp 25565 resolved = %+v", resolvedTCP)
	}
	for _, badTCP := range [][]string{
		{},
		{"--auth", "siwe", "25565"},
		{"--serve", "./dist"},
		{"--route", "/=3000"},
		{"--tls-auto", "25565"},
		{"--udp", "25565"},
	} {
		if _, err := tcpConfig(t, badTCP...); err == nil {
			t.Errorf("portal tcp %v unexpectedly succeeded", badTCP)
		}
	}

	resolvedUDP, err := udpConfig(t, "--overlay", "19132")
	if err != nil {
		t.Fatalf("portal udp --overlay 19132: %v", err)
	}
	if !resolvedUDP.UDPEnabled || resolvedUDP.TCPEnabled || !resolvedUDP.Overlay || resolvedUDP.TargetAddr != "19132" {
		t.Fatalf("portal udp --overlay 19132 resolved = %+v", resolvedUDP)
	}
	for _, badUDP := range [][]string{
		{},
		{"--overlay-require", "19132"},
		{"--auth", "siwe", "19132"},
		{"--udp-addr", "127.0.0.1:5353", "19132"},
	} {
		if _, err := udpConfig(t, badUDP...); err == nil {
			t.Errorf("portal udp %v unexpectedly succeeded", badUDP)
		}
	}

	if _, flags, err := parseHTTPCommand([]string{"--health-addr", "127.0.0.1:9090", "3000"}, nil); err != nil || flags.healthAddr != "127.0.0.1:9090" {
		t.Fatalf("portal http --health-addr: flags=%+v err=%v", flags, err)
	}
	if _, flags, err := parseRawTunnelCommand("tcp", true, []string{"--health-addr", "127.0.0.1:9090", "25565"}, nil); err != nil || flags.healthAddr != "127.0.0.1:9090" {
		t.Fatalf("portal tcp --health-addr: flags=%+v err=%v", flags, err)
	}
	if _, flags, err := parseRawTunnelCommand("udp", false, []string{"--health-addr", "127.0.0.1:9090", "19132"}, nil); err != nil || flags.healthAddr != "127.0.0.1:9090" {
		t.Fatalf("portal udp --health-addr: flags=%+v err=%v", flags, err)
	}
	if _, err := httpConfig(t, "--metrics-addr", "127.0.0.1:9090", "3000"); err == nil {
		t.Fatal("portal http unexpectedly accepted --metrics-addr")
	}
}

func setOIDCEnv(t *testing.T) {
	t.Helper()
	t.Setenv("AUTH_OIDC_ISSUER", "https://issuer.example.com")
	t.Setenv("AUTH_OIDC_CLIENT_ID", "client-id")
	t.Setenv("AUTH_OIDC_CLIENT_SECRET", "client-secret")
}

func TestHTTPIgnoresOIDCEnvWithoutAuthOIDC(t *testing.T) {
	setOIDCEnv(t)

	for _, args := range [][]string{{"3000"}, {"--auth", "siwe", "3000"}, {"--auth", "credential", "3000"}} {
		resolved, err := httpConfig(t, args...)
		if err != nil {
			t.Errorf("portal http %v: %v", args, err)
			continue
		}
		if resolved.IsZero() {
			continue
		}
		if auth := resolved.AuthConfig; auth.OIDCIssuerURL != "" || auth.OIDCClientID != "" {
			t.Errorf("portal http %v carried AUTH_OIDC_* into %+v", args, auth)
		}
	}
	if resolved, err := tcpConfig(t, "3000"); err != nil || !resolved.IsZero() {
		t.Errorf("portal tcp carried AUTH_OIDC_*: err=%v auth=%+v", err, resolved.AuthConfig)
	}
	if resolved, _ := httpConfig(t, "3000"); !resolved.IsZero() {
		t.Errorf("AUTH_OIDC_* alone enabled application auth: %+v", resolved.AuthConfig)
	}
}

func TestHTTPAuthOIDCReadsEnv(t *testing.T) {
	setOIDCEnv(t)

	resolved, err := httpConfig(t, "--auth", "OIDC", "--auth-allow", "alice@example.com", "3000")
	if err != nil {
		t.Fatal(err)
	}
	auth := resolved.AuthConfig
	if auth.OIDCIssuerURL != "https://issuer.example.com" || auth.OIDCClientID != "client-id" || auth.OIDCClientSecret != "client-secret" {
		t.Fatalf("--auth oidc config = %+v, want the AUTH_OIDC_* values", auth)
	}
}

func TestHTTPRefusesExplicitOIDCFlagWithoutAuthOIDC(t *testing.T) {
	for _, args := range [][]string{
		{"--auth-oidc-issuer", "https://issuer.example.com", "3000"},
		{"--auth", "siwe", "--auth-oidc-client-id", "client-id", "3000"},
	} {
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
			t.Errorf("portal http %v: %v", args, err)
			continue
		}
		if resolved.IsZero() {
			continue
		}
		if auth := resolved.AuthConfig; auth.SAMLMetadataURL != "" || auth.SAMLEntityID != "" {
			t.Errorf("portal http %v carried AUTH_SAML_* into %+v", args, auth)
		}
	}
	resolved, err := httpConfig(t, "--auth", "saml", "--auth-email-list", "@example.com", "3000")
	if err != nil {
		t.Fatal(err)
	}
	if auth := resolved.AuthConfig; auth.SAMLMetadataURL != "https://idp.example/metadata" || auth.SAMLEntityID != "urn:portal:app" || auth.SAMLSubjectAttribute != "email" {
		t.Fatalf("--auth saml config = %+v, want the AUTH_SAML_* values", auth)
	}
	if _, err := httpConfig(t, "--auth", "siwe", "--auth-saml-entity-id", "urn:portal:app", "3000"); err == nil {
		t.Error("portal http started with --auth-saml-entity-id but without --auth saml")
	}
}

func verifyEmailIgnoresSMTP(t *testing.T, args []string) {
	t.Helper()
	resolved, err := httpConfig(t, args...)
	if err != nil {
		t.Errorf("portal http %v: %v", args, err)
		return
	}
	if resolved.EmailConfig != (appauth.EmailConfig{}) {
		t.Errorf("portal http %v carried AUTH_SMTP_* into the auth settings", args)
	}
}

func verifyEmailTakesSMTP(t *testing.T) {
	t.Helper()
	resolved, err := httpConfig(t, "--auth", "email", "--auth-email-list", "alice@example.com", "3000")
	if err != nil {
		t.Fatal(err)
	}
	want := appauth.EmailConfig{SMTPAddr: "smtp.example:587", SMTPUsername: "portal", SMTPPassword: "smtp-secret", SMTPFrom: "login@example.com"}
	if resolved.EmailConfig != want {
		t.Fatal("--auth email did not take the AUTH_SMTP_* values")
	}
}

func verifyEmailRequiresAllowlist(t *testing.T) {
	t.Helper()
	if _, err := httpConfig(t, "--auth", "siwe", "--auth-smtp-from", "login@example.com", "3000"); err == nil {
		t.Error("portal http started with --auth-smtp-from but without --auth email")
	}
	if _, err := httpConfig(t, "--auth", "email", "3000"); err == nil {
		t.Error("portal http --auth email started without an allowlist")
	}
	if _, err := httpConfig(t, "--auth", "email", "--auth-email-list", "alice@example.com", "--auth-smtp-addr", " ", "3000"); err == nil {
		t.Error("portal http --auth email started without an SMTP server")
	}
}

func TestHTTPAuthEmailEnv(t *testing.T) {
	t.Setenv("AUTH_SMTP_ADDR", "smtp.example:587")
	t.Setenv("AUTH_SMTP_USERNAME", "portal")
	t.Setenv("AUTH_SMTP_PASSWORD", "smtp-secret")
	t.Setenv("AUTH_SMTP_FROM", "login@example.com")

	for _, args := range [][]string{{"3000"}, {"--auth", "siwe", "3000"}} {
		verifyEmailIgnoresSMTP(t, args)
	}
	verifyEmailTakesSMTP(t)
	verifyEmailRequiresAllowlist(t)
}

const identityProofEnv = "test-proof-0123456789"

func TestHTTPIgnoresIdentityProofEnvWithoutIdentityHeaders(t *testing.T) {
	t.Setenv("AUTH_IDENTITY_PROOF", identityProofEnv)

	for _, args := range [][]string{{"3000"}, {"--auth", "siwe", "3000"}} {
		resolved, err := httpConfig(t, args...)
		if err != nil {
			t.Errorf("portal http %v: %v", args, err)
			continue
		}
		if resolved.IdentityProof != "" {
			t.Errorf("portal http %v carried AUTH_IDENTITY_PROOF into %+v", args, resolved.AuthConfig)
		}
	}
	if resolved, err := tcpConfig(t, "3000"); err != nil || resolved.IdentityProof != "" {
		t.Errorf("portal tcp carried AUTH_IDENTITY_PROOF: err=%v auth=%+v", err, resolved.AuthConfig)
	}
	if resolved, _ := httpConfig(t, "3000"); !resolved.IsZero() {
		t.Errorf("AUTH_IDENTITY_PROOF alone enabled application auth: %+v", resolved.AuthConfig)
	}
}

func TestHTTPIdentityProofReadsEnvWithIdentityHeaders(t *testing.T) {
	t.Setenv("AUTH_IDENTITY_PROOF", identityProofEnv)

	resolved, err := httpConfig(t, "--auth", "siwe", "--auth-identity-headers", "3000")
	if err != nil {
		t.Fatal(err)
	}
	if got := resolved.IdentityProof; got != identityProofEnv {
		t.Fatalf("identity proof = %q, want the AUTH_IDENTITY_PROOF value", got)
	}
}

func TestHTTPRefusesExplicitIdentityProofWithoutIdentityHeaders(t *testing.T) {
	for _, args := range [][]string{
		{"--auth", "siwe", "--auth-identity-proof", identityProofEnv, "3000"},
		{"--auth-identity-proof", identityProofEnv, "3000"},
	} {
		if _, err := httpConfig(t, args...); err == nil {
			t.Errorf("portal http %v started without --auth-identity-headers", args)
		}
	}
}

func TestHTTPLocalTLSCertificates(t *testing.T) {
	resolved, err := httpConfig(t, "--tls-cert", "cert.pem", "--tls-key", "key.pem", "3000")
	if err != nil {
		t.Fatal(err)
	}
	if resolved.TLSCert != "cert.pem" || resolved.TLSKey != "key.pem" {
		t.Fatalf("certificate paths = %q, %q", resolved.TLSCert, resolved.TLSKey)
	}
	if _, err := httpConfig(t, "--tls-cert", "cert.pem", "3000"); err == nil {
		t.Fatal("unpaired certificate flag accepted")
	}
}

func TestHTTPAutomaticTLS(t *testing.T) {
	resolved, err := httpConfig(t, "--tls-auto", "--tls-require-local", "3000")
	if err != nil {
		t.Fatal(err)
	}
	if !resolved.TLSAuto || !resolved.TLSRequireLocal || resolved.TLSStateDir != "identity.json.tls" {
		t.Fatalf("automatic TLS options = %+v", resolved)
	}
	if _, err := httpConfig(t, "--tls-state-dir", "certs", "3000"); err == nil {
		t.Fatal("state directory silently enabled automatic TLS")
	}
	if _, err := httpConfig(t, "--tls-auto", "--identity-json", "{}", "3000"); err == nil {
		t.Fatal("in-memory identity silently chose a persistence directory")
	}
}

func TestHTTPCertificateMonitoring(t *testing.T) {
	resolved, err := httpConfig(t, "--tls-monitor-state-dir", "evidence", "--tls-monitor-baseline", "baseline.json", "--tls-monitor-dns-resolver", "9.9.9.9:53", "3000")
	if err != nil {
		t.Fatal(err)
	}
	if resolved.TLSMonitorStateDir != "evidence" || resolved.TLSMonitorBaseline != "baseline.json" || resolved.TLSMonitorDNSResolver != "9.9.9.9:53" {
		t.Fatalf("certificate monitoring options = %+v", resolved)
	}
	for _, args := range [][]string{
		{"--tls-monitor-baseline", "baseline.json", "3000"},
		{"--tls-monitor-dns-resolver", "9.9.9.9:53", "3000"},
	} {
		if _, err := httpConfig(t, args...); err == nil {
			t.Fatalf("portal http %v silently enabled monitoring without a state directory", args)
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
		args := append([]string{"--direct", "--discovery=false"}, tc.args...)
		cfg, err := httpConfig(t, append(args, "3000")...)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.DirectLANEnabled() != tc.want {
			t.Fatalf("DIRECT_LAN=%q %v: want LAN %v", tc.env, args, tc.want)
		}
	}
}

func TestTunnelAndConnectCLIGuards(t *testing.T) {
	// 1. DIRECT_PARTICIPATION=client in env must not break plain `portal http`.
	t.Setenv("DIRECT_PARTICIPATION", "client")
	if _, err := httpConfig(t, "3000"); err != nil {
		t.Fatalf("plain portal http failed with DIRECT_PARTICIPATION=client: %v", err)
	}
	// With --direct, DIRECT_PARTICIPATION=client must still be rejected.
	if _, err := httpConfig(t, "--direct", "3000"); err == nil {
		t.Fatal("portal http --direct accepted DIRECT_PARTICIPATION=client")
	}

	// 2. OVERLAY_REQUIRE=true in env must not break `portal udp` since udp does not bind --overlay-require.
	t.Setenv("OVERLAY_REQUIRE", "true")
	if _, err := udpConfig(t, "19132"); err != nil {
		t.Fatalf("portal udp failed with OVERLAY_REQUIRE=true in env: %v", err)
	}

	// 3. `portal connect` must default --lan to false.
	var cf connectFlags
	cfs := cli.NewFlagSet("connect", printConnectUsage)
	registerConnectFlags(cfs, &cf, cli.NewEnv(nil))
	if cf.lan {
		t.Fatal("portal connect --lan defaulted to true, want false")
	}

	// 4. Malformed boolean env vars must fail closed via env.Err().
	badEnv := cli.NewEnv([]string{"DIRECT_LAN=notabool"})
	badFS := cli.NewFlagSet("connect", printConnectUsage)
	var badCF connectFlags
	registerConnectFlags(badFS, &badCF, badEnv)
	if err := badEnv.Err(); err == nil {
		t.Fatal("env.Err() accepted malformed DIRECT_LAN=notabool")
	}

	// 5. Option-like targets behind `--` parse cleanly under `portal http`.
	if _, err := httpConfig(t, "--name", "my-app", "--", "http://[::1]:8080/"); err != nil {
		t.Fatalf("portal http with -- option terminator failed: %v", err)
	}
	if cfg, err := httpConfig(t, "--", "--serve=."); err != nil || cfg.Serve != "" {
		t.Fatalf("portal http -- --serve=. parsed as flag instead of positional target: cfg=%+v err=%v", cfg, err)
	}
}
