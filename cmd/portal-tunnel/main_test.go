package main

import (
	"reflect"
	"testing"

	"github.com/gosuda/portal-tunnel/v2/cmd/internal/cli"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/gvx"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
)

func exposeConfig(t *testing.T, args ...string) (tunnel.Config, error) {
	t.Helper()
	var cfg tunnel.Config
	var flags exposeFlags
	fs := cli.NewFlagSet("expose", printExposeUsage)
	registerExposeFlags(fs, &cfg, &flags)
	if err := cli.ParseFlagSet(fs, args, printExposeUsage); err != nil {
		t.Fatalf("parse portal expose %v: %v", args, err)
	}
	cfg.TargetAddr = fs.Arg(0)
	cfg, err := tunnelConfigFromExposeFlags(fs, cfg, flags)
	if err != nil {
		return tunnel.Config{}, err
	}
	return cfg.Resolve()
}

func TestExposeFlagsRejectInvalidModeBeforeStart(t *testing.T) {
	for _, args := range [][]string{{"--tcp", "--auth", "siwe", "3000"}, {"--tls-cert", "a.pem", "3000"}} {
		var cfg tunnel.Config
		var flags exposeFlags
		fs := cli.NewFlagSet("expose", printExposeUsage)
		registerExposeFlags(fs, &cfg, &flags)
		if err := cli.ParseFlagSet(fs, args, printExposeUsage); err != nil {
			t.Fatalf("parse portal expose %v: %v", args, err)
		}
		cfg.TargetAddr = fs.Arg(0)
		if _, err := tunnelConfigFromExposeFlags(fs, cfg, flags); err == nil {
			t.Errorf("portal expose %v passed flag checks; it must fail before any side effect", args)
		}
	}
}

func setOIDCEnv(t *testing.T) {
	t.Helper()
	t.Setenv("AUTH_OIDC_ISSUER", "https://issuer.example.com")
	t.Setenv("AUTH_OIDC_CLIENT_ID", "client-id")
	t.Setenv("AUTH_OIDC_CLIENT_SECRET", "client-secret")
}

func TestExposeIgnoresOIDCEnvWithoutAuthOIDC(t *testing.T) {
	setOIDCEnv(t)

	for _, args := range [][]string{{"3000"}, {"--tcp", "3000"}, {"--auth", "siwe", "3000"}, {"--auth", "credential", "3000"}} {
		resolved, err := exposeConfig(t, args...)
		if err != nil {
			t.Errorf("portal expose %v: %v", args, err)
			continue
		}
		if resolved.IsZero() {
			continue
		}
		if auth := resolved.AuthConfig; auth.OIDCIssuerURL != "" || auth.OIDCClientID != "" {
			t.Errorf("portal expose %v carried AUTH_OIDC_* into %+v", args, auth)
		}
	}
	if resolved, _ := exposeConfig(t, "3000"); !resolved.IsZero() {
		t.Errorf("AUTH_OIDC_* alone enabled HTTP handling: %+v", resolved.AuthConfig)
	}
}

func TestExposeAuthOIDCReadsEnv(t *testing.T) {
	setOIDCEnv(t)

	resolved, err := exposeConfig(t, "--auth", "OIDC", "--auth-allow", "alice@example.com", "3000")
	if err != nil {
		t.Fatal(err)
	}
	auth := resolved.AuthConfig
	if auth.OIDCIssuerURL != "https://issuer.example.com" || auth.OIDCClientID != "client-id" || auth.OIDCClientSecret != "client-secret" {
		t.Fatalf("--auth oidc config = %+v, want the AUTH_OIDC_* values", auth)
	}
}

func TestExposeRefusesExplicitOIDCFlagWithoutAuthOIDC(t *testing.T) {
	for _, args := range [][]string{
		{"--auth-oidc-issuer", "https://issuer.example.com", "3000"},
		{"--auth", "siwe", "--auth-oidc-client-id", "client-id", "3000"},
	} {
		if _, err := exposeConfig(t, args...); err == nil {
			t.Errorf("portal expose %v started without --auth oidc", args)
		}
	}
}

func TestExposeAuthSAMLEnv(t *testing.T) {
	t.Setenv("AUTH_SAML_METADATA_URL", "https://idp.example/metadata")
	t.Setenv("AUTH_SAML_ENTITY_ID", "urn:portal:app")
	t.Setenv("AUTH_SAML_SUBJECT_ATTRIBUTE", "email")

	for _, args := range [][]string{{"3000"}, {"--auth", "siwe", "3000"}} {
		resolved, err := exposeConfig(t, args...)
		if err != nil {
			t.Errorf("portal expose %v: %v", args, err)
			continue
		}
		if resolved.IsZero() {
			continue
		}
		if auth := resolved.AuthConfig; auth.SAMLMetadataURL != "" || auth.SAMLEntityID != "" {
			t.Errorf("portal expose %v carried AUTH_SAML_* into %+v", args, auth)
		}
	}
	resolved, err := exposeConfig(t, "--auth", "saml", "--auth-email-list", "@example.com", "3000")
	if err != nil {
		t.Fatal(err)
	}
	if auth := resolved.AuthConfig; auth.SAMLMetadataURL != "https://idp.example/metadata" || auth.SAMLEntityID != "urn:portal:app" || auth.SAMLSubjectAttribute != "email" {
		t.Fatalf("--auth saml config = %+v, want the AUTH_SAML_* values", auth)
	}
	if _, err := exposeConfig(t, "--auth", "siwe", "--auth-saml-entity-id", "urn:portal:app", "3000"); err == nil {
		t.Error("portal expose started with --auth-saml-entity-id but without --auth saml")
	}
}

func verifyEmailIgnoresSMTP(t *testing.T, args []string) {
	t.Helper()
	resolved, err := exposeConfig(t, args...)
	if err != nil {
		t.Errorf("portal expose %v: %v", args, err)
		return
	}
	if resolved.EmailConfig != (appauth.EmailConfig{}) {
		t.Errorf("portal expose %v carried AUTH_SMTP_* into the auth settings", args)
	}
}

func verifyEmailTakesSMTP(t *testing.T) {
	t.Helper()
	resolved, err := exposeConfig(t, "--auth", "email", "--auth-email-list", "alice@example.com", "3000")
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
	if _, err := exposeConfig(t, "--auth", "siwe", "--auth-smtp-from", "login@example.com", "3000"); err == nil {
		t.Error("portal expose started with --auth-smtp-from but without --auth email")
	}
	if _, err := exposeConfig(t, "--auth", "email", "3000"); err == nil {
		t.Error("portal expose --auth email started without an allowlist")
	}
	if _, err := exposeConfig(t, "--auth", "email", "--auth-email-list", "alice@example.com", "--auth-smtp-addr", " ", "3000"); err == nil {
		t.Error("portal expose --auth email started without an SMTP server")
	}
}

func TestExposeAuthEmailEnv(t *testing.T) {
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

func TestExposeIgnoresIdentityProofEnvWithoutIdentityHeaders(t *testing.T) {
	t.Setenv("AUTH_IDENTITY_PROOF", identityProofEnv)

	for _, args := range [][]string{{"3000"}, {"--tcp", "3000"}, {"--auth", "siwe", "3000"}} {
		resolved, err := exposeConfig(t, args...)
		if err != nil {
			t.Errorf("portal expose %v: %v", args, err)
			continue
		}
		if resolved.IdentityProof != "" {
			t.Errorf("portal expose %v carried AUTH_IDENTITY_PROOF into %+v", args, resolved.AuthConfig)
		}
	}
	if resolved, _ := exposeConfig(t, "3000"); !resolved.IsZero() {
		t.Errorf("AUTH_IDENTITY_PROOF alone enabled HTTP handling: %+v", resolved.AuthConfig)
	}
}

func TestExposeIdentityProofReadsEnvWithIdentityHeaders(t *testing.T) {
	t.Setenv("AUTH_IDENTITY_PROOF", identityProofEnv)

	resolved, err := exposeConfig(t, "--auth", "siwe", "--auth-identity-headers", "3000")
	if err != nil {
		t.Fatal(err)
	}
	if got := resolved.IdentityProof; got != identityProofEnv {
		t.Fatalf("identity proof = %q, want the AUTH_IDENTITY_PROOF value", got)
	}
}

func TestExposeRefusesExplicitIdentityProofWithoutIdentityHeaders(t *testing.T) {
	for _, args := range [][]string{
		{"--auth", "siwe", "--auth-identity-proof", identityProofEnv, "3000"},
		{"--auth-identity-proof", identityProofEnv, "3000"},
	} {
		if _, err := exposeConfig(t, args...); err == nil {
			t.Errorf("portal expose %v started without --auth-identity-headers", args)
		}
	}
}

func TestExposeLocalTLSCertificates(t *testing.T) {
	resolved, err := exposeConfig(t, "--tls-cert", "cert.pem", "--tls-key", "key.pem", "3000")
	if err != nil {
		t.Fatal(err)
	}
	if resolved.TLSCert != "cert.pem" || resolved.TLSKey != "key.pem" {
		t.Fatalf("certificate paths = %q, %q", resolved.TLSCert, resolved.TLSKey)
	}
	if _, err := exposeConfig(t, "--tls-cert", "cert.pem", "3000"); err == nil {
		t.Fatal("unpaired certificate flag accepted")
	}
}

func TestExposeAutomaticTLS(t *testing.T) {
	resolved, err := exposeConfig(t, "--tls-auto", "--tls-require-local", "3000")
	if err != nil {
		t.Fatal(err)
	}
	if !resolved.TLSAuto || !resolved.TLSRequireLocal || resolved.TLSStateDir != "identity.json.tls" {
		t.Fatalf("automatic TLS options = %+v", resolved)
	}
	if _, err := exposeConfig(t, "--tls-state-dir", "certs", "3000"); err == nil {
		t.Fatal("state directory silently enabled automatic TLS")
	}
	if _, err := exposeConfig(t, "--tls-auto", "--identity-json", "{}", "3000"); err == nil {
		t.Fatal("in-memory identity silently chose a persistence directory")
	}
}

func TestExposeCertificateMonitoring(t *testing.T) {
	resolved, err := exposeConfig(t, "--tls-monitor-state-dir", "evidence", "--tls-monitor-baseline", "baseline.json", "--tls-monitor-dns-resolver", "9.9.9.9:53", "3000")
	if err != nil {
		t.Fatal(err)
	}
	monitor := resolved
	if monitor.TLSMonitorStateDir != "evidence" || monitor.TLSMonitorBaseline != "baseline.json" || monitor.TLSMonitorDNSResolver != "9.9.9.9:53" {
		t.Fatalf("certificate monitoring options = %+v", monitor)
	}
	for _, args := range [][]string{
		{"--tls-monitor-baseline", "baseline.json", "3000"},
		{"--tls-monitor-dns-resolver", "9.9.9.9:53", "3000"},
	} {
		if _, err := exposeConfig(t, args...); err == nil {
			t.Fatalf("portal expose %v silently enabled monitoring without a state directory", args)
		}
	}
}

func TestExposeAndConnectCLIGuards(t *testing.T) {
	// 1. DIRECT_PARTICIPATION=client in env must not break plain `portal expose`.
	t.Setenv("DIRECT_PARTICIPATION", "client")
	if _, err := exposeConfig(t, "3000"); err != nil {
		t.Fatalf("plain portal expose failed with DIRECT_PARTICIPATION=client: %v", err)
	}
	// With --direct, DIRECT_PARTICIPATION=client must still be rejected.
	if _, err := exposeConfig(t, "--direct", "3000"); err == nil {
		t.Fatal("portal expose --direct accepted DIRECT_PARTICIPATION=client")
	}

	if _, err := exposeConfig(t, "--overlay", "--udp", "3000"); err != nil {
		t.Fatalf("portal expose rejected --overlay with --udp: %v", err)
	}
	// 2. --overlay-require + --udp must be rejected cleanly.
	if _, err := exposeConfig(t, "--overlay-require", "--udp", "3000"); err == nil {
		t.Fatal("portal expose accepted --overlay-require with --udp")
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
}

func TestExposeCohotFS(t *testing.T) {
	cfg, _, err := parseExposeCommand([]string{"3000", "--cohotfs", "api", "--auth", "credential", "--hide"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Gvx == nil || !cfg.Gvx.CohotFS || cfg.Gvx.Target != "api" || cfg.Gvx.GuestPort != 3000 || !cfg.Hide {
		t.Fatal("expected a hidden forward into api:3000")
	}
	for _, args := range [][]string{
		{"--cohotfs", "api"}, {"0", "--cohotfs", "api"}, {"65536", "--cohotfs", "api"},
		{"localhost:80", "--cohotfs", "api"}, {"80", "--cohotfs="}, {"80", "--cohotfs=--help"},
		{"80", "--cohotfs", "api", "--gvx", "nginx"}, {"80", "--cohotfs", "api", "--gvx-egress", "deny"},
		{"80", "--cohotfs", "api", "--", "sh"}, {"80", "--cohotfs", "api", "--tcp"},
		{"80", "--cohotfs", "api", "--udp"}, {"80", "--cohotfs", "api", "--cache"},
		{"80", "--cohotfs", "api", "--serve", "."}, {"80", "--cohotfs", "api", "--http-route", "/=3000"},
	} {
		if _, _, err := parseExposeCommand(args); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}

func TestExposeGvxFlagValidation(t *testing.T) {
	t.Setenv("UDP_ADDR", "127.0.0.1:5353")
	cfg, _, err := parseExposeCommand([]string{
		"80", "--gvx", "nginx:alpine", "--name", "preview",
		"--auth", "credential", "--hide", "--strip-request-header", "X-Custom", "--inspect",
	})
	if err != nil {
		t.Fatalf("valid --gvx flags rejected: %v", err)
	}
	if cfg.Gvx == nil || cfg.Gvx.Target != "nginx:alpine" || cfg.Gvx.GuestPort != 80 || cfg.Gvx.Egress != gvx.EgressNAT || len(cfg.Gvx.GuestArgs) != 0 {
		t.Fatalf("unexpected cfg.Gvx: %+v", cfg.Gvx)
	}
	if cfg.TargetAddr != "" || cfg.Name != "preview" || !cfg.Hide || !cfg.Inspect {
		t.Fatalf("tunnel config did not preserve flags cleanly: %+v", cfg)
	}

	withCmd, _, err := parseExposeCommand([]string{
		"8000", "--gvx", "python:3.12-alpine", "--gvx-egress", "deny",
		"--", "python3", "-m", "http.server", "8000",
	})
	if err != nil {
		t.Fatalf("valid --gvx with guest command rejected: %v", err)
	}
	wantGuestArgs := []string{"python3", "-m", "http.server", "8000"}
	if withCmd.Gvx == nil || withCmd.Gvx.Egress != gvx.EgressDeny || withCmd.Gvx.GuestPort != 8000 || !reflect.DeepEqual(withCmd.Gvx.GuestArgs, wantGuestArgs) {
		t.Fatalf("unexpected cfg.Gvx with guest command: %+v", withCmd.Gvx)
	}

	invalidCases := [][]string{
		{"--gvx", "nginx:alpine"},
		{"0", "--gvx", "nginx:alpine"},
		{"65536", "--gvx", "nginx:alpine"},
		{"-80", "--gvx", "nginx:alpine"},
		{"+80", "--gvx", "nginx:alpine"},
		{"localhost:80", "--gvx", "nginx:alpine"},
		{"127.0.0.1:80", "--gvx", "nginx:alpine"},
		{"http://127.0.0.1:80", "--gvx", "nginx:alpine"},
		{"80", "81", "--gvx", "nginx:alpine"},
		{"80", "--gvx", ""},
		{"80", "--gvx", "   "},
		{"80", "--gvx", "-lockdown=false"},
		{"80", "--gvx", "--privileged"},
		{"80", "--gvx", "nginx:alpine", "--serve", "."},
		{"80", "--gvx", "nginx:alpine", "--http-route", "/=3000"},
		{"80", "--gvx", "nginx:alpine", "--cache"},
		{"80", "--gvx", "nginx:alpine", "--cache-ttl", "1m"},
		{"80", "--gvx", "nginx:alpine", "--tcp"},
		{"80", "--gvx", "nginx:alpine", "--udp"},
		{"80", "--gvx", "nginx:alpine", "--udp-addr", "127.0.0.1:5353"},
		{"3000", "--udp-addr", "127.0.0.1:5353"},
		{"80", "--gvx", "nginx:alpine", "--gvx-egress", "allow-all"},
		{"80", "--gvx", "nginx:alpine", "--gvx-egress", ""},
		{"3000", "--gvx-egress", "deny"},
		{"3000", "--", "echo", "hi"},
		{"80", "--gvx", "nginx:alpine", "--"},
		{"80", "--gvx", "nginx:alpine", "--auth", "email"},
	}
	for _, args := range invalidCases {
		if _, _, err := parseExposeCommand(args); err == nil {
			t.Errorf("parseExposeCommand(%v) succeeded; want validation failure before starting rungvx", args)
		}
	}
}
