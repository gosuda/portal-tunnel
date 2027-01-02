package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/cmd/internal/cli"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/gateway"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/gvx"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/installer"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/portal/discovery"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

var (
	errCacheTTLRequiresCache     = errors.New("--cache-ttl requires --cache")
	errAuthSubcommandMustBeIssue = errors.New("auth subcommand must be issue")
	errTunnelIsRequired          = errors.New("tunnel is required")
	errSubjectIsRequired         = errors.New("--subject is required")
	errExpiresMustBePositive     = errors.New("--expires must be positive")
	errNoRelayURLsConfigured     = errors.New("no relay URLs configured")
	errStdinPipeRequired         = errors.New("--exit-on-stdin-eof requires a caller-owned stdin pipe")
	errGvxEgressRequiresGvx      = errors.New("--gvx-egress requires --gvx")
	errGvxGuestArgsRequireGvx    = errors.New("guest command arguments after -- require --gvx")
	errGvxIncompatibleWithRaw    = errors.New("--gvx cannot be combined with --tcp or --udp")
	errWorkloadExitedCleanly     = errors.New("gvx workload exited")
)

func main() {
	// Run sandbox children before Portal config, logging or identity setup.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "__gvx-info":
			os.Exit(runGVX([]string{"system", "info", "--format", "json"}))
		case "__gvx-run":
			os.Args[1] = "run"
			os.Exit(runGVX(os.Args[1:]))
		case "gvx-license":
			os.Args[1] = "license"
			os.Exit(runGVX(os.Args[1:]))
		}
	}
	zerolog.SetGlobalLevel(zerolog.InfoLevel)
	log.Logger = log.Output(zerolog.NewConsoleWriter())
	if err := cli.RunCommands(os.Args[1:], os.Stdout, os.Stderr, printRootUsage, map[string]cli.CommandFunc{
		"expose":  runExposeCommand,
		"connect": runConnectCommand,
		"agent":   runAgentCommand,
		"auth":    runAuthCommand,
		"list":    runListCommand,
		"update":  runUpdateCommand,
		"version": func(args []string) error {
			fmt.Fprintln(os.Stdout, types.ReleaseVersion)
			return nil
		},
		"help": cli.MakeHelpCommand(printRootUsage, []cli.HelpTopic{
			{Name: "expose", Usage: printExposeUsage},
			{Name: "connect", Usage: printConnectUsage},
			{Name: "agent", Usage: printAgentUsage},
			{Name: "auth", Usage: printAuthUsage},
			{Name: "list", Usage: printListUsage},
			{Name: "update", Usage: printUpdateUsage},
		}),
	}); err != nil {
		logger := log.Output(zerolog.ConsoleWriter{Out: os.Stderr})
		logger.Error().Err(err).Msg("portal tunnel exited with error")
		os.Exit(1)
	}
}

type exposeFlags struct {
	relayCSV       string
	tags           string
	httpRoutes     []string
	x402Options    []string
	gvx            string
	gvxEgress      string
	discovery      bool
	directLAN      bool
	banMITM        bool
	cache          bool
	cacheTTL       time.Duration
	healthAddr     string
	logFormat      string
	exitOnStdinEOF bool
}

func registerIdentityAuthFlags(fs *flag.FlagSet, cfg *tunnel.Config, flags *exposeFlags, env *cli.Env) {
	fs.StringVar(&flags.relayCSV, "relays", "", "Additional Portal relay server API URLs (comma-separated; scheme omitted defaults to https)")
	fs.BoolVar(&flags.discovery, "discovery", true, "Include bootstrap relays, relay discovery and public Direct Connect networks")
	env.Bool(fs, &cfg.Overlay, "overlay", false, "Prefer IVNP overlay transport when available", "OVERLAY_ENABLED")
	env.Bool(fs, &cfg.OverlayRequire, "overlay-require", false, "Require IVNP overlay transport (fail closed; never fall back to direct reverse transport)", "OVERLAY_REQUIRE")
	env.Bool(fs, &cfg.Direct, "direct", false, "Enable parallel IVNP Direct Connect listener alongside the tunnel (does not alter the HTTPS relay path)", "DIRECT_ENABLED")
	env.Bool(fs, &cfg.DirectRelayedOnly, "direct-relayed-only", false, "Restrict Direct Connect to relayed IVNP paths (disables 0-hop and LAN shortcuts)", "DIRECT_RELAYED_ONLY")
	env.Bool(fs, &flags.directLAN, "direct-lan", true, "Allow 0-hop local LAN direct discovery for Direct Connect (ignored with --direct-relayed-only)", "DIRECT_LAN")
	env.String(fs, &cfg.DirectListen, "direct-listen", "", "Optional bind address (host:port) for Direct Connect IVNP transport", "DIRECT_LISTEN")
	env.String(fs, &cfg.DirectStateDir, "direct-state-dir", "", "Persistent state directory for Direct Connect IVNP identity and NetDB", "DIRECT_STATE_DIR")
	env.String(fs, &cfg.DirectParticipation, "direct-participation", "", "Direct Connect IVNP transit participation: off (default), light, warm, or contributor", "DIRECT_PARTICIPATION")
	env.String(fs, &cfg.DirectMeshConfig, "direct-mesh-config", "", "Optional dedicated IVNP mesh JSON file for Direct Connect", "DIRECT_MESH_CONFIG")
	env.Bool(fs, &flags.banMITM, "ban-mitm", false, "Ban relay when the MITM self-probe detects TLS termination", "BAN_MITM")
	env.String(fs, &cfg.IdentityPath, "identity-path", "identity.json", "identity json file path", "IDENTITY_PATH")
	env.String(fs, &cfg.IdentityJSON, "identity-json", "", "identity json payload kept in memory; takes precedence over --identity-path", "IDENTITY_JSON")
	fs.StringVar(&cfg.Name, "name", "", "Select a service and request a short URL (single DNS label, maximum 63 ASCII characters); overrides the identity's saved name without changing the file; omitted uses a legacy saved name or a random name for Keyless HTTP, and the unnamed service for Local TLS or raw TCP/UDP; required for Keyless HTTP replicas")
	fs.StringVar(&cfg.Description, "description", "", "Service description metadata")
	fs.StringVar(&flags.tags, "tags", "", "Service tags metadata (comma-separated)")
	fs.StringVar(&cfg.Owner, "owner", "", "Service owner metadata")
	fs.StringVar(&cfg.Thumbnail, "thumbnail", "", "Service thumbnail URL metadata")
	fs.BoolVar(&cfg.Hide, "hide", false, "Hide service from relay listing screens")
	fs.StringVar(&cfg.Provider, "auth", "", "Protect HTTP application access with siwe, credential, oidc, saml, or email authentication")
	cli.RepeatedStringFlag(fs, &cfg.Allow, "auth-allow", "Principal allowed to sign in with siwe (Ethereum wallet) or credential (subject); repeat to allow multiple principals (empty allows any valid principal). oidc and saml also read it, as --auth-email-list")
	cli.RepeatedStringFlag(fs, &cfg.EmailList, "auth-email-list", "Who may sign in with oidc, saml, or email: an email address, an @domain, or, for oidc and saml, sub:<subject>; repeat to allow multiple entries (at least one is required)")
	fs.BoolVar(&cfg.IdentityHeaders, "auth-identity-headers", false, "Send authenticated X-Portal-User and X-Portal-Auth headers to HTTP upstreams")
	env.String(fs, &cfg.IdentityProof, "auth-identity-proof", "", "Secret sent as X-Portal-Proof with the identity headers so the upstream can verify they came from Portal (at least 16 visible ASCII characters; requires --auth-identity-headers). Pass it by environment variable, not on the command line, because process lists show arguments", "AUTH_IDENTITY_PROOF")
	env.String(fs, &cfg.OIDCIssuerURL, "auth-oidc-issuer", "", "OIDC issuer URL for --auth oidc", "AUTH_OIDC_ISSUER")
	env.String(fs, &cfg.OIDCClientID, "auth-oidc-client-id", "", "OIDC client ID for --auth oidc", "AUTH_OIDC_CLIENT_ID")
	env.String(fs, &cfg.OIDCClientSecret, "auth-oidc-client-secret", "", "Optional OIDC client secret for --auth oidc", "AUTH_OIDC_CLIENT_SECRET")
	env.String(fs, &cfg.SAMLMetadataURL, "auth-saml-metadata-url", "", "SAML identity provider metadata URL for --auth saml (or use --auth-saml-metadata-file)", "AUTH_SAML_METADATA_URL")
	env.String(fs, &cfg.SAMLMetadataFile, "auth-saml-metadata-file", "", "SAML identity provider metadata file for --auth saml, for an identity provider that publishes no metadata URL", "AUTH_SAML_METADATA_FILE")
	env.String(fs, &cfg.SAMLEntityID, "auth-saml-entity-id", "", "SAML service provider entity ID for --auth saml (default https://<host>/_portal/auth/saml/metadata)", "AUTH_SAML_ENTITY_ID")
	env.String(fs, &cfg.SAMLSubjectAttribute, "auth-saml-subject-attribute", "", "SAML attribute that names the visitor for --auth saml, such as email (default: the NameID)", "AUTH_SAML_SUBJECT_ATTRIBUTE")
	env.String(fs, &cfg.SMTPAddr, "auth-smtp-addr", "", "SMTP server host:port that sends the login links of --auth email (port 465 uses TLS; any other port requires STARTTLS, except on localhost, 127.0.0.1, or ::1)", "AUTH_SMTP_ADDR")
	env.String(fs, &cfg.SMTPUsername, "auth-smtp-username", "", "Optional SMTP username for --auth email; requires --auth-smtp-password", "AUTH_SMTP_USERNAME")
	env.String(fs, &cfg.SMTPPassword, "auth-smtp-password", "", "SMTP password for --auth email. Pass it by environment variable, not on the command line, because process lists show arguments", "AUTH_SMTP_PASSWORD")
	env.String(fs, &cfg.SMTPFrom, "auth-smtp-from", "", "Fixed sender address of the login links of --auth email, such as \"Portal <login@example.com>\"", "AUTH_SMTP_FROM")
}

func registerPaymentTransportFlags(fs *flag.FlagSet, cfg *tunnel.Config, flags *exposeFlags, env *cli.Env) {
	fs.StringVar(&cfg.PayTo, "x402-pay-to", "", "Payment recipient address for this tunnel")
	fs.BoolVar(&cfg.Testnet, "x402-testnet", false, "Use the testnet for x402 payments when --x402-network is omitted; default is Sui mainnet")
	fs.StringVar(&cfg.Network, "x402-network", "", "x402 CAIP-2 network supported by the x402-facilitator paywall, such as sui:mainnet, sui:testnet, casper:casper, casper:casper-test, or nano:mainnet; default is Sui")
	fs.StringVar(&cfg.Asset, "x402-asset", "", "Payment asset where the network needs one named, such as the Casper wCSPR contract hash")
	cli.RepeatedStringFlag(fs, &cfg.Endpoints, "x402-endpoint", "x402 chain RPC or hosted facilitator endpoint; repeat for Sui RPC fallback, while Casper uses the first facilitator endpoint and Nano verifies each payment on every listed RPC node (at least two)")
	env.String(fs, &cfg.FacilitatorToken, "x402-facilitator-token", "", "Casper facilitator authorization token", "CSPR_CLOUD_API_KEY")
	cli.RepeatedStringFlag(fs, &flags.x402Options, "x402-option", "Network-specific x402 option in KEY=VALUE form, passed to the facilitator unchanged, such as nano_claims_file=/var/lib/portal/claims.jsonl or nano_require_binding=true; repeatable; an option the network does not support is an error")
	cli.RepeatedStringFlag(fs, &flags.httpRoutes, "http-route", "HTTP route mapping in PATH=UPSTREAM [METHOD[,METHOD...]:PAYMENT_AMOUNT] form; repeat to aggregate multiple local HTTP services behind one public URL")
	cli.RepeatedStringFlag(fs, &cfg.StripRequestHeaders, "strip-request-header", "Client request header removed before proxied HTTP forwards it upstream; repeat for multiple headers; case-insensitive; applies to HTTP and WebSocket upgrades; Host and X-Forwarded-Proto are rejected; the tunnel always replaces or removes X-Forwarded-For, X-Forwarded-Host, and X-Forwarded-Prefix itself; requires a proxied HTTP target (<target>, --gvx, or --http-route); incompatible with --serve")
	fs.StringVar(&cfg.Serve, "serve", "", "Serve a local static site: pass a directory (served with index.html) or an HTML file (its folder is served with that file as the SPA/CSR entry). Unknown paths fall back to the entry file")
	fs.StringVar(&flags.gvx, "gvx", "", "Run an isolated OCI image or Linux ELF64 binary via rungvx and expose its guest HTTP <port> on host loopback; public and listed by default unless --auth or --hide is set; incompatible with --serve, --http-route, --cache, --tcp, --udp, and non-port targets")
	fs.StringVar(&flags.gvxEgress, "gvx-egress", gvx.EgressNAT, "Guest outbound network policy for --gvx: nat (default, LAN-isolated NAT allowing public internet egress and DNS) or deny (deny all guest outbound traffic and DNS while preserving the loopback forward)")
	fs.BoolVar(&flags.cache, "cache", false, "Allow selected relays to store --serve content and terminate browser TLS; cached responses lose end-to-end TLS to this client")
	fs.DurationVar(&flags.cacheTTL, "cache-ttl", 0, "Requested offline cache lifetime, clamped by the relay; 0 uses relay policy (requires --cache)")
	env.Bool(fs, &cfg.UDPEnabled, "udp", false, "Enable public UDP relay in addition to the default TCP relay", "UDP_ENABLED")
	env.String(fs, &cfg.UDPAddr, "udp-addr", "", "Local UDP target address for relayed datagrams (host:port or port only); defaults to the target when --udp is enabled", "UDP_ADDR")
	env.Bool(fs, &cfg.TCPEnabled, "tcp", false, "Request a dedicated TCP port on the relay for raw TCP services (no TLS; e.g., Minecraft, game servers)", "TCP_ENABLED")
	env.Int(fs, &cfg.MaxActiveRelays, "max-active-relays", discovery.DefaultMaxActiveRelays, nil, "Maximum auto-selected public relays to keep connected", "MAX_ACTIVE_RELAYS")
	fs.StringVar(&flags.healthAddr, "health-addr", "", "Optional address (host:port) for GET /healthz (process liveness, not relay readiness)")
	fs.BoolVar(&cfg.Inspect, "inspect", false, "Inspect HTTP traffic using an ephemeral localhost-only UI; selected headers only, no bodies by default")
	fs.BoolVar(&cfg.InspectBodies, "inspect-bodies", false, "Capture up to 8 KiB of each HTTP request/response body in memory; bodies may contain secrets (requires --inspect)")
	fs.StringVar(&flags.logFormat, "log-format", "text", "Log output format: text (default human-readable console) or json (one structured JSON log record per line on stdout; integrations filter relay lifecycle records by event=relay_status)")
	fs.BoolVar(&flags.exitOnStdinEOF, "exit-on-stdin-eof", false, "Stop when the caller-owned stdin pipe closes; requires a pipe or socket, ignores bytes, and uses normal tunnel shutdown")
}

func registerExposeFlags(fs *flag.FlagSet, cfg *tunnel.Config, flags *exposeFlags) *cli.Env {
	fs.BoolVar(&cfg.Replica, "replica", false, "Join HTTP replicas sharing this service identity key; requires a supporting relay; excludes dedicated TCP/UDP ports, relay cache, overlay, email/SAML authentication, and Nano payments")
	fs.BoolVar(&cfg.TLSAuto, "tls-auto", false, "Obtain and renew exact service.address certificates; canonical TLS never falls back to Keyless")
	fs.StringVar(&cfg.TLSStateDir, "tls-state-dir", "", "Persistent certificate/key directory for --tls-auto (default identity path plus .tls; required with --identity-json)")
	fs.BoolVar(&cfg.TLSRequireLocal, "tls-require-local", false, "Require relay support for the Local TLS namespace; reject legacy-only relays")
	fs.StringVar(&cfg.TLSCert, "tls-cert", "", "Tenant certificate chain PEM file; requires --tls-key and never falls back to relay signing")
	fs.StringVar(&cfg.TLSKey, "tls-key", "", "Tenant private key PEM file; requires --tls-cert")
	fs.StringVar(&cfg.TLSMonitorStateDir, "tls-monitor-state-dir", "", "Enable evaluation-only certificate monitoring and persist evidence here; sends hostname queries to public DNS and CertSpotter")
	fs.StringVar(&cfg.TLSMonitorBaseline, "tls-monitor-baseline", "", "Operator-managed CAA/SPKI baseline JSON file; requires --tls-monitor-state-dir")
	fs.StringVar(&cfg.TLSMonitorDNSResolver, "tls-monitor-dns-resolver", "", "Independent DNS resolver IP:port (default 1.1.1.1:53); requires --tls-monitor-state-dir")
	env := cli.NewEnv(os.Environ())
	registerIdentityAuthFlags(fs, cfg, flags, env)
	registerPaymentTransportFlags(fs, cfg, flags, env)
	return env
}

func configureLogFormat(format string) error {
	switch format {
	case "", "text":
		return nil
	case "json":
		log.Logger = zerolog.New(os.Stdout).With().Timestamp().Logger()
		return nil
	default:
		return fmt.Errorf("--log-format %q: supported values are text and json", format)
	}
}

func parseExposeCommand(args []string) (tunnel.Config, exposeFlags, *gvx.Config, error) {
	var cfg tunnel.Config
	var flags exposeFlags
	exposeArgs, guestArgs, hasDashDash := gvx.SplitArgs(args)
	fs := cli.NewFlagSet("expose", printExposeUsage)
	env := registerExposeFlags(fs, &cfg, &flags)
	if err := cli.ParseFlagSet(fs, exposeArgs, printExposeUsage); err != nil {
		return tunnel.Config{}, exposeFlags{}, nil, err
	}
	if err := env.Err(); err != nil {
		return tunnel.Config{}, exposeFlags{}, nil, err
	}
	gvxCfg, err := applyExposeTargetFlags(fs, &cfg, flags, fs.Args(), guestArgs, hasDashDash)
	if err != nil {
		return tunnel.Config{}, exposeFlags{}, nil, err
	}
	cfg, err = tunnelConfigFromExposeFlags(fs, cfg, flags)
	if err != nil {
		return tunnel.Config{}, exposeFlags{}, nil, err
	}
	return cfg, flags, gvxCfg, nil
}

func applyExposeTargetFlags(fs *flag.FlagSet, cfg *tunnel.Config, flags exposeFlags, posArgs, guestArgs []string, hasDashDash bool) (*gvx.Config, error) {
	var gvxVisited, gvxEgressVisited bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "gvx":
			gvxVisited = true
		case "gvx-egress":
			gvxEgressVisited = true
		}
	})
	if !gvxVisited {
		if gvxEgressVisited {
			return nil, errGvxEgressRequiresGvx
		}
		if hasDashDash {
			return nil, errGvxGuestArgsRequireGvx
		}
		var err error
		cfg.TargetAddr, err = cli.OptionalSingleArg(posArgs, "target")
		return nil, err
	}
	if cfg.TCPEnabled || cfg.UDPEnabled {
		return nil, errGvxIncompatibleWithRaw
	}
	rawPort, err := cli.OptionalSingleArg(posArgs, "port")
	if err != nil {
		return nil, err
	}
	parsed, err := gvx.ParseConfig(flags.gvx, flags.gvxEgress, rawPort, gvxEgressVisited, guestArgs, hasDashDash)
	if err != nil {
		return nil, err
	}
	cfg.TargetAddr = "http://127.0.0.1:1"
	return &parsed, nil
}

func runExposeCommand(args []string) error {
	installer.StartUpdateCheck(types.ReleaseVersion)

	cfg, flags, gvxCfg, err := parseExposeCommand(args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		printExposeUsage(os.Stderr)
		return err
	}
	if err := configureLogFormat(flags.logFormat); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT)
	defer stop()
	if flags.exitOnStdinEOF {
		info, err := os.Stdin.Stat()
		if err != nil {
			return fmt.Errorf("inspect stdin: %w", err)
		}
		// Node.js and other runtimes pass Unix socketpairs as piped stdin.
		if info.Mode()&(os.ModeNamedPipe|os.ModeSocket) == 0 {
			return errStdinPipeRequired
		}
		go func() {
			// Only pipe ownership controls lifetime; bytes are not commands.
			if _, err := io.Copy(io.Discard, os.Stdin); err != nil && ctx.Err() == nil {
				log.Warn().Err(err).Msg("stdin pipe read failed; stopping tunnel")
			}
			stop()
		}()
	}

	if flags.healthAddr != "" {
		health, err := startHealthServer(ctx, flags.healthAddr)
		if err != nil {
			return err
		}
		defer health.Close()
	}

	var workload *gvx.Workload
	if gvxCfg != nil {
		workload, err = gvx.Start(ctx, *gvxCfg)
		if err != nil {
			if flags.exitOnStdinEOF && ctx.Err() != nil {
				return nil
			}
			return err
		}
		defer workload.Close()
		cfg.TargetAddr = workload.UpstreamURL()
	}

	runtime, err := tunnel.Start(ctx, cfg)
	if err != nil {
		if flags.exitOnStdinEOF && ctx.Err() != nil {
			return nil
		}
		return err
	}
	defer runtime.Close()
	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	if workload != nil {
		go func() {
			select {
			case <-runCtx.Done():
			case <-workload.Done():
				cancel(cmp.Or(workload.ExitErr(), errWorkloadExitedCleanly))
			}
		}()
	}
	if !flags.discovery && runtime.Exposure != nil {
		// Without discovery the relay set never changes, so a failed relay stays
		// failed. Exit once every relay has failed so a supervisor sees it.
		go func() { cancel(waitRelaysFailed(runCtx, runtime.Exposure)) }()
	}
	err = runtime.Run(runCtx)
	if ctx.Err() == nil {
		cause := context.Cause(runCtx)
		if errors.Is(cause, errWorkloadExitedCleanly) {
			cause = nil
		}
		err = errors.Join(cause, err)
	}
	return err
}

// waitRelaysFailed returns the relay errors once every relay has failed. A
// failed relay's listener has stopped; only a relay set change starts another.
func waitRelaysFailed(ctx context.Context, exposure *sdk.Exposure) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-exposure.Updates():
		}
		var failed error
		for _, relay := range exposure.Relays() {
			if relay.State != sdk.RelayFailed {
				failed = nil
				break
			}
			failed = errors.Join(failed, fmt.Errorf("relay %s: %w", relay.RelayURL, relay.Err))
		}
		if failed != nil {
			return fmt.Errorf("every relay failed: %w", failed)
		}
	}
}

func startHealthServer(ctx context.Context, addr string) (*http.Server, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen for health checks: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Info().Str("health_addr", ln.Addr().String()).Msg("health server listening")
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error().Err(err).Msg("health server error")
		}
	}()
	return srv, nil
}

func tunnelConfigFromExposeFlags(fs *flag.FlagSet, cfg tunnel.Config, flags exposeFlags) (tunnel.Config, error) {
	if !flags.cache && flags.cacheTTL != 0 {
		return tunnel.Config{}, errCacheTTLRequiresCache
	}
	for _, raw := range flags.httpRoutes {
		route, err := tunnel.ParseHTTPRoute(raw)
		if err != nil {
			return tunnel.Config{}, fmt.Errorf("--http-route %q: %w", raw, err)
		}
		cfg.HTTPRoutes = append(cfg.HTTPRoutes, route)
	}
	for _, raw := range flags.x402Options {
		key, value, err := gateway.ParseX402Option(raw)
		if err != nil {
			return tunnel.Config{}, fmt.Errorf("--x402-option: %w", err)
		}
		if cfg.Options == nil {
			cfg.Options = make(map[string]string)
		}
		cfg.Options[key] = value
	}
	cfg.RelayURLs = utils.SplitCSV(flags.relayCSV)
	cfg.Tags = utils.SplitCSV(flags.tags)
	cfg.Discovery = &flags.discovery
	if strings.TrimSpace(os.Getenv("DIRECT_LAN")) != "" {
		cfg.DirectLAN = &flags.directLAN
	}
	cfg.BanMITM = &flags.banMITM
	if flags.cache {
		cfg.Cache = &tunnel.CacheConfig{TTL: flags.cacheTTL}
	}
	var oidcFlagGiven, samlFlagGiven, emailFlagGiven, proofFlagGiven, udpAddrFlagGiven bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "direct-lan" {
			cfg.DirectLAN = &flags.directLAN
		}
		oidcFlagGiven = oidcFlagGiven || strings.HasPrefix(f.Name, "auth-oidc-")
		samlFlagGiven = samlFlagGiven || strings.HasPrefix(f.Name, "auth-saml-")
		emailFlagGiven = emailFlagGiven || strings.HasPrefix(f.Name, "auth-smtp-")
		proofFlagGiven = proofFlagGiven || f.Name == "auth-identity-proof"
		udpAddrFlagGiven = udpAddrFlagGiven || f.Name == "udp-addr"
	})
	provider := strings.ToLower(strings.TrimSpace(cfg.Provider))
	if provider != appauth.ProviderOIDC && !oidcFlagGiven {
		cfg.OIDCConfig = appauth.OIDCConfig{}
	}
	if provider != appauth.ProviderSAML && !samlFlagGiven {
		cfg.SAMLConfig = appauth.SAMLConfig{}
	}
	if provider != appauth.ProviderEmail && !emailFlagGiven {
		cfg.EmailConfig = appauth.EmailConfig{}
	}
	if !cfg.IdentityHeaders && !proofFlagGiven {
		cfg.IdentityProof = ""
	}
	if !cfg.UDPEnabled && !udpAddrFlagGiven {
		cfg.UDPAddr = ""
	}
	return cfg.Resolve()
}

func runAuthCommand(args []string) error {
	env := cli.NewEnv(os.Environ())
	if len(args) == 0 || args[0] != "issue" {
		printAuthUsage(os.Stderr)
		return errAuthSubcommandMustBeIssue
	}
	var subject, identityPath, identityJSON string
	var expires time.Duration
	fs := cli.NewFlagSet("auth issue", printAuthUsage)
	fs.StringVar(&subject, "subject", "", "Subject granted access")
	fs.DurationVar(&expires, "expires", 30*24*time.Hour, "Credential lifetime")
	env.String(fs, &identityPath, "identity-path", "identity.json", "Existing tunnel identity json file path", "IDENTITY_PATH")
	env.String(fs, &identityJSON, "identity-json", "", "Existing tunnel identity json payload", "IDENTITY_JSON")
	host, err := parseRunAuthCommandHost(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := env.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(subject) == "" {
		return errSubjectIsRequired
	}
	if expires <= 0 {
		return errExpiresMustBePositive
	}
	tunnelIdentity, err := identity.LoadExisting(identityPath, identityJSON)
	if err != nil {
		return fmt.Errorf("load tunnel identity: %w", err)
	}
	credential, redeemURL, err := issueRunAuthCommandCredential(tunnelIdentity, host, subject, expires)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "Credential: %s\nRedeem URL: %s\n", credential, redeemURL)
	return nil
}

func parseRunAuthCommandHost(fs *flag.FlagSet, args []string) (string, error) {
	if err := cli.ParseFlagSet(fs, args[1:], printAuthUsage); err != nil {
		return "", err
	}
	host, err := cli.OptionalSingleArg(fs.Args(), "tunnel")
	if err != nil || host == "" {
		printAuthUsage(os.Stderr)
		if err != nil {
			return "", err
		}
		return "", errTunnelIsRequired
	}
	return host, nil
}

func issueRunAuthCommandCredential(tunnelIdentity types.Identity, host, subject string, expires time.Duration) (string, string, error) {
	credential, err := appauth.IssueCredential(tunnelIdentity, host, subject, time.Now().UTC().Add(expires))
	if err != nil {
		return "", "", err
	}
	redeemURL, err := appauth.CredentialRedeemURL(host, credential)
	if err != nil {
		return "", "", err
	}
	return credential, redeemURL, nil
}

func runUpdateCommand(args []string) error {
	var version string
	fs := cli.NewFlagSet("update", printUpdateUsage)
	fs.StringVar(&version, "version", "", "Release version to install; defaults to latest")

	if err := cli.ParseFlagSet(fs, args, printUpdateUsage); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := cli.RequireNoArgs(fs.Args(), "update"); err != nil {
		printUpdateUsage(os.Stderr)
		return err
	}

	if err := installer.UpdateCurrentBinary(version); err != nil {
		return err
	}

	fmt.Fprintln(os.Stderr, "Updated portal.")
	return nil
}

type listFlags struct {
	relayCSV      string
	defaultRelays bool
}

func runListCommand(args []string) error {
	installer.StartUpdateCheck(types.ReleaseVersion)

	flags := listFlags{}
	fs := cli.NewFlagSet("list", printListUsage)

	fs.StringVar(&flags.relayCSV, "relays", "", "Additional Portal relay server API URLs (comma-separated; scheme omitted defaults to https)")
	fs.BoolVar(&flags.defaultRelays, "default-relays", true, "Include bootstrap relays")

	if err := cli.ParseFlagSet(fs, args, printListUsage); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := cli.RequireNoArgs(fs.Args(), "list"); err != nil {
		printListUsage(os.Stderr)
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	relayInputs := utils.SplitCSV(flags.relayCSV)

	relayURLs, err := discovery.ResolveRelayURLs(relayInputs, flags.defaultRelays)
	if err != nil {
		return fmt.Errorf("resolve relay urls: %w", err)
	}
	if len(relayURLs) == 0 {
		return errNoRelayURLsConfigured
	}

	versions := make([]string, len(relayURLs))
	var wg sync.WaitGroup
	wg.Add(len(relayURLs))
	for i, u := range relayURLs {
		go func(idx int, url string) {
			defer wg.Done()
			versions[idx] = fetchRelayVersion(ctx, url)
		}(i, u)
	}
	wg.Wait()

	table := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "RELAY\tVERSION")
	for i, relayURL := range relayURLs {
		ver := versions[i]
		ver = cmp.Or(ver, "unknown")
		fmt.Fprintf(table, "%s\t%s\n", relayURL, ver)
	}
	return table.Flush()
}

var listHTTPClient = utils.NewHTTPClient(utils.WithHTTPTimeout(3 * time.Second))

func fetchRelayVersion(ctx context.Context, relayURL string) string {
	baseURL, err := url.Parse(relayURL)
	if err != nil {
		return ""
	}
	var domain types.DomainResponse
	if err := utils.HTTPDoAPIPath(ctx, listHTTPClient, baseURL, http.MethodGet, types.PathSDKDomain, nil, nil, &domain); err != nil {
		return ""
	}
	return domain.ReleaseVersion
}

func printRootUsage(w io.Writer) {
	cli.WriteCommandUsage(w,
		[]string{
			"portal expose [flags] <target>",
			"portal expose [flags] <port> --gvx <image-or-elf> [-- <cmd> [args...]]",
			"portal expose [flags] --http-route \"PATH=UPSTREAM [METHOD[,METHOD...]:PAYMENT_AMOUNT]\" [...]",
			"portal connect [flags] <portal-url | name:0xaddr | 0xaddr | direct-statement | b32.i2p[:port]>",
			"portal agent run [flags]",
			"portal auth issue [flags] <host>",
			"portal agent dashboard [flags]",
			"portal agent stop [flags]",
			"portal agent restart [flags]",
			"portal list [flags]",
			"portal update [flags]",
			"portal gvx-license [-list]",
			"portal version",
		},
		[]string{
			"portal expose 3000",
			"portal expose 80 --gvx nginx:alpine --name my-app",
			"portal connect https://my-app.gosunuts.xyz --listen 127.0.0.1:8080",
			"portal expose 3000 --auth siwe",
			"portal expose 3000 --auth credential",
			"portal expose 3000 --auth oidc --auth-oidc-issuer https://accounts.google.com --auth-oidc-client-id <id> --auth-email-list alice@example.com",
			"portal expose 3000 --auth saml --auth-saml-metadata-url https://idp.example/realms/main/protocol/saml/descriptor --auth-email-list @example.com",
			"portal expose 3000 --auth email --auth-smtp-addr smtp.gmail.com:587 --auth-smtp-username me@gmail.com --auth-smtp-from me@gmail.com --auth-email-list alice@example.com   # with AUTH_SMTP_PASSWORD in the environment",
			"portal auth issue gentle-puffin-jam.gosunuts.xyz --subject alice --expires 720h",
			"portal expose localhost:8080 --name my-app",
			"portal expose --http-route /api=http://127.0.0.1:3001 --http-route /=http://127.0.0.1:5173 --name my-app",
			"portal expose --http-route \"/paid=http://127.0.0.1:3001 GET:0.01\" --http-route /=http://127.0.0.1:5173 --x402-pay-to 0x...",
			"portal expose --http-route \"/paid=http://127.0.0.1:3001 GET:0.01\" --x402-network casper:casper-test --x402-asset hash-... --x402-pay-to account-hash-...",
			"portal agent run",
			"portal agent dashboard",
			"portal agent stop",
			"portal agent restart",
			"portal expose 3000 --udp --udp-addr 127.0.0.1:5353",
			"portal list",
			"portal update",
			"portal update --version v2.1.7",
			"portal version",
		},
	)
}

func printExposeUsage(w io.Writer) {
	if w == nil {
		return
	}
	cli.WriteCommandUsage(w,
		[]string{
			"portal expose [flags] <target>",
			"portal expose [flags] <port> --gvx <image-or-elf> [-- <cmd> [args...]]",
			"portal expose [flags] --serve <dir|file.html>",
			"portal expose [flags] --http-route \"PATH=UPSTREAM [METHOD[,METHOD...]:PAYMENT_AMOUNT]\" [...]",
		},
		[]string{
			"portal expose 3000",
			"portal expose 80 --gvx nginx:alpine --name my-app",
			"portal expose 80 --gvx nginx:alpine --gvx-egress deny --auth credential --hide",
			"portal expose 3000 --auth siwe",
			"portal expose localhost:8080 --name my-app",
			"portal expose --serve ./dist",
			"portal expose --http-route /api=3001 --http-route /=5173",
			"portal expose localhost:25565 --tcp",
			"portal expose 3000 --overlay",
			"portal expose 3000 --direct",
			"portal connect https://my-app.gosunuts.xyz --listen 127.0.0.1:8080",
		},
	)
	fs := cli.NewFlagSet("expose", nil)
	registerExposeFlags(fs, &tunnel.Config{}, &exposeFlags{})
	common := flag.NewFlagSet("Common flags", flag.ContinueOnError)
	advanced := flag.NewFlagSet("Advanced flags", flag.ContinueOnError)
	fs.VisitAll(func(f *flag.Flag) {
		group := advanced
		switch f.Name {
		case "name", "relays", "discovery", "overlay", "overlay-require", "direct", "direct-relayed-only", "http-route", "serve", "gvx", "tcp", "udp",
			"auth", "auth-allow", "auth-email-list", "x402-pay-to", "ban-mitm", "identity-path":
			group = common
		}
		group.Var(f.Value, f.Name, f.Usage)
		group.Lookup(f.Name).DefValue = f.DefValue
	})
	for _, group := range []*flag.FlagSet{common, advanced} {
		fmt.Fprintf(w, "\n%s:\n", group.Name())
		group.SetOutput(w)
		group.PrintDefaults()
	}
	cli.WriteHelpSection(w, "Sandbox (--gvx)", []string{
		"Uses the built-in gvx runtime in a separate process (unprivileged, LAN-isolated, no host mounts); no rungvx install needed",
		"Public and listed on discovered relays by default; add --auth to restrict visitors, --hide to unlist, and --gvx-egress deny to block guest internet/DNS egress",
	})
	cli.WriteHelpSection(w, "Loopback", []string{
		"portal expose 127.0.0.1:8080 --identity-path /absolute/path/outside/repo/identity.json --relays https://127.0.0.1:8443 --discovery=false",
		"the local relay must advertise the same origin clients dial: PORTAL_URL=https://127.0.0.1:8443",
	})
	cli.WriteHelpSection(w, "Ready", []string{
		"On success the process logs a line starting with: service ready at",
		"Integrations: --log-format json emits structured relay_status log records on stdout",
	})
}

func printAuthUsage(w io.Writer) {
	env := cli.NewEnv(nil)
	cli.WriteCommandUsage(w, []string{"portal auth issue [flags] <host>"}, []string{"portal auth issue gentle-puffin-jam.gosunuts.xyz --subject alice --expires 720h"})
	fs := cli.NewFlagSet("auth issue", nil)
	var subject, identityPath, identityJSON string
	var expires time.Duration
	fs.StringVar(&subject, "subject", "", "Subject granted access")
	fs.DurationVar(&expires, "expires", 30*24*time.Hour, "Credential lifetime")
	env.String(fs, &identityPath, "identity-path", "identity.json", "Existing tunnel identity json file path", "IDENTITY_PATH")
	env.String(fs, &identityJSON, "identity-json", "", "Existing tunnel identity json payload", "IDENTITY_JSON")
	cli.WriteFlagDefaults(w, fs)
}

func printListUsage(w io.Writer) {
	cli.WriteCommandUsage(w,
		[]string{
			"portal list [flags]",
		},
		[]string{
			"portal list",
			"portal list --relays https://portal.example.com --default-relays=false",
		},
	)
	fs := cli.NewFlagSet("list", nil)
	var flags listFlags
	fs.StringVar(&flags.relayCSV, "relays", "", "Additional Portal relay server API URLs (comma-separated; scheme omitted defaults to https)")
	fs.BoolVar(&flags.defaultRelays, "default-relays", true, "Include bootstrap relays")
	cli.WriteFlagDefaults(w, fs)
}

func printUpdateUsage(w io.Writer) {
	cli.WriteCommandUsage(w,
		[]string{
			"portal update [flags]",
		},
		[]string{
			"portal update",
			"portal update --version v2.1.9",
		},
	)
	fs := cli.NewFlagSet("update", nil)
	var version string
	fs.StringVar(&version, "version", "", "Release version to install; defaults to latest")
	cli.WriteFlagDefaults(w, fs)
}
