package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/cmd/internal/cli"
	"github.com/gosuda/portal-tunnel/v2/portal/direct"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
)

type connectFlags struct {
	listenAddr    string
	relayedOnly   bool
	lan           bool
	inboundDirect bool
	ivnpListen    string
	stateDir      string
	participation string
	hops          int
	i2pFallback   bool
	meshConfig    string
	logFormat     string
}

func registerConnectFlags(fs *flag.FlagSet, flags *connectFlags, env *cli.Env) {
	fs.StringVar(&flags.listenAddr, "listen", "127.0.0.1:0", "Local TCP listen address to forward to the remote Direct Connect service")
	env.Bool(fs, &flags.relayedOnly, "relayed-only", false, "Disable 0-hop direct and LAN shortcuts; use relayed IVNP hops only", "DIRECT_RELAYED_ONLY")
	env.Bool(fs, &flags.lan, "lan", true, "Enable 0-hop local LAN direct discovery (ignored with --relayed-only)", "DIRECT_LAN")
	fs.BoolVar(&flags.inboundDirect, "enable-inbound-direct", false, "Open an inbound IVNP listener/AutoNAT for hole-punching instead of outbound-only client mode")
	env.String(fs, &flags.ivnpListen, "ivnp-listen", "", "Optional IVNP transport bind address (host:port)", "DIRECT_LISTEN")
	env.String(fs, &flags.stateDir, "state-dir", "", "Optional persistent IVNP state directory (NetDB cache and key)", "DIRECT_STATE_DIR")
	env.String(fs, &flags.participation, "participation", "", "IVNP participation mode: client (default outbound-only), off, light, warm, or contributor", "DIRECT_PARTICIPATION")
	fs.IntVar(&flags.hops, "hops", ivnpnet.DefaultOverlayHops, "IVNP hops per direction (1-3)")
	fs.BoolVar(&flags.i2pFallback, "i2p-fallback", false, "Enable public I2P (netId=2) as a non-contributing staggered fallback network")
	env.String(fs, &flags.meshConfig, "mesh-config", "", "Optional dedicated IVNP mesh JSON configuration file", "DIRECT_MESH_CONFIG")
	fs.StringVar(&flags.logFormat, "log-format", "text", "Log output format: text or json")
}

func runConnectCommand(args []string) error {
	var flags connectFlags
	fs := cli.NewFlagSet("connect", printConnectUsage)
	registerConnectFlags(fs, &flags, cli.NewEnv(os.Environ()))
	if err := cli.ParseFlagSet(fs, args, printConnectUsage); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	switch flags.logFormat {
	case "", "text", "json":
	default:
		return fmt.Errorf("--log-format %q: supported values are text and json", flags.logFormat)
	}
	if flags.logFormat == "json" {
		log.Logger = zerolog.New(os.Stdout).With().Timestamp().Logger()
	}
	if fs.NArg() != 1 {
		printConnectUsage(os.Stderr)
		return errors.New("connect requires exactly one target (<direct-statement | b32.i2p[:port]>)")
	}
	rawTarget := fs.Arg(0)
	target, err := direct.ParseTarget(rawTarget, time.Now().UTC())
	if err != nil {
		return err
	}
	part, err := ivnpnet.NormalizeParticipation(flags.participation)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT)
	defer stop()

	relayedOnly := flags.relayedOnly || target.RelayedOnly
	dialer, err := direct.NewDialer(ctx, direct.DialerConfig{
		StateDir:            flags.stateDir,
		Listen:              flags.ivnpListen,
		Participation:       part,
		LAN:                 flags.lan && !relayedOnly,
		RelayedOnly:         relayedOnly,
		EnableInboundDirect: flags.inboundDirect,
		I2PFallback:         flags.i2pFallback,
		Hops:                flags.hops,
		MeshConfigPath:      flags.meshConfig,
	})
	if err != nil {
		return err
	}
	defer func() {
		drainCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = dialer.Drain(drainCtx)
		cancel()
		_ = dialer.Close()
	}()

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", flags.listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", flags.listenAddr, err)
	}
	defer ln.Close()

	ev := log.Info().
		Str("event", "direct_forward_ready").
		Str("listen_addr", ln.Addr().String()).
		Str("target_destination", target.Destination).
		Str("target_stream_port", target.StreamPort).
		Bool("relayed_only", relayedOnly)
	if target.ExpectedAddress != "" {
		ev = ev.Str("verified_service_address", target.ExpectedAddress)
	}
	if target.Name != "" {
		ev = ev.Str("service_name", target.Name)
	}
	ev.Msg("direct connect forwarder listening")

	return dialer.ServeTCPForward(ctx, ln, target)
}

func printConnectUsage(w io.Writer) {
	if w == nil {
		return
	}
	cli.WriteCommandUsage(w,
		[]string{
			"portal connect [flags] <direct-statement | b32.i2p[:port]>",
		},
		[]string{
			"portal connect portal-direct-v1.... --listen 127.0.0.1:8080",
			"portal connect <destination>.b32.i2p --listen 127.0.0.1:25565",
			"portal connect portal-direct-v1.... --relayed-only --listen 127.0.0.1:8080",
		},
	)
	fs := cli.NewFlagSet("connect", nil)
	registerConnectFlags(fs, &connectFlags{}, cli.NewEnv(nil))
	cli.WriteFlagDefaults(w, fs)
}
