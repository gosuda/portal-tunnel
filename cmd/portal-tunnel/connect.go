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
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/cmd/internal/cli"
	"github.com/gosuda/portal-tunnel/v2/portal/direct"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

type connectFlags struct {
	listenAddr      string
	udp             bool
	udpListenAddr   string
	relayCSV        string
	defaultRelays   bool
	expectedAddress string
	relayedOnly     bool
	lan             bool
	inboundDirect   bool
	ivnpListen      string
	stateDir        string
	participation   string
	hops            int
	i2pFallback     bool
	meshConfig      string
	logFormat       string
}

func registerConnectFlags(fs *flag.FlagSet, flags *connectFlags, env *cli.Env) {
	fs.StringVar(&flags.listenAddr, "listen", "127.0.0.1:0", "Local listen address to forward to the remote Direct Connect service (TCP by default, or UDP with --udp)")
	fs.BoolVar(&flags.udp, "udp", false, "Forward UDP datagrams over IVNP Direct Connect UDP on --listen instead of TCP")
	fs.StringVar(&flags.udpListenAddr, "udp-listen", "", "Optional local UDP listen address to forward over IVNP Direct Connect UDP in parallel with TCP --listen (cannot be combined with --udp)")
	fs.StringVar(&flags.relayCSV, "relays", "", "Additional Portal relay API URLs (comma-separated) for resolving Portal addresses/names")
	fs.BoolVar(&flags.defaultRelays, "default-relays", true, "Include default Portal bootstrap relays when resolving 0x... / name:0x... targets")
	fs.StringVar(&flags.expectedAddress, "expected-address", "", "Pin expected Portal 0x... service identity address and verify it against the DirectStatement signature")
	env.Bool(fs, &flags.relayedOnly, "relayed-only", false, "Disable 0-hop direct and LAN shortcuts; use relayed IVNP hops only", "DIRECT_RELAYED_ONLY")
	env.Bool(fs, &flags.lan, "lan", false, "Enable 0-hop local LAN direct discovery (ignored with --relayed-only)", "DIRECT_LAN")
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
	env := cli.NewEnv(os.Environ())
	registerConnectFlags(fs, &flags, env)
	if err := cli.ParseFlagSet(fs, args, printConnectUsage); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := checkEnvIssues(env); err != nil {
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
	if flags.udp && strings.TrimSpace(flags.udpListenAddr) != "" {
		return errors.New("--udp and --udp-listen cannot be combined")
	}
	if fs.NArg() != 1 {
		printConnectUsage(os.Stderr)
		return errors.New("connect requires exactly one target (<portal-url | name:0xaddr | 0xaddr | direct-statement | b32.i2p[:port]>)")
	}
	rawTarget := fs.Arg(0)
	part, err := ivnpnet.NormalizeParticipation(flags.participation)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT)
	defer stop()

	target, err := direct.ResolveTarget(ctx, rawTarget, direct.ResolveOptions{
		Relays:          utils.SplitCSV(flags.relayCSV),
		DefaultRelays:   flags.defaultRelays,
		ExpectedAddress: flags.expectedAddress,
	})
	if err != nil {
		return err
	}

	enableUDP := flags.udp || strings.TrimSpace(flags.udpListenAddr) != ""
	var packetPort string
	if enableUDP {
		packetPort, err = direct.ResolvePacketPort(target)
		if err != nil {
			return err
		}
	}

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

	var (
		tcpLn   net.Listener
		udpConn net.PacketConn
	)
	if !flags.udp {
		tcpLn, err = (&net.ListenConfig{}).Listen(ctx, "tcp", flags.listenAddr)
		if err != nil {
			return fmt.Errorf("listen tcp %s: %w", flags.listenAddr, err)
		}
		defer tcpLn.Close()
	}
	if enableUDP {
		udpBind := strings.TrimSpace(flags.udpListenAddr)
		if flags.udp {
			udpBind = flags.listenAddr
		}
		udpConn, err = (&net.ListenConfig{}).ListenPacket(ctx, "udp", udpBind)
		if err != nil {
			return fmt.Errorf("listen udp %s: %w", udpBind, err)
		}
		defer udpConn.Close()
	}

	ev := log.Info().
		Str("event", "direct_forward_ready").
		Str("target_destination", target.Destination).
		Bool("relayed_only", relayedOnly)
	if tcpLn != nil {
		ev = ev.Str("listen_addr", tcpLn.Addr().String()).
			Str("target_stream_port", target.StreamPort)
	}
	if udpConn != nil {
		ev = ev.Str("listen_udp_addr", udpConn.LocalAddr().String()).
			Str("target_packet_port", packetPort)
	}
	if target.ExpectedAddress != "" {
		ev = ev.Str("verified_service_address", target.ExpectedAddress)
	}
	if target.Name != "" {
		ev = ev.Str("service_name", target.Name)
	}
	if target.ResolvedFromRelay != "" {
		ev = ev.Str("resolved_via_relay", target.ResolvedFromRelay)
	}
	ev.Msg("direct connect forwarder listening")

	switch {
	case tcpLn != nil && udpConn == nil:
		return dialer.ServeTCPForward(ctx, tcpLn, target)
	case tcpLn == nil && udpConn != nil:
		return dialer.ServeUDPForward(ctx, udpConn, target)
	default:
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		var (
			wg     sync.WaitGroup
			tcpErr error
			udpErr error
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			tcpErr = dialer.ServeTCPForward(runCtx, tcpLn, target)
			cancel()
		}()
		go func() {
			defer wg.Done()
			udpErr = dialer.ServeUDPForward(runCtx, udpConn, target)
			cancel()
		}()
		wg.Wait()
		if ctx.Err() != nil {
			return nil
		}
		return errors.Join(tcpErr, udpErr)
	}
}

func printConnectUsage(w io.Writer) {
	if w == nil {
		return
	}
	cli.WriteCommandUsage(w,
		[]string{
			"portal connect [flags] <portal-url | name:0xaddr | 0xaddr | direct-statement | b32.i2p[:port]>",
		},
		[]string{
			"portal connect https://my-app.gosunuts.xyz --listen 127.0.0.1:8080",
			"portal connect https://game.gosunuts.xyz --udp --listen 127.0.0.1:19132",
			"portal connect https://game.gosunuts.xyz --listen 127.0.0.1:25565 --udp-listen 127.0.0.1:19132",
			"portal connect my-app:0x1234...abcd --listen 127.0.0.1:8080",
			"portal connect portal-direct-v1.... --listen 127.0.0.1:8080",
			"portal connect <destination>.b32.i2p --listen 127.0.0.1:25565",
			"portal connect https://my-app.gosunuts.xyz --relayed-only --listen 127.0.0.1:8080",
		},
	)
	fs := cli.NewFlagSet("connect", nil)
	registerConnectFlags(fs, &connectFlags{}, cli.NewEnv(nil))
	cli.WriteFlagDefaults(w, fs)
}
