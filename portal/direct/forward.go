package direct

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
)

// ForwardConfig configures a local TCP and/or UDP forwarder over IVNP Direct Connect.
type ForwardConfig struct {
	ListenAddr    string
	UDP           bool
	UDPListenAddr string
	Resolve       ResolveOptions
	Dialer        DialerConfig
}

// RunForward resolves rawTarget, binds the requested local TCP/UDP forwarding sockets,
// and forwards traffic over an IVNP Direct Connect Dialer until ctx is canceled or an error occurs.
func RunForward(ctx context.Context, rawTarget string, cfg ForwardConfig) error {
	udpListen := strings.TrimSpace(cfg.UDPListenAddr)
	if cfg.UDP && udpListen != "" {
		return errors.New("--udp and --udp-listen cannot be combined")
	}

	target, err := ResolveTarget(ctx, rawTarget, cfg.Resolve)
	if err != nil {
		return err
	}

	enableUDP := cfg.UDP || udpListen != ""
	var packetPort string
	if enableUDP {
		packetPort, err = ResolvePacketPort(target)
		if err != nil {
			return err
		}
	}

	dialerCfg := cfg.Dialer
	dialerCfg.RelayedOnly = dialerCfg.RelayedOnly || target.RelayedOnly
	dialer, err := NewDialer(ctx, dialerCfg)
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
	if !cfg.UDP {
		tcpLn, err = (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.ListenAddr)
		if err != nil {
			return fmt.Errorf("listen tcp %s: %w", cfg.ListenAddr, err)
		}
		defer tcpLn.Close()
	}
	if enableUDP {
		udpBind := udpListen
		if cfg.UDP {
			udpBind = cfg.ListenAddr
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
		Bool("relayed_only", dialerCfg.RelayedOnly)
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
		wg.Go(func() {
			tcpErr = dialer.ServeTCPForward(runCtx, tcpLn, target)
			cancel()
		})
		wg.Go(func() {
			udpErr = dialer.ServeUDPForward(runCtx, udpConn, target)
			cancel()
		})
		wg.Wait()
		if ctx.Err() != nil {
			return nil
		}
		return errors.Join(tcpErr, udpErr)
	}
}
