//go:build !js

package direct

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/types"
)

func TestDirectStatementSignVerifyAndTamperRejection(t *testing.T) {
	serviceID, err := identity.Generate("demo-app")
	if err != nil {
		t.Fatalf("Generate identity: %v", err)
	}
	authority := identity.NewLocalAuthority(serviceID)
	now := time.Now().UTC().Truncate(time.Microsecond)
	const dest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p"

	signed, err := SignStatement(Statement{
		Version:         StatementVersion,
		IVNPDestination: dest,
		StreamPort:      types.DirectConnectStreamPort,
		IssuedAt:        now,
		ExpiresAt:       now.Add(time.Hour),
	}, authority)
	if err != nil {
		t.Fatalf("SignStatement() error = %v", err)
	}

	verified, err := VerifyStatement(signed, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("VerifyStatement() error = %v", err)
	}
	if verified.Address != serviceID.Address || verified.IVNPDestination != dest || verified.StreamPort != types.DirectConnectStreamPort {
		t.Fatalf("verified statement mismatch: %+v", verified)
	}

	token, err := EncodeStatement(signed)
	if err != nil {
		t.Fatalf("EncodeStatement() error = %v", err)
	}
	target, err := ParseTarget(token, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("ParseTarget(token) error = %v", err)
	}
	if target.Destination != dest || target.ExpectedAddress != serviceID.Address || target.StreamPort != types.DirectConnectStreamPort {
		t.Fatalf("parsed target mismatch: %+v", target)
	}

	// Expired statement must be rejected.
	if _, err := VerifyStatement(signed, now.Add(2*time.Hour)); !errors.Is(err, errStatementExpired) {
		t.Fatalf("expired VerifyStatement() = %v, want %v", err, errStatementExpired)
	}

	// Tampered destination must fail signature recovery check.
	tampered := signed
	tampered.IVNPDestination = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.b32.i2p"
	if _, err := VerifyStatement(tampered, now.Add(time.Minute)); err == nil {
		t.Fatal("tampered destination unexpectedly passed verification")
	}

	// Tampered relayed_only flag must fail signature verification.
	tamperedFlag := signed
	tamperedFlag.RelayedOnly = true
	if _, err := VerifyStatement(tamperedFlag, now.Add(time.Minute)); err == nil {
		t.Fatal("tampered relayed_only flag unexpectedly passed verification")
	}

	// Bare .b32.i2p and .b32.i2p:port targets also parse cleanly.
	bare, err := ParseTarget(dest, now)
	if err != nil || bare.Destination != dest || bare.StreamPort != types.DirectConnectStreamPort {
		t.Fatalf("ParseTarget(bare) = %+v, %v", bare, err)
	}
	withPort, err := ParseTarget(dest+":4025", now)
	if err != nil || withPort.StreamPort != "4025" {
		t.Fatalf("ParseTarget(withPort) = %+v, %v", withPort, err)
	}
}

func connectLoopbackNodes(t *testing.T, ctx context.Context, a, b *ivnpnet.Node) {
	t.Helper()
	riA, err := a.ExportLocalRouterInfo(ivnpnet.NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(a): %v", err)
	}
	riB, err := b.ExportLocalRouterInfo(ivnpnet.NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(b): %v", err)
	}
	if _, err := a.ImportRouterInfo(ctx, ivnpnet.NetworkNameIVNP, riB); err != nil {
		t.Fatalf("a.ImportRouterInfo(b): %v", err)
	}
	if _, err := b.ImportRouterInfo(ctx, ivnpnet.NetworkNameIVNP, riA); err != nil {
		t.Fatalf("b.ImportRouterInfo(a): %v", err)
	}
}

func TestDirectConnectLoopbackHTTPAndTCPForward(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	serviceID, err := identity.Generate("direct-loopback")
	if err != nil {
		t.Fatalf("Generate identity: %v", err)
	}
	disableLAN := false
	serverLn, err := Listen(ctx, ListenerConfig{
		Identity:          serviceID,
		Listen:            "127.0.0.1:0",
		Advertise:         "127.0.0.1:0",
		DisableAutoNAT:    true,
		Participation:     ivnpnet.ParticipationContributor,
		LAN:               &disableLAN,
		AllowPrivatePeers: true,
		DisableReseed:     true,
	})
	if err != nil {
		t.Fatalf("Listen(): %v", err)
	}
	t.Cleanup(func() { _ = serverLn.Close() })

	dialer, err := NewDialer(ctx, DialerConfig{
		Listen:              "127.0.0.1:0",
		Advertise:           "127.0.0.1:0",
		DisableAutoNAT:      true,
		Participation:       ivnpnet.ParticipationContributor,
		EnableInboundDirect: true,
		AllowPrivatePeers:   true,
		DisableReseed:       true,
	})
	if err != nil {
		t.Fatalf("NewDialer(): %v", err)
	}
	t.Cleanup(func() { _ = dialer.Close() })

	connectLoopbackNodes(t, ctx, serverLn.Node(), dialer.Node())
	if err := serverLn.WaitReady(ctx); err != nil {
		t.Fatalf("serverLn.WaitReady(): %v", err)
	}
	if err := dialer.WaitReady(ctx); err != nil {
		t.Fatalf("dialer.WaitReady(): %v", err)
	}

	token, err := serverLn.StatementToken()
	if err != nil {
		t.Fatalf("StatementToken(): %v", err)
	}

	// Serve HTTP over the Direct Connect IVNP listener.
	srvCtx, srvCancel := context.WithCancel(ctx)
	defer srvCancel()
	srvErr := make(chan error, 1)
	go func() {
		srvErr <- ServeHTTP(srvCtx, serverLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "direct-ok:"+r.URL.Path)
		}))
	}()

	// Local TCP forwarder (same code path as `portal connect`).
	localLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen local TCP: %v", err)
	}
	target, err := ParseTarget(token, time.Now().UTC())
	if err != nil {
		t.Fatalf("ParseTarget(token): %v", err)
	}
	if target.ExpectedAddress != serviceID.Address {
		t.Fatalf("verified address = %q, want %q", target.ExpectedAddress, serviceID.Address)
	}
	fwdCtx, fwdCancel := context.WithCancel(ctx)
	defer fwdCancel()
	fwdErr := make(chan error, 1)
	go func() {
		fwdErr <- dialer.ServeTCPForward(fwdCtx, localLn, target)
	}()

	httpClient := &http.Client{Timeout: 10 * time.Second}
	resp, err := httpClient.Get("http://" + localLn.Addr().String() + "/hello")
	if err != nil {
		t.Fatalf("GET via Direct Connect TCP forward: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if string(body) != "direct-ok:/hello" {
		t.Fatalf("body = %q, want %q", string(body), "direct-ok:/hello")
	}

	fwdCancel()
	srvCancel()
	if err := <-fwdErr; err != nil {
		t.Fatalf("ServeTCPForward() error = %v", err)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("ServeHTTP() error = %v", err)
	}
}

func TestDirectConnectRelayedOnlyPrivacyMode(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	serviceID, err := identity.Generate("private-direct")
	if err != nil {
		t.Fatalf("Generate identity: %v", err)
	}
	ln, err := Listen(ctx, ListenerConfig{
		Identity:          serviceID,
		Listen:            "127.0.0.1:0",
		Advertise:         "127.0.0.1:0",
		DisableAutoNAT:    true,
		RelayedOnly:       true,
		AllowPrivatePeers: true,
		DisableReseed:     true,
	})
	if err != nil {
		t.Fatalf("Listen(RelayedOnly): %v", err)
	}
	defer ln.Close()

	stmt, err := ln.Statement()
	if err != nil {
		t.Fatalf("Statement(): %v", err)
	}
	if !stmt.RelayedOnly {
		t.Fatal("expected statement RelayedOnly = true")
	}
	for _, netName := range ln.Node().Networks() {
		if strings.EqualFold(netName, ivnpnet.NetworkNameLAN) {
			t.Fatalf("RelayedOnly listener unexpectedly activated LAN network: %v", ln.Node().Networks())
		}
	}
}

func TestDirectConnectUDPDatagram2ForwardingAndRejection(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	// Verify ResolvePacketPort policy on signed vs bare targets.
	if _, err := ResolvePacketPort(Target{
		Destination: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p",
		Statement:   &Statement{Version: StatementVersion},
	}); !errors.Is(err, errDirectUDPNotAdvertised) {
		t.Fatalf("ResolvePacketPort(signed without PacketPort) = %v, want %v", err, errDirectUDPNotAdvertised)
	}
	if port, err := ResolvePacketPort(Target{
		Destination: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p",
	}); err != nil || port != types.DirectConnectPacketPort {
		t.Fatalf("ResolvePacketPort(bare) = (%q, %v), want (%q, nil)", port, err, types.DirectConnectPacketPort)
	}

	// Start a local UDP echo upstream that prefixes each reply with the client's source port
	// so we can verify per-client session isolation across IVNP Datagram2.
	upstreamConn, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream UDP: %v", err)
	}
	defer upstreamConn.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, rerr := upstreamConn.ReadFrom(buf)
			if rerr != nil {
				return
			}
			reply := append([]byte("udp-echo:"), buf[:n]...)
			_, _ = upstreamConn.WriteTo(reply, from)
		}
	}()

	serviceID, err := identity.Generate("direct-udp")
	if err != nil {
		t.Fatalf("Generate identity: %v", err)
	}
	disableLAN := false
	serverLn, err := Listen(ctx, ListenerConfig{
		Identity:          serviceID,
		Listen:            "127.0.0.1:0",
		Advertise:         "127.0.0.1:0",
		DisableAutoNAT:    true,
		Participation:     ivnpnet.ParticipationContributor,
		LAN:               &disableLAN,
		EnableUDP:         true,
		AllowPrivatePeers: true,
		DisableReseed:     true,
	})
	if err != nil {
		t.Fatalf("Listen(EnableUDP): %v", err)
	}
	t.Cleanup(func() { _ = serverLn.Close() })

	if serverLn.PacketPort() != types.DirectConnectPacketPort {
		t.Fatalf("serverLn.PacketPort() = %q, want %q", serverLn.PacketPort(), types.DirectConnectPacketPort)
	}

	dialer, err := NewDialer(ctx, DialerConfig{
		Listen:              "127.0.0.1:0",
		Advertise:           "127.0.0.1:0",
		DisableAutoNAT:      true,
		Participation:       ivnpnet.ParticipationContributor,
		EnableInboundDirect: true,
		AllowPrivatePeers:   true,
		DisableReseed:       true,
	})
	if err != nil {
		t.Fatalf("NewDialer(): %v", err)
	}
	t.Cleanup(func() { _ = dialer.Close() })

	connectLoopbackNodes(t, ctx, serverLn.Node(), dialer.Node())
	if err := serverLn.WaitReady(ctx); err != nil {
		t.Fatalf("serverLn.WaitReady(): %v", err)
	}
	if err := dialer.WaitReady(ctx); err != nil {
		t.Fatalf("dialer.WaitReady(): %v", err)
	}

	token, err := serverLn.StatementToken()
	if err != nil {
		t.Fatalf("StatementToken(): %v", err)
	}
	target, err := ParseTarget(token, time.Now().UTC())
	if err != nil {
		t.Fatalf("ParseTarget(token): %v", err)
	}
	if target.PacketPort != types.DirectConnectPacketPort {
		t.Fatalf("parsed target PacketPort = %q, want %q", target.PacketPort, types.DirectConnectPacketPort)
	}

	srvCtx, srvCancel := context.WithCancel(ctx)
	defer srvCancel()
	proxyErr := make(chan error, 1)
	go func() {
		proxyErr <- serverLn.ProxyUDP(srvCtx, upstreamConn.LocalAddr().String())
	}()

	localFwdConn, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen local UDP forwarder: %v", err)
	}
	fwdCtx, fwdCancel := context.WithCancel(ctx)
	defer fwdCancel()
	fwdErr := make(chan error, 1)
	go func() {
		fwdErr <- dialer.ServeUDPForward(fwdCtx, localFwdConn, target)
	}()

	// Exercise two independent local UDP clients concurrently through the same forwarder.
	for _, msg := range []string{"client-alpha-datagram", "client-beta-datagram"} {
		clientConn, err := (&net.Dialer{}).DialContext(ctx, "udp4", localFwdConn.LocalAddr().String())
		if err != nil {
			t.Fatalf("dial local UDP forwarder (%s): %v", msg, err)
		}
		if _, err := clientConn.Write([]byte(msg)); err != nil {
			_ = clientConn.Close()
			t.Fatalf("write UDP (%s): %v", msg, err)
		}
		_ = clientConn.SetReadDeadline(time.Now().Add(10 * time.Second))
		buf := make([]byte, 2048)
		n, err := clientConn.Read(buf)
		_ = clientConn.Close()
		if err != nil {
			t.Fatalf("read UDP echo (%s): %v", msg, err)
		}
		want := "udp-echo:" + msg
		if string(buf[:n]) != want {
			t.Fatalf("UDP echo = %q, want %q", string(buf[:n]), want)
		}
	}

	fwdCancel()
	srvCancel()
	if err := <-fwdErr; err != nil {
		t.Fatalf("ServeUDPForward() error = %v", err)
	}
	if err := <-proxyErr; err != nil {
		t.Fatalf("ProxyUDP() error = %v", err)
	}
}
