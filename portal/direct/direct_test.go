//go:build !js

package direct

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/internal/directstatement"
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
	if _, err := VerifyStatement(signed, now.Add(2*time.Hour)); !errors.Is(err, directstatement.ErrStatementExpired) {
		t.Fatalf("expired VerifyStatement() = %v, want %v", err, directstatement.ErrStatementExpired)
	}

	// Tampered destination must fail signature recovery check.
	tampered := signed
	tampered.IVNPDestination = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbba.b32.i2p"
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
		Listen:            "127.0.0.1:0",
		Advertise:         "127.0.0.1:0",
		DisableAutoNAT:    true,
		Participation:     ivnpnet.ParticipationContributor,
		AllowPrivatePeers: true,
		DisableReseed:     true,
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

func TestDialerCannotEnableLANForOutboundOnlyClients(t *testing.T) {
	cfg := DialerConfig{
		LAN:           true,
		Participation: ivnpnet.ParticipationClient,
		PrivateOnly:   true,
		Listen:        "127.0.0.1:0",
	}
	if d, err := NewDialer(t.Context(), cfg); err == nil {
		_ = d.Close()
		t.Errorf("outbound-only dialer accepted LAN with participation %q", cfg.Participation)
	}
}

func TestDialerMeshDoesNotPromoteClientsToContributors(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  DialerConfig
		want ivnpnet.Participation
	}{
		{"client outbound", DialerConfig{Participation: ivnpnet.ParticipationClient}, ivnpnet.ParticipationClient},
		{"relayed only", DialerConfig{RelayedOnly: true, Participation: ivnpnet.ParticipationOff}, ivnpnet.ParticipationClient},
		{"default inbound", DialerConfig{}, ivnpnet.ParticipationOff},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.cfg.Mesh = &ivnpnet.MeshConfig{NetID: 42}
			tc.cfg.Listen = "127.0.0.1:0"
			tc.cfg.DisableAutoNAT = true
			d, err := NewDialer(t.Context(), tc.cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			if stats := d.Stats(); stats.Participation != tc.want || stats.Floodfill {
				t.Fatalf("participation=%s floodfill=%v, want %s without floodfill", stats.Participation, stats.Floodfill, tc.want)
			}
		})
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

	// Start a local UDP echo upstream that counts every received datagram so we
	// can verify both multi-client isolation and silent drop of forged Raw packets.
	var upstreamCount atomic.Int64
	upstreamConn, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream UDP: %v", err)
	}
	defer upstreamConn.Close()
	go func() {
		buf := make([]byte, 16384)
		for {
			n, from, rerr := upstreamConn.ReadFrom(buf)
			if rerr != nil {
				return
			}
			upstreamCount.Add(1)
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
		Listen:            "127.0.0.1:0",
		Advertise:         "127.0.0.1:0",
		DisableAutoNAT:    true,
		Participation:     ivnpnet.ParticipationContributor,
		AllowPrivatePeers: true,
		DisableReseed:     true,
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
	// An expired deadline must return to the caller, not spin on the socket.
	if err := localFwdConn.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	deadlineCtx, stop := context.WithTimeout(ctx, time.Second)
	err = dialer.ServeUDPForward(deadlineCtx, localFwdConn, target)
	stop()
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expired forwarder deadline: got %v", err)
	}
	if err := localFwdConn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	fwdCtx, fwdCancel := context.WithCancel(ctx)
	defer fwdCancel()
	fwdErr := make(chan error, 1)
	go func() {
		fwdErr <- dialer.ServeUDPForward(fwdCtx, localFwdConn, target)
	}()

	// Exercise two independent local UDP clients sending multiple datagrams
	// (including an 8 KiB datagram) over IVNP session datagrams (protocol 241).
	expectedUpstream := int64(0)
	largePayload := bytes.Repeat([]byte("L"), 8192)
	for _, payloads := range [][][]byte{
		{[]byte("client-alpha-first"), []byte("client-alpha-second"), largePayload},
		{[]byte("client-beta-first"), []byte("client-beta-second")},
	} {
		clientConn, err := (&net.Dialer{}).DialContext(ctx, "udp4", localFwdConn.LocalAddr().String())
		if err != nil {
			t.Fatalf("dial local UDP forwarder: %v", err)
		}
		buf := make([]byte, 16384)
		for _, payload := range payloads {
			if _, err := clientConn.Write(payload); err != nil {
				_ = clientConn.Close()
				t.Fatalf("write UDP (len=%d): %v", len(payload), err)
			}
			_ = clientConn.SetReadDeadline(time.Now().Add(10 * time.Second))
			n, err := clientConn.Read(buf)
			if err != nil {
				_ = clientConn.Close()
				t.Fatalf("read UDP echo (len=%d): %v", len(payload), err)
			}
			want := append([]byte("udp-echo:"), payload...)
			if !bytes.Equal(buf[:n], want) {
				_ = clientConn.Close()
				t.Fatalf("UDP echo len=%d mismatch, want len=%d", n, len(want))
			}
			expectedUpstream++
		}
		_ = clientConn.Close()
	}

	if got := upstreamCount.Load(); got != expectedUpstream {
		t.Fatalf("upstream received %d packets, want %d", got, expectedUpstream)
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

func TestDirectConnectUDPReplyPortValidationAndSessionIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	serviceID, err := identity.Generate("direct-udp-port-check")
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
		Listen:            "127.0.0.1:0",
		Advertise:         "127.0.0.1:0",
		DisableAutoNAT:    true,
		Participation:     ivnpnet.ParticipationContributor,
		AllowPrivatePeers: true,
		DisableReseed:     true,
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

	// Bind both expected virtual port 4020 and a sibling UDP service on 4021
	// on the exact same server IVNP destination.
	srv4020, err := serverLn.Node().ListenPacket(ctx, "4020")
	if err != nil {
		t.Fatalf("ListenPacket(4020): %v", err)
	}
	defer srv4020.Close()
	srv4021, err := serverLn.Node().ListenPacket(ctx, "4021")
	if err != nil {
		t.Fatalf("ListenPacket(4021): %v", err)
	}
	defer srv4021.Close()

	localFwdConn, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen local UDP forwarder: %v", err)
	}
	fwdCtx, fwdCancel := context.WithCancel(ctx)
	defer fwdCancel()
	fwdErr := make(chan error, 1)
	go func() {
		fwdErr <- dialer.ServeUDPForward(fwdCtx, localFwdConn, Target{
			Destination: serverLn.Destination(),
			PacketPort:  "4020",
		})
	}()

	clientA, err := (&net.Dialer{}).DialContext(ctx, "udp4", localFwdConn.LocalAddr().String())
	if err != nil {
		t.Fatalf("dial clientA: %v", err)
	}
	defer clientA.Close()
	if _, err := clientA.Write([]byte("hello-from-A")); err != nil {
		t.Fatalf("clientA.Write: %v", err)
	}

	buf := make([]byte, 2048)
	_ = srv4020.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, fromA, err := srv4020.ReadFrom(buf)
	if err != nil {
		t.Fatalf("srv4020.ReadFrom(clientA): %v", err)
	}
	if string(buf[:n]) != "hello-from-A" {
		t.Fatalf("srv4020 payload = %q, want %q", string(buf[:n]), "hello-from-A")
	}

	// Send a spoofed reply from sibling virtual port 4021 on the SAME server
	// destination before sending the legitimate reply from port 4020.
	if _, err := srv4021.WriteTo([]byte("wrong-source-port-4021"), fromA); err != nil {
		t.Fatalf("srv4021.WriteTo: %v", err)
	}
	if _, err := srv4020.WriteTo([]byte("right-source-port-4020"), fromA); err != nil {
		t.Fatalf("srv4020.WriteTo: %v", err)
	}

	_ = clientA.SetReadDeadline(time.Now().Add(10 * time.Second))
	rn, err := clientA.Read(buf)
	if err != nil {
		t.Fatalf("clientA.Read: %v", err)
	}
	if got := string(buf[:rn]); got != "right-source-port-4020" {
		t.Fatalf("clientA received %q, want %q (reply from port 4021 must be rejected)", got, "right-source-port-4020")
	}

	// Second local UDP client must receive a distinct virtual port and never
	// receive delayed replies addressed to clientA's virtual port.
	clientB, err := (&net.Dialer{}).DialContext(ctx, "udp4", localFwdConn.LocalAddr().String())
	if err != nil {
		t.Fatalf("dial clientB: %v", err)
	}
	defer clientB.Close()
	if _, err := clientB.Write([]byte("hello-from-B")); err != nil {
		t.Fatalf("clientB.Write: %v", err)
	}
	_ = srv4020.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, fromB, err := srv4020.ReadFrom(buf)
	if err != nil {
		t.Fatalf("srv4020.ReadFrom(clientB): %v", err)
	}
	if string(buf[:n]) != "hello-from-B" {
		t.Fatalf("srv4020 payload = %q, want %q", string(buf[:n]), "hello-from-B")
	}
	if ivnpnet.PacketAddrEqual(fromA, fromB) {
		t.Fatalf("clientB reused clientA virtual port %v", fromB)
	}
	if _, err := srv4020.WriteTo([]byte("delayed-reply-for-A"), fromA); err != nil {
		t.Fatalf("srv4020.WriteTo(fromA): %v", err)
	}
	if _, err := srv4020.WriteTo([]byte("reply-for-B"), fromB); err != nil {
		t.Fatalf("srv4020.WriteTo(fromB): %v", err)
	}
	_ = clientB.SetReadDeadline(time.Now().Add(10 * time.Second))
	rn, err = clientB.Read(buf)
	if err != nil {
		t.Fatalf("clientB.Read: %v", err)
	}
	if got := string(buf[:rn]); got != "reply-for-B" {
		t.Fatalf("clientB received %q, want %q", got, "reply-for-B")
	}

	fwdCancel()
	if err := <-fwdErr; err != nil {
		t.Fatalf("ServeUDPForward() error = %v", err)
	}
}

func TestUDPVirtualPortAllocatorQuarantinesReleasedPorts(t *testing.T) {
	t.Parallel()

	alloc := newUDPPortAllocator()
	alloc.cursor = 0
	now := time.Now()
	nowNano := now.UnixNano()

	p1, err := alloc.reserveLocked(nowNano)
	if err != nil || p1 != directUDPEphemeralPortBase {
		t.Fatalf("first reserve = (%d, %v), want (%d, nil)", p1, err, directUDPEphemeralPortBase)
	}

	// Release p1 into quarantine and rewind cursor back to 0 to simulate full
	// wraparound while p1's server-side session may still be alive.
	quarantineUntil := now.Add(directUDPPortQuarantine).UnixNano()
	alloc.releaseLocked(p1, quarantineUntil)
	alloc.cursor = 0

	p2, err := alloc.reserveLocked(now.Add(directUDPSessionIdle).UnixNano())
	if err != nil {
		t.Fatalf("reserve during quarantine: %v", err)
	}
	if p2 == p1 {
		t.Fatalf("allocator reused quarantined virtual port %d before server idle expiry", p2)
	}
	alloc.releaseLocked(p2, 0)

	// Once the quarantine window elapses, p1 becomes reusable again.
	alloc.cursor = 0
	p3, err := alloc.reserveLocked(quarantineUntil + 1)
	if err != nil || p3 != p1 {
		t.Fatalf("reserve after quarantine expiry = (%d, %v), want (%d, nil)", p3, err, p1)
	}
	alloc.releaseLocked(p3, 0)

	// If every dynamic port is quarantined, fail closed rather than reusing one.
	for i := range directUDPEphemeralPortSpan {
		alloc.quarantine[uint16(directUDPEphemeralPortBase+i)] = quarantineUntil
	}
	if got, err := alloc.reserveLocked(nowNano); !errors.Is(err, errNoUDPVirtualPorts) {
		t.Fatalf("reserve with full quarantine = (%d, %v), want errNoUDPVirtualPorts", got, err)
	}
}
