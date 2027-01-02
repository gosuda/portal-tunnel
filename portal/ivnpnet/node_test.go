//go:build !js

package ivnpnet

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"gosuda.org/ivnp"
)

func TestOutboundDialerNeverListensOrMapsPorts(t *testing.T) {
	ident, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer ident.ReleaseSensitive()

	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"inbound disabled with participation off", Config{Participation: ParticipationOff}},
		{"relayed only with participation off", Config{EnableInboundDirect: true, RelayedOnly: true, Participation: ParticipationOff, LAN: true}},
		{"client participation", Config{EnableInboundDirect: true, Participation: ParticipationClient}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.cfg.Role = RoleEphemeralCLI
			tc.cfg.Mesh = &MeshConfig{NetID: 42, Exclusive: new(false)}
			tc.cfg.I2PFallback = true
			cfg, err := tc.cfg.Normalize()
			if err != nil {
				t.Fatal(err)
			}
			router, _, err := buildRouterAndDestination(cfg, ident)
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range router.Networks {
				if n.AutoNAT || n.Participation != ivnp.ParticipationClient ||
					n.NTCP2.Enabled && !n.NTCP2.OutboundOnly || n.SSU2.Enabled && !n.SSU2.OutboundOnly ||
					n.VTLS.Enabled && !n.VTLS.OutboundOnly || n.VQUIC.Enabled && !n.VQUIC.OutboundOnly {
					t.Errorf("%s: outbound-only dialer enabled inbound transport, publication or AutoNAT", n.Name)
				}
			}
		})
	}
}

func TestInboundMeshDialerRequiresTransitOptIn(t *testing.T) {
	for _, tc := range []struct {
		part    Participation
		want    ivnp.Participation
		transit bool
	}{
		{"", ivnp.ParticipationOnDemand, false},
		{ParticipationOff, ivnp.ParticipationOnDemand, false},
		{ParticipationLight, ivnp.ParticipationLight, true},
		{ParticipationWarm, ivnp.ParticipationWarm, true},
		{ParticipationContributor, ivnp.ParticipationContributor, true},
	} {
		cfg, err := (Config{
			Role: RoleEphemeralCLI, EnableInboundDirect: true, Participation: tc.part,
			PrivateOnly: true, Mesh: &MeshConfig{NetID: 42},
		}).Normalize()
		if err != nil {
			t.Fatal(err)
		}
		network, err := buildMeshNetwork(cfg, cfg.Mesh, netip.AddrPort{}, netip.AddrPort{})
		if err != nil {
			t.Fatal(err)
		}
		if !network.AutoNAT || network.VQUIC.OutboundOnly || network.Participation != tc.want || cfg.EffectiveTransit() != tc.transit {
			t.Errorf("participation %q: AutoNAT=%t outboundOnly=%t mode=%v transit=%t", tc.part,
				network.AutoNAT, network.VQUIC.OutboundOnly, network.Participation, cfg.EffectiveTransit())
		}
	}
}

func TestPrivateDirectNetworks(t *testing.T) {
	ident, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer ident.ReleaseSensitive()

	for _, tc := range []struct {
		name string
		cfg  Config
		want []string
	}{
		{"no network", Config{}, nil},
		{"relayed LAN", Config{LAN: true, RelayedOnly: true}, nil},
		{"public fallback", Config{LAN: true, I2PFallback: true}, nil},
		{"mixed mesh", Config{Mesh: &MeshConfig{NetID: 42, Exclusive: new(false)}}, nil},
		{"LAN only", Config{LAN: true}, []string{NetworkNameLAN}},
		{"mesh only", Config{Mesh: &MeshConfig{NetID: 42}}, []string{"mesh_42"}},
		{"both", Config{LAN: true, Mesh: &MeshConfig{NetID: 42}}, []string{NetworkNameLAN, "mesh_42"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.cfg.Role = RoleAgent
			tc.cfg.PrivateOnly = true
			cfg, err := tc.cfg.Normalize()
			if tc.want == nil {
				if err == nil {
					t.Fatal("accepted forbidden private network configuration")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			router, _, err := buildRouterAndDestination(cfg, ident)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, network := range router.Networks {
				got = append(got, network.Name)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("networks = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestBuildRouterEnforcesPublicPeerPolicyAndI2POnDemand(t *testing.T) {
	t.Parallel()

	ident, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer ident.ReleaseSensitive()

	cfg, err := (Config{
		Role:           RoleRelay,
		I2PFallback:    true,
		DisableAutoNAT: true,
		DisableReseed:  true,
	}).Normalize()
	if err != nil {
		t.Fatal(err)
	}
	rCfg, _, err := buildRouterAndDestination(cfg, ident)
	if err != nil {
		t.Fatalf("buildRouterAndDestination: %v", err)
	}
	if len(rCfg.Networks) != 2 {
		t.Fatalf("network count = %d, want 2", len(rCfg.Networks))
	}
	ivnpNet := rCfg.Networks[0]
	if ivnpNet.Name != NetworkNameIVNP || ivnpNet.PeerAddressPolicy != ivnp.PeerAddressPolicyPublicOnly {
		t.Fatalf("ivnp_net policy = (%q, %q), want (%q, public)", ivnpNet.Name, ivnpNet.PeerAddressPolicy, NetworkNameIVNP)
	}
	if ivnpNet.Participation != ivnp.ParticipationContributor {
		t.Fatalf("ivnp_net participation = %v, want ParticipationContributor", ivnpNet.Participation)
	}
	if ivnpNet.TransitLimits.MaxTunnels != DefaultRelayMaxTransitTunnels || ivnpNet.TransitLimits.MaxBandwidthBytesS != DefaultRelayMaxTransitBPS {
		t.Fatalf("ivnp_net transit limits = %+v, want (%d, %d)", ivnpNet.TransitLimits, DefaultRelayMaxTransitTunnels, DefaultRelayMaxTransitBPS)
	}
	if !ivnpNet.VQUIC.HighThroughput {
		t.Fatal("ivnp_net VQUIC.HighThroughput = false, want true")
	}
	i2pNet := rCfg.Networks[1]
	if i2pNet.Name != NetworkNamePublicI2P || i2pNet.Participation != ivnp.ParticipationOnDemand {
		t.Fatalf("i2p fallback = (%q, %v), want (%q, ParticipationOnDemand)", i2pNet.Name, i2pNet.Participation, NetworkNamePublicI2P)
	}
	if i2pNet.VQUIC.HighThroughput {
		t.Fatal("i2p VQUIC.HighThroughput = true, want false")
	}
	if i2pNet.PeerAddressPolicy != ivnp.PeerAddressPolicyPublicOnly {
		t.Fatalf("i2p policy = %q, want public", i2pNet.PeerAddressPolicy)
	}
}

func TestNodePersistsDestinationIdentityAndStreamsOverLoopback(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dirA := t.TempDir()
	dirB := t.TempDir()

	cfgA := Config{
		Role:              RoleRelay,
		StateDir:          dirA,
		Listen:            "127.0.0.1:0",
		Advertise:         "127.0.0.1:0",
		AllowPrivatePeers: true,
		DisableAutoNAT:    true,
		DisableReseed:     true,
		Mesh: &MeshConfig{
			NetID: 88,
		},
	}
	nodeA, err := New(ctx, cfgA)
	if err != nil {
		t.Fatalf("New(A): %v", err)
	}
	destA := nodeA.Destination()
	if err := nodeA.Close(); err != nil {
		t.Fatalf("Close(A): %v", err)
	}

	// Re-opening with the same StateDir must retain the exact .b32.i2p address.
	nodeA, err = New(ctx, cfgA)
	if err != nil {
		t.Fatalf("New(A restart): %v", err)
	}
	defer nodeA.Close()
	if nodeA.Destination() != destA {
		t.Fatalf("destination changed across restart: got %q, want %q", nodeA.Destination(), destA)
	}

	cfgB := cfgA
	cfgB.StateDir = dirB
	nodeB, err := New(ctx, cfgB)
	if err != nil {
		t.Fatalf("New(B): %v", err)
	}
	defer nodeB.Close()

	// Exchange signed RouterInfos directly on the dedicated mesh network.
	meshName := "mesh_88"
	riA, err := nodeA.ExportLocalRouterInfo(meshName)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(A): %v", err)
	}
	riB, err := nodeB.ExportLocalRouterInfo(meshName)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(B): %v", err)
	}
	if _, err := nodeB.ImportRouterInfo(ctx, meshName, riA); err != nil {
		t.Fatalf("ImportRouterInfo(B<-A): %v", err)
	}
	if _, err := nodeA.ImportRouterInfo(ctx, meshName, riB); err != nil {
		t.Fatalf("ImportRouterInfo(A<-B): %v", err)
	}

	if err := nodeA.WaitReadyNetwork(ctx, meshName); err != nil {
		t.Fatalf("WaitReady(A): %v", err)
	}
	if err := nodeB.WaitReadyNetwork(ctx, meshName); err != nil {
		t.Fatalf("WaitReady(B): %v", err)
	}

	ln, err := nodeA.ListenStream(ctx, "4017")
	if err != nil {
		t.Fatalf("ListenStream(A): %v", err)
	}
	defer ln.Close()

	accepted := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		peer, err := PeerDestination(conn)
		if err == nil {
			accepted <- peer
		}
		_, _ = io.Copy(conn, conn)
	}()

	conn, err := nodeB.DialStream(ctx, nodeA.Destination(), "4017")
	if err != nil {
		t.Fatalf("DialStream(B->A): %v", err)
	}
	defer conn.Close()

	if gotNet := StreamNetwork(conn); gotNet != meshName {
		t.Fatalf("StreamNetwork = %q, want %q", gotNet, meshName)
	}
	msg := []byte("portal-ivnp-v011-echo")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	reply := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(reply) != string(msg) {
		t.Fatalf("echo = %q, want %q", reply, msg)
	}
	if gotPeer := <-accepted; gotPeer != nodeB.Destination() {
		t.Fatalf("accepted peer = %q, want %q", gotPeer, nodeB.Destination())
	}

	stats := nodeA.Stats()
	if !stats.Ready || stats.Destination != destA || len(stats.Networks) != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	// Because nodeB holds active 1-hop participating tunnels through nodeA, a short
	// bounded Drain must enter draining state and return cleanly when its budget expires.
	drainCtx, drainCancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer drainCancel()
	if err := nodeA.Drain(drainCtx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Drain(A): %v", err)
	}
	if !nodeA.Stats().Networks[0].Draining {
		t.Fatal("expected nodeA to enter draining state after Drain")
	}
}

func waitTestDestinationReady(t *testing.T, ctx context.Context, node *Node, name string) {
	t.Helper()
	if err := node.dest.WaitReady(ctx); err != nil {
		t.Fatalf("destination WaitReady(%s): %v", name, err)
	}
}

func TestNodeDatagram2RoundTripAndAuthenticatedSource(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	cfgA := Config{
		Role:              RoleRelay,
		Listen:            "127.0.0.1:0",
		Advertise:         "127.0.0.1:0",
		Participation:     ParticipationContributor,
		AllowPrivatePeers: true,
		DisableReseed:     true,
	}
	cfgB := cfgA

	nodeA, err := New(ctx, cfgA)
	if err != nil {
		t.Fatalf("New(A): %v", err)
	}
	defer nodeA.Close()

	nodeB, err := New(ctx, cfgB)
	if err != nil {
		t.Fatalf("New(B): %v", err)
	}
	defer nodeB.Close()

	riA, err := nodeA.ExportLocalRouterInfo(NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(A): %v", err)
	}
	riB, err := nodeB.ExportLocalRouterInfo(NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(B): %v", err)
	}
	if _, err := nodeA.ImportRouterInfo(ctx, NetworkNameIVNP, riB); err != nil {
		t.Fatalf("A.ImportRouterInfo(B): %v", err)
	}
	if _, err := nodeB.ImportRouterInfo(ctx, NetworkNameIVNP, riA); err != nil {
		t.Fatalf("B.ImportRouterInfo(A): %v", err)
	}
	if err := nodeA.WaitReady(ctx); err != nil {
		t.Fatalf("WaitReady(A): %v", err)
	}
	if err := nodeB.WaitReady(ctx); err != nil {
		t.Fatalf("WaitReady(B): %v", err)
	}
	waitTestDestinationReady(t, ctx, nodeA, "A")
	waitTestDestinationReady(t, ctx, nodeB, "B")

	pktA, err := nodeA.ListenPacket(ctx, "4020")
	if err != nil {
		t.Fatalf("nodeA.ListenPacket(): %v", err)
	}
	defer pktA.Close()

	pktB, err := nodeB.ListenPacket(ctx, ":0")
	if err != nil {
		t.Fatalf("nodeB.ListenPacket(): %v", err)
	}
	defer pktB.Close()

	addrA, err := ParsePacketAddr(nodeA.Destination(), "4020")
	if err != nil {
		t.Fatalf("ParsePacketAddr(A): %v", err)
	}

	echoErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		n, from, err := pktA.ReadFrom(buf)
		if err != nil {
			echoErr <- err
			return
		}
		srcDest, err := PacketSourceDestination(from)
		if err != nil {
			echoErr <- err
			return
		}
		if srcDest != nodeB.Destination() {
			echoErr <- errors.New("unexpected Datagram2 source: " + srcDest)
			return
		}
		_, err = pktA.WriteTo(buf[:n], from)
		echoErr <- err
	}()

	payload := []byte("ivnp-datagram2-authenticated-ping")
	if _, err := pktB.WriteTo(payload, addrA); err != nil {
		t.Fatalf("pktB.WriteTo(): %v", err)
	}

	reply := make([]byte, 2048)
	_ = pktB.SetReadDeadline(time.Now().Add(10 * time.Second))
	rn, fromA, err := pktB.ReadFrom(reply)
	if err != nil {
		t.Fatalf("pktB.ReadFrom(): %v", err)
	}
	if string(reply[:rn]) != string(payload) {
		t.Fatalf("reply = %q, want %q", string(reply[:rn]), string(payload))
	}
	if srcA, err := PacketSourceDestination(fromA); err != nil || srcA != nodeA.Destination() {
		t.Fatalf("reply source = (%q, %v), want %q", srcA, err, nodeA.Destination())
	}
	if err := <-echoErr; err != nil {
		t.Fatalf("echo server error: %v", err)
	}
}

func TestNodeDatagram3RoundTripAndDatagram2Coexistence(t *testing.T) {
	if MaxDatagram3Size != ivnp.MaxSendDatagramSize-34 {
		t.Fatalf("MaxDatagram3Size = %d, want %d", MaxDatagram3Size, ivnp.MaxSendDatagramSize-34)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	cfgA := Config{
		Role:              RoleRelay,
		Listen:            "127.0.0.1:0",
		Advertise:         "127.0.0.1:0",
		Participation:     ParticipationContributor,
		AllowPrivatePeers: true,
		DisableReseed:     true,
	}
	cfgB := cfgA

	nodeA, err := New(ctx, cfgA)
	if err != nil {
		t.Fatalf("New(A): %v", err)
	}
	defer nodeA.Close()

	nodeB, err := New(ctx, cfgB)
	if err != nil {
		t.Fatalf("New(B): %v", err)
	}
	defer nodeB.Close()

	riA, err := nodeA.ExportLocalRouterInfo(NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(A): %v", err)
	}
	riB, err := nodeB.ExportLocalRouterInfo(NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(B): %v", err)
	}
	if _, err := nodeA.ImportRouterInfo(ctx, NetworkNameIVNP, riB); err != nil {
		t.Fatalf("A.ImportRouterInfo(B): %v", err)
	}
	if _, err := nodeB.ImportRouterInfo(ctx, NetworkNameIVNP, riA); err != nil {
		t.Fatalf("B.ImportRouterInfo(A): %v", err)
	}
	if err := nodeA.WaitReady(ctx); err != nil {
		t.Fatalf("WaitReady(A): %v", err)
	}
	if err := nodeB.WaitReady(ctx); err != nil {
		t.Fatalf("WaitReady(B): %v", err)
	}
	waitTestDestinationReady(t, ctx, nodeA, "A")
	waitTestDestinationReady(t, ctx, nodeB, "B")

	// Bind BOTH Datagram2 (proto 19) and Datagram3 (proto 20) on the exact same virtual port 4020.
	dg2A, err := nodeA.ListenPacket(ctx, "4020")
	if err != nil {
		t.Fatalf("nodeA.ListenPacket(4020): %v", err)
	}
	defer dg2A.Close()

	dg3A, err := nodeA.ListenDatagram3(ctx, "4020")
	if err != nil {
		t.Fatalf("nodeA.ListenDatagram3(4020): %v", err)
	}
	defer dg3A.Close()
	if dg3A.LocalPort() != 4020 || dg3A.MaxPayloadSize() != MaxDatagram3Size {
		t.Fatalf("dg3A = (port=%d, max=%d), want (4020, %d)", dg3A.LocalPort(), dg3A.MaxPayloadSize(), MaxDatagram3Size)
	}

	dg3B, err := nodeB.ListenDatagram3(ctx, ":0")
	if err != nil {
		t.Fatalf("nodeB.ListenDatagram3(:0): %v", err)
	}
	defer dg3B.Close()
	if dg3B.LocalPort() == 0 {
		t.Fatal("expected non-zero ephemeral dg3B port")
	}

	addrA, err := ParsePacketAddr(nodeA.Destination(), "4020")
	if err != nil {
		t.Fatalf("ParsePacketAddr(A): %v", err)
	}
	addrB, err := ParsePacketAddr(nodeB.Destination(), strconv.Itoa(int(dg3B.LocalPort())))
	if err != nil {
		t.Fatalf("ParsePacketAddr(B): %v", err)
	}

	echoErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 4096)
		n, rerr := dg3A.ReadPacket(buf)
		if rerr != nil {
			echoErr <- rerr
			return
		}
		_, rerr = dg3A.WriteTo(buf[:n], addrB)
		echoErr <- rerr
	}()

	payload := []byte("ivnp-datagram3-proto20-ratchet-ping")
	if _, err := dg3B.WriteTo(payload, addrA); err != nil {
		t.Fatalf("dg3B.WriteTo(): %v", err)
	}

	reply := make([]byte, 4096)
	_ = dg3B.SetReadDeadline(time.Now().Add(10 * time.Second))
	rn, err := dg3B.ReadPacket(reply)
	if err != nil {
		t.Fatalf("dg3B.ReadPacket(): %v", err)
	}
	if string(reply[:rn]) != string(payload) {
		t.Fatalf("datagram3 reply = %q, want %q", string(reply[:rn]), string(payload))
	}
	if err := <-echoErr; err != nil {
		t.Fatalf("datagram3 echo server error: %v", err)
	}
}

func TestIdentityGeneratesP384AndPreservesLegacyEd25519(t *testing.T) {
	t.Parallel()

	// 1. New persisted identities generate ECDSA P-384 (SigType 2) and survive reload.
	p384Dir := t.TempDir()
	ident, err := loadOrCreateIdentity(p384Dir)
	if err != nil {
		t.Fatalf("loadOrCreateIdentity(new): %v", err)
	}
	pub, err := ident.SigningPublicKey()
	if err != nil {
		ident.ReleaseSensitive()
		t.Fatalf("SigningPublicKey(): %v", err)
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P384() {
		ident.ReleaseSensitive()
		t.Fatalf("new identity signing key = %T (%v), want *ecdsa.PublicKey(P-384)", pub, pub)
	}
	wantB32 := ident.B32()
	ident.ReleaseSensitive()

	reloaded, err := loadOrCreateIdentity(p384Dir)
	if err != nil {
		t.Fatalf("loadOrCreateIdentity(reload): %v", err)
	}
	defer reloaded.ReleaseSensitive()
	if reloaded.B32() != wantB32 {
		t.Fatalf("reloaded B32 = %q, want %q", reloaded.B32(), wantB32)
	}

	// 2. Destination options advertise ML-KEM-1024 ahead of ML-KEM-768 and X25519.
	cfg, err := (Config{
		Role:           RoleRelay,
		DisableAutoNAT: true,
		DisableReseed:  true,
	}).Normalize()
	if err != nil {
		t.Fatalf("Normalize(): %v", err)
	}
	_, destOpts, err := buildRouterAndDestination(cfg, reloaded)
	if err != nil {
		t.Fatalf("buildRouterAndDestination(): %v", err)
	}
	destCfg := ivnp.DefaultDestinationConfig(destOpts...)
	wantCrypto := []ivnp.CryptoKeyType{ivnp.CryptoMLKEM1024X25519, ivnp.CryptoMLKEM768X25519, ivnp.CryptoX25519}
	if !slices.Equal(destCfg.Policy.CryptoTypes, wantCrypto) {
		t.Fatalf("Policy.CryptoTypes = %v, want %v", destCfg.Policy.CryptoTypes, wantCrypto)
	}

	// 3. Legacy persisted Ed25519 destination.key continues loading without changing .b32.i2p.
	legacyDir := t.TempDir()
	legacyIdent, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity(): %v", err)
	}
	legacyB32 := legacyIdent.B32()
	raw, err := ivnp.ExportIdentity(legacyIdent)
	legacyIdent.ReleaseSensitive()
	if err != nil {
		t.Fatalf("ExportIdentity(): %v", err)
	}
	ivnpDir := filepath.Join(legacyDir, ivnpStateSubdir)
	if err := os.MkdirAll(ivnpDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ivnpDir, destinationKeyFile), raw, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	loadedLegacy, err := loadOrCreateIdentity(legacyDir)
	if err != nil {
		t.Fatalf("loadOrCreateIdentity(legacy): %v", err)
	}
	defer loadedLegacy.ReleaseSensitive()
	if loadedLegacy.B32() != legacyB32 {
		t.Fatalf("legacy B32 = %q, want %q", loadedLegacy.B32(), legacyB32)
	}
	legacyPub, err := loadedLegacy.SigningPublicKey()
	if err != nil {
		t.Fatalf("legacy SigningPublicKey(): %v", err)
	}
	if _, ok := legacyPub.(ed25519.PublicKey); !ok {
		t.Fatalf("legacy signing key = %T, want ed25519.PublicKey", legacyPub)
	}
}

func TestTwoLANNodesWithEmptyListenDoNotCollide(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	cfg := Config{
		Role:           RoleAgent,
		LAN:            true,
		DisableAutoNAT: true,
		DisableReseed:  true,
	}
	nodeA, err := New(ctx, cfg)
	if err != nil {
		t.Fatalf("New(LAN node A): %v", err)
	}
	defer nodeA.Close()

	nodeB, err := New(ctx, cfg)
	if err != nil {
		t.Fatalf("New(LAN node B): %v (regression for hardcoded port 4243 collision)", err)
	}
	defer nodeB.Close()
}

func TestEffectiveTransitDedicatedMeshAndOpenMeshPeerPolicy(t *testing.T) {
	t.Parallel()

	meshCfg := &MeshConfig{
		NetID: 205,
		Name:  "open_mesh",
	}
	relayCfg := Config{
		Role:          RoleRelay,
		Participation: ParticipationContributor,
		Mesh:          meshCfg,
	}
	if !relayCfg.EffectiveTransit() {
		t.Fatal("EffectiveTransit() = false for dedicated mesh relay, want true")
	}
	ephemeralCfg := Config{
		Role:          RoleEphemeralCLI,
		Participation: ParticipationClient,
		Mesh:          meshCfg,
	}
	if ephemeralCfg.EffectiveTransit() {
		t.Fatal("EffectiveTransit() = true for outbound-only ephemeral CLI, want false")
	}

	netCfg, err := buildMeshNetwork(relayCfg, meshCfg, netip.AddrPort{}, netip.AddrPort{})
	if err != nil {
		t.Fatalf("buildMeshNetwork(): %v", err)
	}
	if netCfg.PeerAddressPolicy != ivnp.PeerAddressPolicyPublicOnly {
		t.Fatalf("open mesh PeerAddressPolicy = %v, want PeerAddressPolicyPublicOnly", netCfg.PeerAddressPolicy)
	}
}
