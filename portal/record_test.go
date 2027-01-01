package portal

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal/transport"
	"github.com/gosuda/portal-tunnel/v2/types"
)

func bridgeRegistry(record *leaseRecord) *leaseRegistry {
	r := &leaseRegistry{
		sessions: make(map[types.ServiceIdentityKey][]*leaseRecord),
		blocked:  make(map[types.ServiceIdentityKey]blockedIdentity),
	}
	r.attachSessionLocked(record, time.Now())
	return r
}

func TestRawTCPRejectsConnectionWhileNotRoutable(t *testing.T) {
	record := &leaseRecord{Identity: types.Identity{Name: "demo", Address: "0x1"}, ExpiresAt: time.Now().Add(time.Hour), reverse: transport.NewReversePool(time.Minute, 1)}
	defer record.Close()
	registry := bridgeRegistry(record)
	registry.suspendIdentity(record.ServiceKey())
	client, inbound := net.Pipe()
	defer client.Close()
	defer inbound.Close()
	if _, err := registry.admitBridge(t.Context(), record, netip.Prefix{}, inbound); !errors.Is(err, errLeaseRejected) {
		t.Fatalf("blocked TCP admission = %v", err)
	}
}

func TestLeaseCloseRejectsRawTCPStillStarting(t *testing.T) {
	record := &leaseRecord{ExpiresAt: time.Now().Add(time.Hour), reverse: transport.NewReversePool(time.Minute, 1)}
	defer record.Close()
	registry := bridgeRegistry(record)
	inbound, client := net.Pipe()
	defer client.Close()
	bridge := admitClosingLeaseBridge(t, registry, record, inbound)
	defer record.releaseBridge(bridge)
	reverse, peer := net.Pipe()
	defer peer.Close()
	defer reverse.Close()
	if err := registry.activateBridge(record, bridge, reverse, nil); err != nil {
		t.Fatal(err)
	}
	record.Close()
	checkClosedLeaseDropsEndpoints(t, client, peer)
	checkClosedLeaseBlocksReactivate(t, registry, record, bridge, reverse)
}

func admitClosingLeaseBridge(t *testing.T, registry *leaseRegistry, record *leaseRecord, inbound net.Conn) *leaseBridge {
	t.Helper()
	bridge, err := registry.admitBridge(t.Context(), record, netip.Prefix{}, inbound)
	if err != nil {
		t.Fatal(err)
	}
	return bridge
}

func checkClosedLeaseDropsEndpoints(t *testing.T, client, peer net.Conn) {
	t.Helper()
	for _, conn := range []net.Conn{client, peer} {
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("closed lease retained endpoint: %v", err)
		}
	}
}

func checkClosedLeaseBlocksReactivate(t *testing.T, registry *leaseRegistry, record *leaseRecord, bridge *leaseBridge, reverse net.Conn) {
	t.Helper()
	if err := registry.activateBridge(record, bridge, reverse, nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed lease activated bridge: %v", err)
	}
}

func TestExclusiveReplacementRetiresEveryReplicaDNSOwner(t *testing.T) {
	r := newTestRegistry(t, false, false)
	owner := newTestLeaseIdentity(t, "mixed")
	alias, _ := registerHTTPReplica(t, r, owner)
	canonical, _, _, err := r.Register(types.RegisterChallengeRequest{
		Identity: owner, Namespace: types.LocalTLSNamespaceV1, Replica: true,
	}, netip.Addr{}, "", types.RelayDescriptor{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, retired, _, err := r.Register(types.RegisterChallengeRequest{Identity: owner}, netip.Addr{}, "", types.RelayDescriptor{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(retired) != 2 || !slices.Contains(retired, canonical) || !slices.Contains(retired, alias) {
		t.Fatal("exclusive replacement lost a retired namespace")
	}
	server := &Server{registry: r}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if server.isDNSHostnameOwnedLocked(canonical.CanonicalHostname, time.Now()) || !server.isDNSHostnameOwnedLocked(alias.Hostname, time.Now()) {
		t.Fatal("replacement must withdraw only the retired canonical name")
	}
}

func TestNamespaceReplacementDNSOwnership(t *testing.T) {
	registry := newTestRegistry(t, false, false)
	owner := newTestLeaseIdentity(t, "blog")
	register := func(namespace string) (*leaseRecord, []*leaseRecord) {
		t.Helper()
		record, replaced, _, err := registry.Register(types.RegisterChallengeRequest{Identity: owner, Namespace: namespace}, netip.MustParseAddr("203.0.113.10"), "", types.RelayDescriptor{}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return record, replaced
	}
	original, _ := register(types.LocalTLSNamespaceV1)
	replacement, replaced := register(types.LocalTLSNamespaceV1)
	if len(replaced) != 1 || replaced[0] != original {
		t.Fatal("registration lost replaced DNS owner")
	}
	server := &Server{registry: registry}
	registry.mu.RLock()
	retained := server.isDNSHostnameOwnedLocked(original.CanonicalHostname, time.Now())
	registry.mu.RUnlock()
	if !retained {
		t.Fatal("same-namespace replacement would delete live DNS")
	}
	if err := server.syncLeaseDNS(t.Context(), original); !errors.Is(err, errLeaseNotFound) {
		t.Fatalf("superseded DNS owner acknowledged: %v", err)
	}
	aliasOnly, replaced := register("")
	if len(replaced) != 1 || replaced[0] != replacement {
		t.Fatal("downgrade lost retired canonical DNS owner")
	}
	registry.mu.RLock()
	stale := server.isDNSHostnameOwnedLocked(replacement.CanonicalHostname, time.Now())
	retained = server.isDNSHostnameOwnedLocked(aliasOnly.Hostname, time.Now())
	registry.mu.RUnlock()
	if stale || !retained || aliasOnly.CanonicalHostname != "" {
		t.Fatal("alias-only replacement did not isolate retired canonical DNS from the live alias")
	}
	// A newer concurrent registration reclaims the hostname before cleanup.
	newest, _ := register(types.LocalTLSNamespaceV1)
	registry.mu.RLock()
	retained = server.isDNSHostnameOwnedLocked(replacement.CanonicalHostname, time.Now())
	registry.mu.RUnlock()
	if !retained || newest.CanonicalHostname != replacement.CanonicalHostname {
		t.Fatal("late cleanup could delete a reclaimed canonical hostname")
	}
}
