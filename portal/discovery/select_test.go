package discovery

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestSelectPriorityKeepsExplicitRelaysOutsideAutoLimit(t *testing.T) {
	explicitRelay := "https://relay-explicit.example"
	relayA := "https://relay-a.example"
	relayB := "https://relay-b.example"

	selected := selectPriority([]relayState{
		bootstrapRelayState(explicitRelay),
		verifiedRelayState(t, relayA),
		verifiedRelayState(t, relayB),
	}, routeState{
		ExplicitRelayURLs: []string{explicitRelay},
		MaxActiveRelays:   1,
	})

	if len(selected) != 2 || selected[0] != explicitRelay {
		t.Fatalf("selectPriority() = %v, want explicit relay followed by one automatic relay", selected)
	}
}

func TestSelectPriorityLimitsAutomaticRelays(t *testing.T) {
	relays := make([]relayState, 10)
	for i := range relays {
		relays[i] = verifiedRelayState(t, fmt.Sprintf("https://relay-%d.example", i))
	}

	if selected := selectPriority(relays, routeState{MaxActiveRelays: 3}); len(selected) != 3 {
		t.Fatalf("len(selectPriority()) = %d, want 3", len(selected))
	}
	if selected := selectPriority(relays, routeState{}); len(selected) != DefaultMaxActiveRelays {
		t.Fatalf("len(selectPriority()) = %d, want default limit %d", len(selected), DefaultMaxActiveRelays)
	}
}

func TestSelectPriorityExcludesIneligibleAutomaticRelays(t *testing.T) {
	expired := verifiedRelayState(t, "https://relay-expired.example")
	expired.Descriptor.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	banned := verifiedRelayState(t, "https://relay-banned.example")
	banned.Banned = true

	if selected := selectPriority([]relayState{expired, banned}, routeState{}); len(selected) != 0 {
		t.Fatalf("selectPriority() = %v, want no ineligible automatic relays", selected)
	}
}

func TestSelectPriorityKeepsExplicitRelayIndependentOfDiscoveryState(t *testing.T) {
	relayURL := "https://relay-explicit.example"
	expired := verifiedRelayState(t, relayURL)
	expired.Descriptor.ExpiresAt = time.Now().UTC().Add(-time.Minute)

	selected := selectPriority([]relayState{expired}, routeState{ExplicitRelayURLs: []string{relayURL}})
	if len(selected) != 1 || selected[0] != relayURL {
		t.Fatalf("selectPriority() = %v, want explicit relay %q", selected, relayURL)
	}

	seedURL := "https://relay-seed.example"
	selected = selectPriority([]relayState{bootstrapRelayState(seedURL)}, routeState{})
	if len(selected) != 1 || selected[0] != seedURL {
		t.Fatalf("selectPriority() = %v, want unobserved seed %q", selected, seedURL)
	}
}

func TestSelectPriorityKeepsExplicitRelayAbsentFromDiscovery(t *testing.T) {
	const explicitURL = "https://explicit.example"
	for _, states := range [][]relayState{
		nil,
		{bootstrapRelayState("https://bootstrap.example")},
	} {
		selected := selectPriority(states, routeState{
			ExplicitRelayURLs: []string{explicitURL, explicitURL},
		})
		if len(selected) != len(states)+1 || selected[0] != explicitURL {
			t.Fatalf("selectPriority() = %v, want the explicit relay once before discovered relays", selected)
		}
	}
}

func TestSelectPriorityStickinessDoesNotRestoreFallbackRelays(t *testing.T) {
	now := time.Now().UTC()
	fallback := verifiedRelayState(t, "https://fallback.example")
	fallback.DiscoveryRTT = 3 * time.Second
	fallback.DiscoveryRTTAt = now

	healthyA := verifiedRelayState(t, "https://healthy-a.example")
	healthyA.DiscoveryRTT = 50 * time.Millisecond
	healthyA.DiscoveryRTTAt = now
	healthyB := verifiedRelayState(t, "https://healthy-b.example")
	healthyB.DiscoveryRTT = 60 * time.Millisecond
	healthyB.DiscoveryRTTAt = now

	selected := selectPriority([]relayState{fallback, healthyA, healthyB}, routeState{
		ActiveRelayURLs: []string{fallback.Descriptor.APIHTTPSAddr},
		MaxActiveRelays: 2,
	})
	if len(selected) != 2 {
		t.Fatalf("len(selectPriority()) = %d, want 2", len(selected))
	}
	if slices.Contains(selected, fallback.Descriptor.APIHTTPSAddr) {
		t.Fatalf("selectPriority() restored ineligible active relays: %v", selected)
	}
}

func TestSelectPriorityStickinessRetainsEligibleActiveRelay(t *testing.T) {
	relayA := "https://relay-a.example"
	relayB := "https://relay-b.example"

	selected := selectPriority([]relayState{
		verifiedRelayState(t, relayA),
		verifiedRelayState(t, relayB),
	}, routeState{
		ActiveRelayURLs: []string{relayA},
		MaxActiveRelays: 1,
	})

	if len(selected) != 1 || selected[0] != relayA {
		t.Fatalf("selectPriority() = %v, want the healthy active relay %q retained under the active cap", selected, relayA)
	}
}

func TestRankRelayPoolRendezvousMinimalDisruptionAndFallbackTier(t *testing.T) {
	now := time.Now().UTC()
	pool := make([]relayState, 6)
	for i := range pool {
		pool[i] = verifiedRelayState(t, fmt.Sprintf("https://relay-%d.example", i))
		pool[i].DiscoveryRTT = 50 * time.Millisecond
		pool[i].DiscoveryRTTAt = now
	}
	fallback := verifiedRelayState(t, "https://fallback-slow.example")
	fallback.DiscoveryRTT = 5 * time.Second
	fallback.DiscoveryRTTAt = now

	key := []byte("client-secret-key")
	full := rankRelayPool(append(slices.Clone(pool), fallback), "0xabc", key)
	if len(full) != 7 || full[len(full)-1] != fallback.Descriptor.APIHTTPSAddr {
		t.Fatalf("rankRelayPool() = %v, want fallback relay ranked last", full)
	}

	// Removing one healthy relay must preserve the relative rendezvous order of all survivors.
	withoutThird := append(slices.Clone(pool[:2]), pool[3:]...)
	shrunk := rankRelayPool(withoutThird, "0xabc", key)
	expectedOrder := slices.DeleteFunc(slices.Clone(full[:6]), func(u string) bool {
		return u == pool[2].Descriptor.APIHTTPSAddr
	})
	if !slices.Equal(shrunk, expectedOrder) {
		t.Fatalf("shrunk rendezvous order = %v, want %v", shrunk, expectedOrder)
	}
}

func TestRankRelayPoolPressureSwapsTopRelayOnly(t *testing.T) {
	pool := []relayState{
		verifiedRelayState(t, "https://relay-a.example"),
		verifiedRelayState(t, "https://relay-b.example"),
	}
	base := rankRelayPool(pool, "client-a", nil)
	if len(base) != 2 {
		t.Fatalf("len(rankRelayPool()) = %d, want 2", len(base))
	}
	for i := range pool {
		for range 8 {
			pool[i].RTTTracker.add(100 * time.Millisecond)
		}
		tail := 100 * time.Millisecond
		if pool[i].Descriptor.APIHTTPSAddr == base[0] {
			tail = 200 * time.Millisecond
		}
		for range 4 {
			pool[i].RTTTracker.add(tail)
		}
	}
	got := rankRelayPool(pool, "client-a", nil)
	if got[0] != base[1] || got[1] != base[0] {
		t.Fatalf("rankRelayPool() = %v, want adjacent swap of %v", got, base)
	}
}
