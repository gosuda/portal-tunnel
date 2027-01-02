package discovery

import (
	"bytes"
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"slices"
	"time"
)

const (
	// DefaultMaxActiveRelays is how many auto-selected relays a listener keeps
	// when its limit is zero or negative.
	DefaultMaxActiveRelays = 3

	fallbackRTTThreshold = 2 * time.Second
	minActiveNodes       = 2
	p2cPressureDelta     = 0.3
	stickyMaxPressure    = 0.5
)

type rankedRelayCandidate struct {
	state  relayState
	digest [32]byte
}

func isRelayFallback(state relayState) bool {
	return !state.DiscoveryRTTAt.IsZero() && state.effectiveRTT() > fallbackRTTThreshold
}

func selectionDigest(key []byte, localAddress, relayURL string) [32]byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(localAddress))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(relayURL))
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func splitRelayTiers(autoPool []relayState) (activeStates, fallbackStates []relayState) {
	activeStates = make([]relayState, 0, len(autoPool))
	for _, state := range autoPool {
		if isRelayFallback(state) {
			fallbackStates = append(fallbackStates, state)
		} else {
			activeStates = append(activeStates, state)
		}
	}
	if len(activeStates) < minActiveNodes && len(fallbackStates) > 0 {
		slices.SortFunc(fallbackStates, func(a, b relayState) int {
			if c := cmp.Compare(a.effectiveRTT(), b.effectiveRTT()); c != 0 {
				return c
			}
			return cmp.Compare(a.Descriptor.APIHTTPSAddr, b.Descriptor.APIHTTPSAddr)
		})
		promote := min(minActiveNodes-len(activeStates), len(fallbackStates))
		activeStates = append(activeStates, fallbackStates[:promote]...)
		fallbackStates = fallbackStates[promote:]
	}
	return activeStates, fallbackStates
}

func rankRelayTier(states []relayState, localAddress string, key []byte) []string {
	if len(states) == 0 {
		return nil
	}
	candidates := make([]rankedRelayCandidate, len(states))
	for i, state := range states {
		candidates[i] = rankedRelayCandidate{
			state:  state,
			digest: selectionDigest(key, localAddress, state.Descriptor.APIHTTPSAddr),
		}
	}
	slices.SortFunc(candidates, func(a, b rankedRelayCandidate) int {
		if c := bytes.Compare(b.digest[:], a.digest[:]); c != 0 {
			return c
		}
		return cmp.Compare(a.state.Descriptor.APIHTTPSAddr, b.state.Descriptor.APIHTTPSAddr)
	})
	if len(candidates) >= 2 && candidates[0].state.pressure()-candidates[1].state.pressure() > p2cPressureDelta {
		candidates[0], candidates[1] = candidates[1], candidates[0]
	}
	out := make([]string, len(candidates))
	for i, candidate := range candidates {
		out[i] = candidate.state.Descriptor.APIHTTPSAddr
	}
	return out
}

func rankRelayPool(autoPool []relayState, localAddress string, key []byte) []string {
	if len(autoPool) == 0 {
		return nil
	}
	activeStates, fallbackStates := splitRelayTiers(autoPool)
	return append(
		rankRelayTier(activeStates, localAddress, key),
		rankRelayTier(fallbackStates, localAddress, key)...,
	)
}

func selectPriorityEligible(states []relayState, routeState routeState, relayURL string, now time.Time) bool {
	for _, state := range states {
		if state.Descriptor.APIHTTPSAddr != relayURL {
			continue
		}
		suppressed := !state.suppressActiveUntil.IsZero() && state.suppressActiveUntil.After(now)
		return !state.Banned && !state.Dead && !suppressed && state.supportsRequiredTransports(routeState, now)
	}
	return true
}

func selectPriorityExplicit(states []relayState, routeState routeState, now time.Time) []string {
	explicit := make([]string, 0, len(routeState.ExplicitRelayURLs))
	seen := make(map[string]struct{}, len(routeState.ExplicitRelayURLs))
	for _, relayURL := range routeState.ExplicitRelayURLs {
		if _, ok := seen[relayURL]; ok {
			continue
		}
		seen[relayURL] = struct{}{}
		if selectPriorityEligible(states, routeState, relayURL, now) {
			explicit = append(explicit, relayURL)
		}
	}
	return explicit
}

func applyActiveStickiness(ranked, activeRelayURLs []string, states []relayState, maxActive int) []string {
	if len(ranked) == 0 || maxActive <= 0 || len(activeRelayURLs) == 0 {
		return ranked
	}
	stateMap := make(map[string]relayState, len(states))
	for _, s := range states {
		stateMap[s.Descriptor.APIHTTPSAddr] = s
	}
	selected := make([]string, 0, len(ranked))
	for _, u := range activeRelayURLs {
		if len(selected) >= maxActive {
			break
		}
		s, ok := stateMap[u]
		if !ok || isRelayFallback(s) || s.pressure() > stickyMaxPressure {
			continue
		}
		if slices.Contains(ranked, u) && !slices.Contains(selected, u) {
			selected = append(selected, u)
		}
	}
	for _, u := range ranked {
		if !slices.Contains(selected, u) {
			selected = append(selected, u)
		}
	}
	return selected
}

func selectPriority(states []relayState, routeState routeState) []string {
	now := time.Now().UTC()
	explicit := selectPriorityExplicit(states, routeState, now)
	auto := rankRelayPool(filterCandidatePool(states, routeState, now), routeState.LocalAddress, routeState.SelectionKey)
	maxActive := routeState.MaxActiveRelays
	if maxActive <= 0 {
		maxActive = DefaultMaxActiveRelays
	}
	auto = applyActiveStickiness(auto, routeState.ActiveRelayURLs, states, maxActive)
	if len(auto) > maxActive {
		auto = auto[:maxActive]
	}
	return append(explicit, auto...)
}
