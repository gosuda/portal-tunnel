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
)

type rankedRelayCandidate struct {
	url      string
	fallback bool
	digest   [32]byte
}

func isRelayFallback(state relayState) bool {
	return !state.DiscoveryRTTAt.IsZero() && state.effectiveRTT() > fallbackRTTThreshold
}

func selectionDigest(key []byte, relayURL string) [32]byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(relayURL))
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func rankRelayPool(autoPool []relayState, key []byte) []string {
	if len(autoPool) == 0 {
		return nil
	}
	candidates := make([]rankedRelayCandidate, len(autoPool))
	for i, state := range autoPool {
		url := state.Descriptor.APIHTTPSAddr
		candidates[i] = rankedRelayCandidate{
			url:      url,
			fallback: isRelayFallback(state),
			digest:   selectionDigest(key, url),
		}
	}
	slices.SortFunc(candidates, func(a, b rankedRelayCandidate) int {
		if a.fallback != b.fallback {
			if a.fallback {
				return 1
			}
			return -1
		}
		if c := bytes.Compare(b.digest[:], a.digest[:]); c != 0 {
			return c
		}
		return cmp.Compare(a.url, b.url)
	})
	out := make([]string, len(candidates))
	for i, candidate := range candidates {
		out[i] = candidate.url
	}
	return out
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
		if !ok || isRelayFallback(s) {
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
	auto := rankRelayPool(filterCandidatePool(states, routeState, now), routeState.SelectionKey)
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
