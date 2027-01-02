package discovery

import (
	"strings"
	"time"

	"github.com/gosuda/portal-tunnel/v2/types"
)

const (
	DiscoveryDescriptorTTL       = 5 * time.Minute
	defaultDirectRecoveryBackoff = 1 * time.Minute
	maxDirectRecoveryBackoff     = 5 * time.Minute
	relayPoolBanTTL              = 72 * time.Hour

	// MaxAnnouncedRelays is the hard ceiling on the number of relay entries
	// the local set will retain. When exceeded, eviction prefers the oldest
	// unverified entries by LastSeenAt, then verified entries. Bootstrap and
	// banned entries are pinned.
	MaxAnnouncedRelays = types.MaxDiscoveryEntries

	// MaxAnnouncedRelaysPerIdentity bounds how many unverified announced
	// entries one signing identity may hold. Overflow recycles that
	// identity's own oldest entries, so an unauthenticated announce or
	// hop-route flood cannot use the identity's slots to push other relays
	// toward the global-cap eviction.
	MaxAnnouncedRelaysPerIdentity = 4

	// AnnounceClockSkewTolerance bounds how far in the future a descriptor's
	// IssuedAt may sit relative to local time. Anything beyond this is
	// rejected as clock-skewed or maliciously post-dated.
	AnnounceClockSkewTolerance = 5 * time.Minute

	// AnnounceMaxValidity bounds the maximum (ExpiresAt - IssuedAt) window
	// for an accepted announce. Honest relays sign with the discovery TTL,
	// so a 24h cap leaves ample headroom while preventing attackers from
	// minting year-long descriptors.
	AnnounceMaxValidity = 24 * time.Hour
)

type relayTrust uint8

const (
	relayCandidate relayTrust = iota

	relayVerified
)

type relayState struct {
	Descriptor types.RelayDescriptor
	Bootstrap  bool
	Trust      relayTrust
	Banned     bool
	Dead       bool
	LastSeenAt time.Time

	DiscoveryRTT   time.Duration
	DiscoveryRTTAt time.Time

	discoveryFailures      int
	activeFailures         int
	unhealthySince         time.Time
	nextDiscoveryRefreshAt time.Time
	suppressActiveUntil    time.Time
}

const (
	failurePenaltyRTT = 300 * time.Millisecond
	maxFailurePenalty = 3 * time.Second
)

func (state relayState) effectiveRTT() time.Duration {
	rtt := state.DiscoveryRTT
	failures := state.activeFailures + state.discoveryFailures
	if failures > 0 {
		penalty := time.Duration(failures) * failurePenaltyRTT
		if penalty > maxFailurePenalty {
			penalty = maxFailurePenalty
		}
		rtt += penalty
	}
	return rtt
}

func newRelayState(relayURL string) relayState {
	return relayState{
		Descriptor: types.RelayDescriptor{
			APIHTTPSAddr: relayURL,
		},
	}
}

func (state relayState) hasObservedDescriptor() bool {
	return !state.LastSeenAt.IsZero()
}

type routeState struct {
	ExplicitRelayURLs []string
	ActiveRelayURLs   []string
	MaxActiveRelays   int
	RequireUDP        bool
	RequireTCP        bool
	RequireOverlay    bool
	SelectionKey      []byte
}

func (state relayState) supportsRequiredTransports(routeState routeState, now time.Time) bool {
	if !state.hasObservedDescriptor() || !state.Descriptor.ExpiresAt.After(now) {
		return true
	}
	return (!routeState.RequireUDP || state.Descriptor.SupportsUDP) &&
		(!routeState.RequireTCP || state.Descriptor.SupportsTCP) &&
		(!routeState.RequireOverlay || strings.TrimSpace(state.Descriptor.IVNPDestination) != "")
}
