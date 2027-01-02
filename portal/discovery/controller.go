package discovery

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

var (
	errRelayDiscoveryControllerIsNil = errors.New("relay discovery: controller is nil")
	errRelayDiscoveryContextIsNil    = errors.New("relay discovery: context is nil")
)

// FailureKind classifies a relay failure for discovery policy. Callers map
// their own failure vocabulary onto these kinds explicitly (the sdk does so
// in one place, next to its RelayFailure type), while the POLICY — which
// kind means permanent ban versus suppression/backoff — stays inside
// discovery.
type FailureKind string

const (
	FailureRuntime  FailureKind = "runtime"
	FailureTerminal FailureKind = "terminal"
	FailureMITM     FailureKind = "mitm"
)

// Controller refreshes discovery, selects relays, and signals changes.
// RelaySet owns failure, backoff, ban, and candidate state. AddRelay and
// RemoveRelay each apply the explicit-list change together with the
// matching eligibility change as one atomic unit. Next returns each
// changed desired relay set as a value for the runtime to reconcile.
type Controller struct {
	relaySet  *RelaySet
	refresher *Refresher
	changed   chan struct{}
	selected  []string
	published bool
	refreshAt time.Time

	mu              sync.Mutex
	explicitRelays  []string
	activeRelays    []string
	bridgePending   bool
	maxActiveRelays int
	requireUDP      bool
	requireTCP      bool
	requireOverlay  bool
	localAddress    string
	selectionKey    []byte
}

// NewController creates a discovery controller from bootstrap relay URLs.
func NewController(bootstrapRelayURLs []string) *Controller {
	relaySet := NewRelaySet(bootstrapRelayURLs)
	return &Controller{
		relaySet:  relaySet,
		refresher: newControllerRefresher(relaySet),
		changed:   make(chan struct{}, 1),
	}
}

// Report feeds a relay failure into discovery policy. FailureMITM
// permanently bans the relay; runtime and terminal failures apply
// backoff suppression. Failures are deduped by
// RelaySet's own suppression state — once a relay is suppressed, further
// failures are skipped until suppression expires.
func (c *Controller) Report(relayURL string, kind FailureKind) {
	if c == nil || relayURL == "" {
		return
	}
	switch kind {
	case FailureMITM:
		c.relaySet.BanRelayURL(relayURL)
	default:
		if !c.relaySet.IsSuppressed(relayURL, time.Now().UTC()) {
			c.relaySet.RecordActiveFailure(relayURL, 1)
		}
	}
	c.signal()
}

// SetExplicitRelays replaces the explicit relay URLs for selection and
// gives every URL a durable RelaySet candidate state, then signals the
// selection loop to re-evaluate immediately.
func (c *Controller) SetExplicitRelays(urls []string) {
	if c == nil {
		return
	}
	normalized, err := utils.NormalizeRelayURLs(urls...)
	if err != nil {
		normalized = urls
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.explicitRelays = append([]string(nil), normalized...)
	for _, relayURL := range normalized {
		c.relaySet.EnsureRelayURL(relayURL)
	}
	c.signal()
}

// SetActiveRelays supplies the runtime's current active-session snapshot for
// selection stickiness and peer-descriptor bridging across active relays.
// Discovery retains the value but does not own or query the sessions that produced it.
func (c *Controller) SetActiveRelays(urls []string) {
	if c == nil {
		return
	}
	if normalized, err := utils.NormalizeRelayURLs(urls...); err == nil {
		urls = normalized
	} else {
		urls = append([]string(nil), urls...)
	}
	c.mu.Lock()
	if slices.Equal(c.activeRelays, urls) {
		c.mu.Unlock()
		return
	}
	hasAdded := false
	for _, relayURL := range urls {
		if !slices.Contains(c.activeRelays, relayURL) {
			hasAdded = true
		}
		c.relaySet.EnsureRelayURL(relayURL)
	}
	c.activeRelays = urls
	if hasAdded {
		c.bridgePending = true
	}
	c.mu.Unlock()
	c.signal()
}

// AddRelay applies one add-relay user intent as a single atomic unit:
// the explicit-list change, the durable candidate state, and the
// eligibility reset all serialize together under the controller lock, so a
// re-added relay is immediately selectable.
func (c *Controller) AddRelay(relayURL string) {
	if c == nil || relayURL == "" {
		return
	}
	if normalized, err := utils.NormalizeRelayURL(relayURL); err == nil {
		relayURL = normalized
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !slices.Contains(c.explicitRelays, relayURL) {
		c.explicitRelays = append(c.explicitRelays, relayURL)
		slices.Sort(c.explicitRelays)
	}
	c.relaySet.AllowRelayURL(relayURL)
	c.signal()
}

// RemoveRelay applies one remove-relay user intent as a single atomic
// unit: the explicit-list change and the selection deactivation serialize
// together under the controller lock.
func (c *Controller) RemoveRelay(relayURL string) {
	if c == nil || relayURL == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	next := make([]string, 0, len(c.explicitRelays))
	for _, existing := range c.explicitRelays {
		if existing != relayURL {
			next = append(next, existing)
		}
	}
	c.explicitRelays = next
	c.relaySet.DeactivateRelayURL(relayURL)
	c.signal()
}

// SetMaxActiveRelays caps auto-selected listener entries. Zero or
// negative values use the selection default.
func (c *Controller) SetMaxActiveRelays(n int) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.maxActiveRelays = n
	c.mu.Unlock()
	c.signal()
}

// SetTransportRequirements sets UDP/TCP eligibility filters for
// auto-selected relays.
func (c *Controller) SetTransportRequirements(requireUDP, requireTCP bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.requireUDP = requireUDP
	c.requireTCP = requireTCP
	c.mu.Unlock()
	c.signal()
}

// SetOverlayRequirement filters auto-selected relays to those advertising an
// active overlay destination when requireOverlay is true.
func (c *Controller) SetOverlayRequirement(requireOverlay bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.requireOverlay = requireOverlay
	c.mu.Unlock()
	c.signal()
}

// SetLocalAddress sets the ingress identity address used by MOLS route
// selection to derive a deterministic row index.
func (c *Controller) SetLocalAddress(address string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.localAddress = address
	c.mu.Unlock()
}

// SetSelectionKey sets the per-client secret key mixed into all MOLS ranking
// hashes, making rankings unpredictable to outside observers and immune to
// relay URL grinding. The sdk derives a stable key from the identity private
// key, so rankings stay stable across restarts.
func (c *Controller) SetSelectionKey(key []byte) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.selectionKey = append([]byte(nil), key...)
	c.mu.Unlock()
}

func (c *Controller) signal() {
	select {
	case c.changed <- struct{}{}:
	default:
	}
}

// Next refreshes discovery as needed and blocks until the desired relay set
// changes. The caller remains responsible for reconciling the result.
func (c *Controller) takeRefreshPlan(now time.Time) (fullRefresh, bridgeNow bool, activeRelays []string) {
	fullRefresh = !c.published || !now.Before(c.refreshAt)
	c.mu.Lock()
	bridgeNow = c.bridgePending
	c.bridgePending = false
	activeRelays = slices.Clone(c.activeRelays)
	c.mu.Unlock()
	return fullRefresh, bridgeNow, activeRelays
}

func (c *Controller) refreshControllerNext(ctx context.Context, fullRefresh, bridgeNow bool, activeRelays []string) error {
	if !fullRefresh && !bridgeNow {
		return nil
	}
	if err := c.refresher.RefreshController(ctx, activeRelays, fullRefresh); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		log.Warn().Err(err).Msg("relay discovery refresh failed; will retry")
	}
	if fullRefresh {
		c.refreshAt = time.Now().Add(DiscoveryPollInterval)
	}
	return nil
}

func (c *Controller) waitControllerNext(ctx context.Context) error {
	wait := max(time.Until(c.refreshAt), 0)
	timer := time.NewTimer(wait)
	ctxDone := false
	select {
	case <-ctx.Done():
		ctxDone = true
	case <-timer.C:
	case <-c.changed:
	}
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	if ctxDone {
		return ctx.Err()
	}
	return nil
}

func (c *Controller) Next(ctx context.Context) ([]string, error) {
	if c == nil {
		return nil, errRelayDiscoveryControllerIsNil
	}
	if ctx == nil {
		return nil, errRelayDiscoveryContextIsNil
	}
	for {
		now := time.Now()
		fullRefresh, bridgeNow, activeRelays := c.takeRefreshPlan(now)
		if err := c.refreshControllerNext(ctx, fullRefresh, bridgeNow, activeRelays); err != nil {
			return nil, err
		}
		rs := c.buildRouteState()
		next := c.relaySet.selectRelays(rs)
		if !c.published || !slices.Equal(c.selected, next) {
			c.selected = slices.Clone(next)
			c.published = true
			return next, nil
		}
		if err := c.waitControllerNext(ctx); err != nil {
			return nil, err
		}
	}
}

func (c *Controller) buildRouteState() routeState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return routeState{
		ExplicitRelayURLs: append([]string(nil), c.explicitRelays...),
		ActiveRelayURLs:   append([]string(nil), c.activeRelays...),
		MaxActiveRelays:   c.maxActiveRelays,
		RequireUDP:        c.requireUDP,
		RequireTCP:        c.requireTCP,
		RequireOverlay:    c.requireOverlay,
		LocalAddress:      c.localAddress,
		SelectionKey:      append([]byte(nil), c.selectionKey...),
	}
}

// BootstrapRelayURLs returns the normalized built-in bootstrap relay URLs.
func BootstrapRelayURLs() ([]string, error) {
	return utils.NormalizeRelayURLs(types.BootstrapRelays...)
}

// ResolveRelayURLs resolves explicit relay URLs, optionally merged with
// the built-in bootstrap set. When includeBootstrap is false, only the
// explicit URLs are returned (normalized). When true, bootstrap URLs are
// merged with explicit URLs, deduped.
func ResolveRelayURLs(explicit []string, includeBootstrap bool) ([]string, error) {
	explicit, err := utils.NormalizeRelayURLs(explicit...)
	if err != nil {
		return nil, err
	}
	if !includeBootstrap {
		return explicit, nil
	}
	defaults, err := BootstrapRelayURLs()
	if err != nil {
		return nil, err
	}
	if len(defaults) == 0 {
		return explicit, nil
	}
	return utils.NormalizeRelayURLs(append(defaults, explicit...)...)
}
