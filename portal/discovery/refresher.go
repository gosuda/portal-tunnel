package discovery

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

const (
	defaultRequestTimeout        = 15 * time.Second
	DiscoveryPollInterval        = 30 * time.Second
	defaultRecoveryFailures      = 5
	maxConcurrentRefresh         = 8
	maxConcurrentAnnounce        = 8
	maxBridgedAnnouncesPerTarget = 4
)

type peerBridgeMemory struct {
	observed  map[string]time.Time
	announced map[string]time.Time
}

type bridgeAnnounceJob struct {
	targetURL  string
	descriptor types.RelayDescriptor
}

type Refresher struct {
	relaySet         *RelaySet
	httpClient       *http.Client
	publicHTTPClient *http.Client
	trackBridge      bool

	bridgeMu sync.Mutex
	bridge   map[string]*peerBridgeMemory
}

func NewRefresher(relaySet *RelaySet) *Refresher {
	client := utils.NewHTTPClient(
		utils.WithHTTPTLSConfig(&tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
		}),
		utils.WithoutHTTP2(),
		utils.WithHTTPTimeout(defaultRequestTimeout),
		utils.WithHTTPCheckRedirect(rejectDiscoveryRedirect),
	)
	return &Refresher{
		relaySet:         relaySet,
		httpClient:       client,
		publicHTTPClient: newPublicRelayClient(),
	}
}

func newControllerRefresher(relaySet *RelaySet) *Refresher {
	r := NewRefresher(relaySet)
	r.trackBridge = true
	r.bridge = make(map[string]*peerBridgeMemory)
	return r
}

func (r *Refresher) Refresh(ctx context.Context, self *types.RelayDescriptor) error {
	if err := r.refreshHTTPS(ctx); err != nil {
		return err
	}
	if self != nil {
		if err := r.announceSelf(ctx, *self); err != nil {
			return err
		}
	}
	return nil
}

func (r *Refresher) RefreshController(ctx context.Context, activeRelayURLs []string, fullRefresh bool) error {
	now := time.Now().UTC()
	candidates := r.relaySet.refreshCandidatesWithActive(now, activeRelayURLs, !fullRefresh)
	if len(candidates) > 0 {
		candidates = sortRefreshCandidates(candidates)
		if err := parallel(candidates, maxConcurrentRefresh, func(state relayState) error {
			return r.refreshOneHTTPS(ctx, state)
		}); err != nil {
			return err
		}
	}
	return r.bridgeActiveRelays(ctx, activeRelayURLs)
}

func (r *Refresher) announceSelf(ctx context.Context, descriptor types.RelayDescriptor) error {
	req := types.DiscoveryAnnounceRequest{
		ProtocolVersion: types.DiscoveryVersion,
		Descriptor:      descriptor,
	}

	targets := r.relaySet.BootstrapRelayURLs()
	if len(targets) == 0 {
		return nil
	}

	return parallel(targets, maxConcurrentAnnounce, func(relayURL string) error {
		if relayURL == descriptor.APIHTTPSAddr {
			return nil
		}
		baseURL, err := url.Parse(relayURL)
		if err != nil {
			log.Warn().Err(err).Str("relay", relayURL).Msg("relay discovery announce target skipped")
			return nil
		}
		if err := utils.HTTPDoAPIPath(ctx, r.httpClient, baseURL, http.MethodPost, types.PathDiscoveryAnnounce, req, nil, nil); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			log.Debug().Err(err).Str("relay", relayURL).Msg("relay discovery announce failed")
			return nil
		}
		log.Debug().Str("relay", relayURL).Msg("relay discovery announce succeeded")
		return nil
	})
}

func sortRefreshCandidates(states []relayState) []relayState {
	slices.SortFunc(states, func(a, b relayState) int {
		if a.Bootstrap != b.Bootstrap {
			if a.Bootstrap {
				return -1
			}
			return 1
		}
		if a.discoveryFailures != b.discoveryFailures {
			return a.discoveryFailures - b.discoveryFailures
		}
		return a.nextDiscoveryRefreshAt.Compare(b.nextDiscoveryRefreshAt)
	})
	return states
}

func (r *Refresher) refreshHTTPS(ctx context.Context) error {
	now := time.Now().UTC()
	candidates := r.relaySet.refreshCandidates(now)
	if len(candidates) == 0 {
		return nil
	}
	candidates = sortRefreshCandidates(candidates)

	return parallel(candidates, maxConcurrentRefresh, func(state relayState) error {
		return r.refreshOneHTTPS(ctx, state)
	})
}

func (r *Refresher) refreshOneHTTPSClient(ctx context.Context, state relayState, relayURL string, baseURL *url.URL) (*http.Client, *http.Transport, error) {
	if !state.Bootstrap {
		if err := requirePublicRelayURL(relayURL); err != nil {
			return nil, nil, err
		}
		return r.publicHTTPClient, nil, nil
	}
	if !utils.IsLocalRelayHost(baseURL.Hostname()) {
		return r.httpClient, nil, nil
	}
	_, localClient, transport, err := utils.NewHTTPTLSClient(ctx, baseURL, defaultRequestTimeout)
	if err != nil {
		return nil, nil, err
	}
	localClient.CheckRedirect = rejectDiscoveryRedirect
	return localClient, transport, nil
}

func (r *Refresher) refreshOneHTTPSFetch(ctx context.Context, state relayState, relayURL string, baseURL *url.URL, client *http.Client) error {
	startedAt := time.Now()
	var resp types.DiscoveryResponse
	if err := utils.HTTPDoAPIPath(ctx, client, baseURL, http.MethodGet, types.PathDiscovery, nil, nil, &resp); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		r.logDiscoveryFailure(state, err)
		return nil
	}
	measuredAt := time.Now().UTC()
	if _, err := r.relaySet.ApplyRelayDiscoveryResponse(relayURL, resp, measuredAt); err != nil {
		if errors.Is(err, ErrProtocolMismatch) {
			log.Debug().Err(err).Str("relay", relayURL).Msg("discovery protocol mismatch; relay kept visible as incompatible")
			return nil
		}
		r.logDiscoveryFailure(state, err)
		return nil
	}
	r.relaySet.RecordDiscoveryRTT(relayURL, time.Since(startedAt), measuredAt)
	if r.trackBridge {
		r.recordPeerObservations(relayURL, resp.Relays, measuredAt)
	}
	return nil
}

func (r *Refresher) refreshOneHTTPS(ctx context.Context, state relayState) error {
	relayURL := state.Descriptor.APIHTTPSAddr
	baseURL, err := url.Parse(relayURL)
	if err != nil {
		r.logDiscoveryFailure(state, err)
		return nil
	}
	client, transport, err := r.refreshOneHTTPSClient(ctx, state, relayURL, baseURL)
	if err != nil {
		r.logDiscoveryFailure(state, err)
		return nil
	}
	if transport != nil {
		defer transport.CloseIdleConnections()
	}
	return r.refreshOneHTTPSFetch(ctx, state, relayURL, baseURL, client)
}

func parallel[T any](items []T, limit int, fn func(T) error) error {
	var wg sync.WaitGroup
	sem := make(chan struct{}, limit)
	errs := make(chan error, 1)
	for _, item := range items {
		wg.Add(1)
		sem <- struct{}{}
		go func(item T) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := fn(item); err != nil {
				select {
				case errs <- err:
				default:
				}
			}
		}(item)
	}
	wg.Wait()
	select {
	case err := <-errs:
		return err
	default:
		return nil
	}
}

func (r *Refresher) logDiscoveryFailure(state relayState, err error) {
	if state.Bootstrap {
		return
	}
	relayURL := state.Descriptor.APIHTTPSAddr
	backedOff, backoffReason, failureCount := r.relaySet.RecordDiscoveryFailure(relayURL, defaultRecoveryFailures)
	if !backedOff {
		return
	}

	event := log.Debug().
		Err(err).
		Str("relay", relayURL).
		Bool("backed_off", true).
		Str("reason", backoffReason)
	if failureCount > 0 {
		event = event.Int("discovery_failures", failureCount)
	}
	if backoffReason == "unhealthy" {
		log.Warn().
			Err(err).
			Str("relay", relayURL).
			Bool("backed_off", true).
			Str("reason", backoffReason).
			Int("discovery_failures", failureCount).
			Msg("discovery source removed from relay pool")
		return
	}
	event.Msg("discovery source retry delayed")
}

func (r *Refresher) ensureBridgeMemoryLocked(targetURL string, now time.Time) *peerBridgeMemory {
	if r.bridge == nil {
		r.bridge = make(map[string]*peerBridgeMemory)
	}
	mem, ok := r.bridge[targetURL]
	if !ok {
		if len(r.bridge) >= MaxAnnouncedRelays {
			for existingURL := range r.bridge {
				delete(r.bridge, existingURL)
				break
			}
		}
		mem = &peerBridgeMemory{
			observed:  make(map[string]time.Time),
			announced: make(map[string]time.Time),
		}
		r.bridge[targetURL] = mem
		return mem
	}
	for peerURL, until := range mem.announced {
		if !until.After(now) {
			delete(mem.announced, peerURL)
		}
	}
	return mem
}

func (r *Refresher) recordPeerObservations(targetURL string, relays []types.RelayDescriptor, now time.Time) {
	if targetURL == "" {
		return
	}
	observed := make(map[string]time.Time, len(relays))
	for _, desc := range relays {
		if !desc.ExpiresAt.After(now) {
			continue
		}
		peerURL, err := utils.NormalizeRelayURL(desc.APIHTTPSAddr)
		if err != nil || peerURL == "" {
			continue
		}
		if prev, exists := observed[peerURL]; !exists || desc.ExpiresAt.After(prev) {
			observed[peerURL] = desc.ExpiresAt
		}
	}
	r.bridgeMu.Lock()
	mem := r.ensureBridgeMemoryLocked(targetURL, now)
	mem.observed = observed
	r.bridgeMu.Unlock()
}

func relayOriginHost(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return utils.NormalizeHostname(parsed.Hostname())
}

func (r *Refresher) bridgeActiveRelays(ctx context.Context, activeRelayURLs []string) error {
	if !r.trackBridge || len(activeRelayURLs) == 0 {
		return nil
	}
	now := time.Now().UTC()
	descriptors := r.relaySet.Descriptors(types.RelayDescriptor{})
	verifiedByURL := make(map[string]types.RelayDescriptor, len(descriptors))
	verifiedURLs := make([]string, 0, len(descriptors))
	for _, desc := range descriptors {
		if !desc.ExpiresAt.After(now) || requirePublicRelayURL(desc.APIHTTPSAddr) != nil {
			continue
		}
		verifiedByURL[desc.APIHTTPSAddr] = desc
		verifiedURLs = append(verifiedURLs, desc.APIHTTPSAddr)
	}
	if len(verifiedByURL) < 2 {
		return nil
	}
	slices.Sort(verifiedURLs)

	activeVerified := make([]string, 0, len(activeRelayURLs))
	for _, relayURL := range activeRelayURLs {
		if _, ok := verifiedByURL[relayURL]; ok && !slices.Contains(activeVerified, relayURL) {
			activeVerified = append(activeVerified, relayURL)
		}
	}
	if len(activeVerified) == 0 {
		return nil
	}

	bootstrapVerified := make([]string, 0)
	for _, relayURL := range r.relaySet.BootstrapRelayURLs() {
		if _, ok := verifiedByURL[relayURL]; ok && !slices.Contains(activeVerified, relayURL) && !slices.Contains(bootstrapVerified, relayURL) {
			bootstrapVerified = append(bootstrapVerified, relayURL)
		}
	}
	slices.Sort(bootstrapVerified)

	prioritizedAll := make([]string, 0, len(verifiedURLs))
	prioritizedAll = append(prioritizedAll, activeVerified...)
	prioritizedAll = append(prioritizedAll, bootstrapVerified...)
	for _, relayURL := range verifiedURLs {
		if !slices.Contains(prioritizedAll, relayURL) {
			prioritizedAll = append(prioritizedAll, relayURL)
		}
	}

	jobs := r.planBridgeJobs(now, verifiedByURL, activeVerified, bootstrapVerified, prioritizedAll)
	if len(jobs) == 0 {
		return nil
	}

	return parallel(jobs, maxConcurrentAnnounce, func(job bridgeAnnounceJob) error {
		baseURL, err := url.Parse(job.targetURL)
		if err != nil {
			log.Debug().Err(err).Str("target_relay", job.targetURL).Msg("tunnel relay discovery bridge target skipped")
			return nil
		}
		req := types.DiscoveryAnnounceRequest{
			ProtocolVersion: types.DiscoveryVersion,
			Descriptor:      job.descriptor,
		}
		if err := utils.HTTPDoAPIPath(ctx, r.publicHTTPClient, baseURL, http.MethodPost, types.PathDiscoveryAnnounce, req, nil, nil); err != nil {
			if ctx.Err() != nil {
				r.clearBridgeCooldown(job.targetURL, job.descriptor.APIHTTPSAddr)
				return ctx.Err()
			}
			log.Debug().Err(err).Str("target_relay", job.targetURL).Str("announced_relay", job.descriptor.APIHTTPSAddr).Msg("tunnel relay discovery bridge announce failed")
			return nil
		}
		log.Debug().Str("target_relay", job.targetURL).Str("announced_relay", job.descriptor.APIHTTPSAddr).Msg("tunnel relay discovery bridge announce succeeded")
		return nil
	})
}

func (r *Refresher) planBridgeJobs(
	now time.Time,
	verifiedByURL map[string]types.RelayDescriptor,
	activeVerified []string,
	bootstrapVerified []string,
	prioritizedAll []string,
) []bridgeAnnounceJob {
	r.bridgeMu.Lock()
	defer r.bridgeMu.Unlock()

	var jobs []bridgeAnnounceJob
	planForTarget := func(targetURL string, candidates []string) {
		targetHost := relayOriginHost(targetURL)
		mem := r.ensureBridgeMemoryLocked(targetURL, now)
		count := 0
		for _, peerURL := range candidates {
			if count >= maxBridgedAnnouncesPerTarget {
				break
			}
			if peerURL == targetURL {
				continue
			}
			if peerHost := relayOriginHost(peerURL); targetHost != "" && peerHost == targetHost {
				continue
			}
			desc := verifiedByURL[peerURL]
			if seenExpiresAt, ok := mem.observed[peerURL]; ok && seenExpiresAt.After(now) {
				continue
			}
			if until, ok := mem.announced[peerURL]; ok && until.After(now) {
				continue
			}
			mem.announced[peerURL] = now.Add(DiscoveryDescriptorTTL)
			jobs = append(jobs, bridgeAnnounceJob{targetURL: targetURL, descriptor: desc})
			count++
		}
	}

	for _, activeURL := range activeVerified {
		planForTarget(activeURL, prioritizedAll)
	}
	for _, bootURL := range bootstrapVerified {
		planForTarget(bootURL, activeVerified)
	}
	return jobs
}

func (r *Refresher) clearBridgeCooldown(targetURL, peerURL string) {
	r.bridgeMu.Lock()
	if mem := r.bridge[targetURL]; mem != nil {
		delete(mem.announced, peerURL)
	}
	r.bridgeMu.Unlock()
}
