package portal

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/portal/acme"
	"github.com/gosuda/portal-tunnel/v2/portal/cache"
	"github.com/gosuda/portal-tunnel/v2/portal/direct"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/keyless"
	"github.com/gosuda/portal-tunnel/v2/portal/namespace"
	"github.com/gosuda/portal-tunnel/v2/portal/overlay"
	"github.com/gosuda/portal-tunnel/v2/portal/transport"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

var (
	errLeaseTokenAuthorityIsRequired        = errors.New("lease token authority is required")
	errLeaseTokenAuthorityPublicKeyRequired = errors.New("lease token authority public key is required")
	errLeaseTokenIssuerMustAbsoluteURL      = errors.New("lease token issuer must be an absolute URL")
	errLeaseSourceLimit                     = errors.New("visitor source reached its share of the lease")
)

const (
	defaultLeaseTTL                              = 2 * time.Minute
	maxLeaseTTL                                  = 10 * time.Minute
	defaultRegisterChallengeTTL                  = 2 * time.Minute
	defaultRegisterChallengeOutstandingPerSource = 32
	defaultRegisterChallengeOutstanding          = 256
	defaultPortReservationGrace                  = 5 * time.Minute
	defaultIdleKeepalive                         = 15 * time.Second
	maxClaimedStartedAge                         = 7 * 24 * time.Hour
	defaultReadyQueueLimit                       = 8
	defaultLeaseBridgeLimit                      = 128
	defaultLeaseBridgesPerSource                 = 96
	defaultLeaseWaitersPerSource                 = 32
	defaultReplicaLimit                          = 16
)

func requestedLeaseTTL(seconds int) (time.Duration, error) {
	if seconds <= 0 {
		return defaultLeaseTTL, nil
	}
	if seconds > int(maxLeaseTTL/time.Second) {
		return 0, errLeaseTTLExceeded
	}
	return time.Duration(seconds) * time.Second, nil
}

const approvalRequestTTL = 15 * time.Minute
const maxApprovalRequests = 256

// Pending publishers back off from approvalRetryMin to approvalRetryMax
// seconds. One retry spends ChallengeCost+RegisterCost (6) pre-auth units
// against a default refill of 10 per minute, so a shorter cap would drain the
// source budget of a single waiting publisher and turn approval into 429s.
const (
	approvalRetryMin = 5
	approvalRetryMax = 60
)

type approvalRequest struct {
	source      netip.Addr
	first, last time.Time
}

type leaseRegistry struct {
	pending        map[types.ServiceIdentityKey]approvalRequest
	records        []*leaseRecord
	rootHostname   string
	tokenAuthority identity.Authority
	tokenIssuer    string
	reverseURL     string
	overlay        *overlay.Runtime
	cache          *cache.Manager
	bps            *BPSManager
	udpPorts       portPool
	tcpPorts       portPool
	bindings       *keyless.BindingRegistry

	blocked        map[types.ServiceIdentityKey]blockedIdentity
	accessRevision uint64
	selectionOrder uint64

	udpEnabled, tcpPortEnabled bool
	udpMaxLeases, tcpMaxLeases int
	unapprovedPerSource        int

	mu sync.RWMutex
}

type blockedIdentity struct {
	pushedAt time.Time
	refusal  *apiError
}

func newLeaseRegistry(minPort, maxPort int, rootHostname string, tokenAuthority identity.Authority, tokenIssuer string, defaultIdentityBPS int64) (*leaseRegistry, error) {
	if tokenAuthority == nil {
		return nil, errLeaseTokenAuthorityIsRequired
	}
	tokenIdentity := tokenAuthority.Identity()
	if strings.TrimSpace(tokenIdentity.PublicKey) == "" {
		return nil, errLeaseTokenAuthorityPublicKeyRequired
	}
	issuerURL, err := url.Parse(strings.TrimSpace(tokenIssuer))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errLeaseTokenIssuerMustAbsoluteURL, err)
	}
	if issuerURL.Host == "" {
		return nil, errLeaseTokenIssuerMustAbsoluteURL
	}

	return &leaseRegistry{
		pending:        make(map[types.ServiceIdentityKey]approvalRequest),
		records:        make([]*leaseRecord, 0),
		rootHostname:   utils.NormalizeHostname(rootHostname),
		tokenAuthority: tokenAuthority,
		tokenIssuer:    tokenIssuer,
		reverseURL:     utils.ResolveAPIURL(issuerURL, types.PathSDKConnect).String(),
		bps:            NewBPSManager(defaultIdentityBPS),
		blocked:        make(map[types.ServiceIdentityKey]blockedIdentity),
		udpPorts:       newPortPool(minPort, maxPort, defaultPortReservationGrace),
		tcpPorts:       newPortPool(minPort, maxPort, defaultPortReservationGrace),
		bindings:       keyless.NewBindingRegistry(5 * time.Minute),
	}, nil
}

func (r *leaseRegistry) setTransportPolicy(udpEnabled bool, udpMaxLeases int, tcpEnabled bool, tcpMaxLeases int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.udpEnabled = udpEnabled
	r.udpMaxLeases = udpMaxLeases
	r.tcpPortEnabled = tcpEnabled
	r.tcpMaxLeases = tcpMaxLeases
}

func (r *leaseRegistry) udpPolicy() (bool, int) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.udpEnabled, r.udpMaxLeases
}

func (r *leaseRegistry) tcpPortPolicy() (bool, int) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.tcpPortEnabled, r.tcpMaxLeases
}

func (r *leaseRegistry) setIdentityAccess(key types.ServiceIdentityKey, access types.LeaseAccess, revision uint64) bool {
	if r == nil || !key.Valid() {
		return true
	}
	r.mu.Lock()
	if revision < r.accessRevision {
		r.mu.Unlock()
		return false
	}
	r.accessRevision = revision
	r.applyIdentityAccessLocked(key, access)
	var closeIdle []func()
	for _, record := range r.records {
		if record == nil || record.reverse == nil || record.ServiceKey() != key {
			continue
		}
		if access == types.LeaseRoutable {
			record.reverse.Resume()
		} else if closeStreams := record.reverse.Pause(); closeStreams != nil {
			closeIdle = append(closeIdle, closeStreams)
		}
	}
	r.mu.Unlock()
	for _, closeStreams := range closeIdle {
		closeStreams()
	}
	return true
}

func (r *leaseRegistry) suspendIdentity(key types.ServiceIdentityKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.applyIdentityAccessLocked(key, types.LeasePending)
}

func (r *leaseRegistry) applyIdentityAccessLocked(key types.ServiceIdentityKey, access types.LeaseAccess) {
	routable := access == types.LeaseRoutable
	switch access {
	case types.LeaseRoutable:
		delete(r.blocked, key)
	case types.LeaseDenied:
		r.blocked[key] = blockedIdentity{pushedAt: time.Now(), refusal: errLeaseDenied}
	default:
		r.blocked[key] = blockedIdentity{pushedAt: time.Now(), refusal: errLeaseRejected}
	}
	for _, record := range r.records {
		if record == nil || record.ServiceKey() != key {
			continue
		}
		if record.datagram != nil {
			record.datagram.SetEnabled(routable)
		}
		if !routable {
			record.mu.Lock()
			record.revokeBridgesLocked()
			record.mu.Unlock()
		}
	}
	if !routable {
		r.cache.DetachOwner(key)
	}
}

func (r *leaseRegistry) isRoutable(key types.ServiceIdentityKey) bool {
	if r == nil || !key.Valid() {
		return true
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.isRoutableLocked(key)
}

func (r *leaseRegistry) isRoutableLocked(key types.ServiceIdentityKey) bool {
	_, blocked := r.blocked[key]
	return !blocked
}

// admitBridge reserves lease capacity. A valid source is also held to its share,
// so one visitor cannot take all of it; a zero source is not.
func (r *leaseRegistry) admitBridge(ctx context.Context, record *leaseRecord, source netip.Prefix, inbound net.Conn) (*leaseBridge, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if record == nil || r.recordByLease(record.ServiceKey(), record.id, time.Now()) != record {
		return nil, errLeaseNotFound
	}
	if !r.isRoutableLocked(record.ServiceKey()) {
		return nil, errLeaseRejected
	}
	record.mu.Lock()
	defer record.mu.Unlock()
	if record.closed || ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if record.sourceAtLimitLocked(source) {
		if now := time.Now(); now.Sub(record.sourceWarn) >= time.Minute {
			record.sourceWarn = now
			log.Warn().Str("source", source.String()).Str("lease_id", record.id).
				Msg("one visitor source reached its share of a tunnel's connections; refusing it new ones on this lease until others finish")
		}
		return nil, errLeaseSourceLimit
	}
	if len(record.bridges) >= defaultLeaseBridgeLimit {
		return nil, errLeaseRejected
	}
	ctx, cancel := context.WithCancel(ctx)
	bridge := &leaseBridge{ctx: ctx, cancel: cancel, source: source, inbound: inbound}
	if record.bridges == nil {
		record.bridges = make(map[*leaseBridge]struct{})
	}
	record.bridges[bridge] = struct{}{}
	return bridge, nil
}

func (r *leaseRegistry) activateBridge(record *leaseRecord, bridge *leaseBridge, reverse, inbound net.Conn) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.recordByLease(record.ServiceKey(), record.id, time.Now()) != record {
		return errLeaseNotFound
	}
	if !r.isRoutableLocked(record.ServiceKey()) {
		return errLeaseRejected
	}
	record.mu.Lock()
	defer record.mu.Unlock()
	if _, exists := record.bridges[bridge]; !exists || record.closed || bridge.ctx.Err() != nil {
		return net.ErrClosed
	}
	bridge.reverse = reverse
	if inbound != nil {
		bridge.inbound = inbound
	}
	return nil
}

func (r *leaseRegistry) CloseAll() []*leaseRecord {
	r.mu.Lock()
	out := r.records
	for _, record := range out {
		if record != nil && record.reverse != nil {
			r.bps.ResetIdentityLimiter(record.ServiceKey())
		}
		if record != nil && r.overlay != nil {
			r.overlay.ForgetLease(record.id)
		}
	}
	r.records = nil
	r.mu.Unlock()

	for _, record := range out {
		r.closeRecord(record)
	}
	return out
}

func (r *leaseRegistry) Lookup(host string) (*leaseRecord, bool) {
	host = utils.NormalizeHostname(host)
	if host == "" {
		return nil, false
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	now := time.Now()
	localTLS := namespace.IsLocalTLSHostname(host, r.rootHostname)
	var wildcard *leaseRecord
	for _, record := range r.records {
		if record == nil || !record.isPublicEntry() || record.isExpired(now) {
			continue
		}
		if localTLS {
			if record.Namespace == types.LocalTLSNamespaceV1 && record.CanonicalHostname == host {
				return record, true
			}
			continue
		}
		for _, hostname := range record.hostnames() {
			if hostname == host {
				return record, true
			}
			if wildcard == nil && utils.HostnameMatchesPattern(hostname, host) {
				wildcard = record
			}
		}
	}
	if wildcard != nil {
		return wildcard, true
	}
	return nil, false
}

func (r *leaseRegistry) recordByKey(key types.ServiceIdentityKey, now time.Time) *leaseRecord {
	for _, record := range r.records {
		if record == nil || record.reverse == nil || record.isExpired(now) {
			continue
		}
		if record.ServiceKey() == key {
			return record
		}
	}
	return nil
}

// selectReplica rotates live leases of one identity and TLS namespace under the
// registry lock, skipping leases without a ready reverse stream when
// requireReady is set. Siblings in another namespace serve other certificates,
// so they never receive this namespace's traffic. Selection order is compared
// only within an identity, so unrelated traffic cannot skew its round-robin order.
func (r *leaseRegistry) selectReplica(key types.ServiceIdentityKey, namespace string, tried map[string]bool, requireReady bool) *leaseRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.isRoutableLocked(key) {
		return nil
	}
	now := time.Now()
	var selected *leaseRecord
	for _, record := range r.records {
		if record == nil || !record.replica {
			continue
		}
		if record.ServiceKey() != key || record.Namespace != namespace {
			continue
		}
		unready := requireReady && record.reverse.ReadyCount() == 0
		if record.isExpired(now) || tried[record.id] || unready {
			continue
		}
		if selected == nil || record.lastSelected < selected.lastSelected {
			selected = record
		}
	}
	if selected != nil {
		r.selectionOrder++
		selected.lastSelected = r.selectionOrder
	}
	return selected
}

func (r *leaseRegistry) recordByLease(key types.ServiceIdentityKey, leaseID string, now time.Time) *leaseRecord {
	for _, record := range r.records {
		if record == nil || record.reverse == nil || record.isExpired(now) {
			continue
		}
		if record.id == leaseID && record.ServiceKey() == key {
			return record
		}
	}
	return nil
}

func (r *leaseRegistry) recordForVerifiedLeaseLocked(key types.ServiceIdentityKey, leaseID string, now time.Time) (*leaseRecord, error) {
	if record := r.recordByLease(key, leaseID, now); record != nil {
		return record, nil
	}
	if r.recordByKey(key, now) != nil {
		return nil, errUnauthorized
	}
	return nil, errLeaseNotFound
}

func (r *leaseRegistry) sweepRegisterChallengeLocked(now time.Time, sourceAddr netip.Addr) (int, int) {
	pending := 0
	globalPending := 0
	for i := 0; i < len(r.records); {
		record := r.records[i]
		if record == nil || record.registerChallenge == nil {
			i++
			continue
		}
		if record.isExpired(now) {
			r.deleteRecord(i)
			continue
		}
		globalPending++
		if utils.SourcePrefix(record.sourceAddr) == utils.SourcePrefix(sourceAddr) {
			pending++
		}
		i++
	}
	return pending, globalPending
}

func (r *leaseRegistry) issueRegisterChallenge(req types.RegisterChallengeRequest, domain, uri string, sourceAddr netip.Addr) (types.RegisterChallengeResponse, error) {
	if r == nil {
		return types.RegisterChallengeResponse{}, errFeatureUnavailable
	}
	if req.ProtocolVersion != "" && req.ProtocolVersion != types.SDKVersion {
		return types.RegisterChallengeResponse{}, &apiError{
			status: http.StatusUpgradeRequired,
			code:   types.APIErrorCodeProtocolIncompatible,
			msg:    fmt.Sprintf("SDK protocol %q is unsupported; this relay supports %q; upgrade the SDK or choose a compatible relay", req.ProtocolVersion, types.SDKVersion),
		}
	}
	if _, err := requestedLeaseTTL(req.TTL); err != nil {
		return types.RegisterChallengeResponse{}, err
	}

	now := time.Now().UTC()
	challenge, err := identity.NewRegisterChallenge(req, domain, uri, now, defaultRegisterChallengeTTL)
	if err != nil {
		return types.RegisterChallengeResponse{}, err
	}
	if _, _, err := r.resolveRegisterHostnames(challenge.Request.Identity, challenge.Request.Namespace); err != nil {
		return types.RegisterChallengeResponse{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	pending, globalPending := r.sweepRegisterChallengeLocked(now, sourceAddr)
	if pending >= defaultRegisterChallengeOutstandingPerSource || globalPending >= defaultRegisterChallengeOutstanding {
		return types.RegisterChallengeResponse{}, errRegisterChallengePending
	}
	r.records = append(r.records, &leaseRecord{
		ExpiresAt:         challenge.ExpiresAt,
		sourceAddr:        sourceAddr,
		registerChallenge: challenge,
	})

	return types.RegisterChallengeResponse{
		Replica:     req.Replica,
		ChallengeID: challenge.ChallengeID,
		ExpiresAt:   challenge.ExpiresAt,
		SIWEMessage: challenge.SIWEMessage,
	}, nil
}

func (r *leaseRegistry) consumeVerifiedRegisterChallenge(req types.RegisterRequest) (*identity.RegisterChallenge, netip.Addr, error) {
	challengeID := strings.TrimSpace(req.ChallengeID)
	if challengeID == "" {
		return nil, netip.Addr{}, identity.ErrRegisterChallengeNotFound
	}

	now := time.Now().UTC()
	r.mu.Lock()
	defer r.mu.Unlock()

	for i, record := range r.records {
		if record == nil || record.registerChallenge == nil || record.registerChallenge.ChallengeID != challengeID {
			continue
		}
		challenge, source := record.registerChallenge, record.sourceAddr
		if challenge.Expired(now) {
			r.deleteRecord(i)
			return nil, netip.Addr{}, identity.ErrRegisterChallengeExpired
		}
		if err := challenge.Verify(req, now); err != nil {
			return nil, netip.Addr{}, err
		}

		r.deleteRecord(i)
		return challenge, source, nil
	}
	return nil, netip.Addr{}, identity.ErrRegisterChallengeNotFound
}

func (r *leaseRegistry) verifySigningAccessTokenLease(req *http.Request) (string, bool) {
	now := time.Now().UTC()
	claims, err := identity.VerifyLeaseAccessToken(req.Header.Get(types.HeaderAccessToken), r.tokenAuthority.Identity().PublicKey, r.tokenIssuer, now)
	if err != nil {
		return "", false
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	record, err := r.recordForVerifiedLeaseLocked(claims.Identity.ServiceKey(), claims.LeaseID, now)
	if err != nil {
		return "", false
	}
	if !record.isPublicEntry() {
		return "", false
	}
	if !r.isRoutableLocked(record.ServiceKey()) {
		return "", false
	}
	return claims.LeaseID, true
}

func (r *leaseRegistry) Touch(key types.ServiceIdentityKey, leaseID string, sourceAddr netip.Addr, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()

	record := r.recordByLease(key, leaseID, now)
	if record == nil {
		return
	}
	record.LastSeenAt = now
	if sourceAddr.IsValid() {
		record.sourceAddr = sourceAddr
	}
}

func (r *leaseRegistry) collectCleanupExpiredLocked(now time.Time) []*leaseRecord {
	var expired []*leaseRecord
	for i := 0; i < len(r.records); {
		record := r.records[i]
		if record != nil && record.isExpired(now) {
			expired = append(expired, record)
			r.deleteRecord(i)
			continue
		}
		i++
	}
	return expired
}

func (r *leaseRegistry) pruneLifecycleBlockedLocked(now time.Time) {
	for key, blocked := range r.blocked {
		if now.Sub(blocked.pushedAt) <= defaultRegisterChallengeTTL {
			continue
		}
		if r.recordByKey(key, now) == nil {
			delete(r.blocked, key)
		}
	}
}

func (r *leaseRegistry) cleanupExpired(now time.Time) []*leaseRecord {
	r.mu.Lock()
	expired := r.collectCleanupExpiredLocked(now)
	for key, req := range r.pending {
		if !now.Before(req.last.Add(approvalRequestTTL)) {
			delete(r.pending, key)
		}
	}
	r.pruneLifecycleBlockedLocked(now)
	r.mu.Unlock()

	for _, record := range expired {
		r.closeRecord(record)
	}
	return expired
}

func (r *leaseRegistry) includePublicLeaseLocked(record *leaseRecord, now time.Time) bool {
	if record == nil || !record.isPublicEntry() || record.isExpired(now) {
		return false
	}
	if record.Metadata.Hide {
		return false
	}
	if record.reverse == nil {
		return true
	}
	if !r.isRoutableLocked(record.ServiceKey()) {
		return false
	}
	since := time.Duration(0)
	if !record.LastSeenAt.IsZero() {
		since = max(now.Sub(record.LastSeenAt), 0)
	}
	if record.reverse.ReadyCount() == 0 && since >= 3*time.Minute {
		return false
	}
	return true
}

func (r *leaseRegistry) collectPublicLeasesLocked(now time.Time) []types.Lease {
	leases := make([]types.Lease, 0, len(r.records))
	byIdentity := make(map[types.ServiceIdentityKey]int)
	var representatives []string
	for _, record := range r.records {
		if !r.includePublicLeaseLocked(record, now) {
			continue
		}
		lease := r.publicLease(record, now)
		key := record.ServiceKey()
		index, found := byIdentity[key]
		if !found {
			byIdentity[key] = len(leases)
			leases = append(leases, lease)
			representatives = append(representatives, record.id)
			continue
		}
		// Metadata comes from a deterministic live representative, while service
		// availability and continuity aggregate all visible replicas.
		previous := leases[index]
		if record.id < representatives[index] {
			leases[index] = lease
			representatives[index] = record.id
		}
		leases[index].Ready = previous.Ready + lease.Ready
		if previous.FirstSeenAt.Before(lease.FirstSeenAt) {
			leases[index].FirstSeenAt = previous.FirstSeenAt
		} else {
			leases[index].FirstSeenAt = lease.FirstSeenAt
		}
		if previous.LastSeenAt.After(lease.LastSeenAt) {
			leases[index].LastSeenAt = previous.LastSeenAt
		} else {
			leases[index].LastSeenAt = lease.LastSeenAt
		}
		if previous.ExpiresAt.After(lease.ExpiresAt) {
			leases[index].ExpiresAt = previous.ExpiresAt
		} else {
			leases[index].ExpiresAt = lease.ExpiresAt
		}
	}
	return leases
}

func (r *leaseRegistry) PublicLeases(now time.Time) []types.Lease {
	r.mu.RLock()
	defer r.mu.RUnlock()

	return r.collectPublicLeasesLocked(now)
}

// requestApproval retains only the authenticated service key, source and times.
func (r *leaseRegistry) requestApproval(key types.ServiceIdentityKey, source netip.Addr, now time.Time) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	fromSource := 0
	prefix := utils.SourcePrefix(source)
	for owner, p := range r.pending {
		if !now.Before(p.last.Add(approvalRequestTTL)) {
			delete(r.pending, owner)
			continue
		}
		if utils.SourcePrefix(p.source) == prefix {
			fromSource++
		}
	}
	p, found := r.pending[key]
	if (!found && len(r.pending) >= maxApprovalRequests) ||
		((!found || utils.SourcePrefix(p.source) != prefix) && r.unapprovedPerSource > 0 && fromSource >= r.unapprovedPerSource) {
		return approvalRetryMax, &apiError{types.APIErrorCodeApprovalQueueFull, "approval request budget exhausted", http.StatusServiceUnavailable}
	}
	if !found {
		p.first = now
	}
	p.source = source
	p.last = now
	r.pending[key] = p
	return min(approvalRetryMax, approvalRetryMin+int(now.Sub(p.first).Seconds())), nil
}

func (r *leaseRegistry) PendingApprovals(now time.Time) []types.PendingApproval {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []types.PendingApproval
	for key, p := range r.pending {
		if now.Before(p.last.Add(approvalRequestTTL)) {
			out = append(out, types.PendingApproval{IdentityKey: key.String(), FirstSeenAt: p.first, LastSeenAt: p.last, ExpiresAt: p.last.Add(approvalRequestTTL)})
		}
	}
	slices.SortFunc(out, func(a, b types.PendingApproval) int { return strings.Compare(a.IdentityKey, b.IdentityKey) })
	return out
}

func (r *leaseRegistry) PolicyLeases(now time.Time) []types.PolicyLease {
	r.mu.RLock()
	defer r.mu.RUnlock()

	leases := make([]types.PolicyLease, 0, len(r.records))
	for _, record := range r.records {
		if record == nil || record.reverse == nil || record.isExpired(now) {
			continue
		}
		clientIP := "<unknown>"
		if record.sourceAddr.IsValid() {
			clientIP = record.sourceAddr.String()
		}
		identityKey := record.ServiceKey()
		serializedIdentityKey := identityKey.String()
		leases = append(leases, types.PolicyLease{
			Lease:       r.publicLease(record, now),
			LeaseID:     record.id,
			IdentityKey: serializedIdentityKey,
			BPS:         r.bps.IdentityBPS(identityKey),
			ClientIP:    clientIP,
			ReportedIP:  record.ReportedIP,
		})
	}
	return leases
}

func (r *leaseRegistry) stats(now time.Time) (activeLeases, activeUDPFlows int64) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, record := range r.records {
		if record == nil || record.reverse == nil || record.isExpired(now) {
			continue
		}
		activeLeases++
		if record.datagram != nil {
			activeUDPFlows += record.datagram.ActiveFlowCount()
		}
	}
	return activeLeases, activeUDPFlows
}

func (r *leaseRegistry) deleteRecord(i int) {
	record := r.records[i]
	if record != nil {
		r.cache.Detach(record.cacheLeaseLocked())
		if r.overlay != nil {
			r.overlay.ForgetLease(record.id)
		}
	}
	last := len(r.records) - 1
	r.records[i] = r.records[last]
	r.records[last] = nil
	r.records = r.records[:last]
	if record != nil && record.reverse != nil {
		if key := record.ServiceKey(); r.recordByKey(key, time.Time{}) == nil {
			r.bps.ResetIdentityLimiter(key)
		}
	}
}

func (r *leaseRegistry) publicLease(record *leaseRecord, now time.Time) types.Lease {
	lease := types.Lease{
		Namespace:         record.Namespace,
		Name:              record.Name,
		Address:           record.Address,
		ExpiresAt:         record.ExpiresAt,
		FirstSeenAt:       record.FirstSeenAt,
		LastSeenAt:        record.LastSeenAt,
		Hostname:          record.Hostname,
		CanonicalHostname: record.CanonicalHostname,
		CanonicalReady:    record.Namespace == types.LocalTLSNamespaceV1 && now.Before(record.localTLSNotAfter) && now.Before(record.ExpiresAt),
		UDPEnabled:        record.datagram != nil,
		TCPEnabled:        record.tcpPort > 0,
		Metadata:          record.Metadata.Copy(),
	}
	if record.tcpPort > 0 {
		lease.TCPAddr = net.JoinHostPort(r.rootHostname, strconv.Itoa(record.tcpPort))
	}
	if record.datagram != nil {
		lease.UDPAddr = net.JoinHostPort(r.rootHostname, strconv.Itoa(record.datagram.UDPPort()))
	}
	if record.reverse != nil {
		lease.Ready = record.reverse.ReadyCount()
	}
	return lease
}

func (r *leaseRegistry) closeRecord(record *leaseRecord) {
	if record == nil {
		return
	}
	record.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	if record.datagram != nil {
		r.udpPorts.release(record.datagram.UDPPort(), record)
	}
	if record.tcpPort > 0 {
		r.tcpPorts.release(record.tcpPort, record)
	}
}

func (r *leaseRegistry) rollbackRecord(record *leaseRecord) {
	if record == nil {
		return
	}
	record.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	if record.datagram != nil {
		r.udpPorts.rollback(record.datagram.UDPPort(), record)
	}
	if record.tcpPort > 0 {
		r.tcpPorts.rollback(record.tcpPort, record)
	}
}

var errPortExhausted = errors.New("no ports available")

type portReservation struct {
	port      int
	expiresAt time.Time
}

type portAllocation struct {
	discard     bool // revoked owner cannot retain grace reservations on close
	record      *leaseRecord
	reservation portReservation
}

// portPool is registry-owned reservation metadata; all access holds leaseRegistry.mu.
type portPool struct {
	available []int
	inUse     map[int]portAllocation
	reserved  map[types.ServiceIdentityKey]portReservation
	grace     time.Duration
}

func newPortPool(min, max int, grace time.Duration) portPool {
	if min <= 0 || max <= 0 || min > max {
		return portPool{
			inUse:    make(map[int]portAllocation),
			reserved: make(map[types.ServiceIdentityKey]portReservation),
			grace:    grace,
		}
	}

	available := make([]int, 0, max-min+1)
	for port := min; port <= max; port++ {
		available = append(available, port)
	}
	return portPool{
		available: available,
		inUse:     make(map[int]portAllocation),
		reserved:  make(map[types.ServiceIdentityKey]portReservation),
		grace:     grace,
	}
}

func (a *portPool) allocate(record *leaseRecord) (int, error) {
	a.cleanupExpired(time.Now())

	key := record.ServiceKey()
	if res, ok := a.reserved[key]; ok {
		delete(a.reserved, key)
		a.inUse[res.port] = portAllocation{record: record, reservation: res}
		return res.port, nil
	}

	if len(a.available) == 0 {
		return 0, errPortExhausted
	}

	port := a.available[0]
	a.available = a.available[1:]
	a.inUse[port] = portAllocation{record: record}
	return port, nil
}

func (a *portPool) rollback(port int, record *leaseRecord) {
	allocation, ok := a.inUse[port]
	if !ok || allocation.record != record {
		return
	}
	delete(a.inUse, port)
	key := record.ServiceKey()
	if res := allocation.reservation; res.port != 0 && time.Now().Before(res.expiresAt) {
		if _, exists := a.reserved[key]; !exists {
			a.reserved[key] = res
			return
		}
	}
	a.available = append(a.available, port)
}

func (a *portPool) release(port int, record *leaseRecord) {
	owner, ok := a.inUse[port]
	if !ok || owner.record != record {
		return
	}
	delete(a.inUse, port)
	key := record.ServiceKey()

	if owner.discard {
		a.available = append(a.available, port)
		return
	}

	if prev, exists := a.reserved[key]; exists {
		a.available = append(a.available, prev.port)
	}

	a.reserved[key] = portReservation{
		port:      port,
		expiresAt: time.Now().Add(a.grace),
	}
	a.cleanupExpired(time.Now())
}

func (a *portPool) cleanupExpired(now time.Time) {
	for key, res := range a.reserved {
		if now.After(res.expiresAt) {
			delete(a.reserved, key)
			a.available = append(a.available, res.port)
		}
	}
}

func (r *leaseRegistry) refuseChallengeOverBudget(key types.ServiceIdentityKey, challengeID string, source netip.Addr) error {
	now := time.Now().UTC()
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.unapprovedPerSource <= 0 || !source.IsValid() || r.isRoutableLocked(key) {
		return nil
	}
	held := make(map[types.ServiceIdentityKey]struct{})
	prefix := utils.SourcePrefix(source)
	for owner, req := range r.pending {
		if owner != key && utils.SourcePrefix(req.source) == prefix && now.Before(req.last.Add(approvalRequestTTL)) {
			held[owner] = struct{}{}
		}
	}
	issued := -1
	for i, record := range r.records {
		if record == nil || record.isExpired(now) {
			continue
		}
		var holder types.ServiceIdentityKey
		var isIssued bool
		switch {
		case record.registerChallenge != nil && utils.SourcePrefix(record.sourceAddr) == prefix:
			holder = record.registerChallenge.Request.Identity.ServiceKey()
			isIssued = record.registerChallenge.ChallengeID == challengeID
		case record.reverse != nil && utils.SourcePrefix(record.registerSource) == prefix:
			holder = record.ServiceKey()
		default:
			continue
		}
		if isIssued {
			issued = i
		}
		if holder != key && !r.isRoutableLocked(holder) {
			held[holder] = struct{}{}
		}
	}
	if len(held) >= r.unapprovedPerSource {
		if issued >= 0 {
			r.deleteRecord(issued)
		}
		return errUnapprovedLeaseLimit
	}
	return nil
}

func (r *leaseRegistry) resolveRegisterHostnames(leaseIdentity types.Identity, namespaceID string) (string, string, error) {
	var publicHostname string
	if leaseIdentity.Name != "" {
		var err error
		publicHostname, err = namespace.AliasHostname(leaseIdentity.Name, r.rootHostname)
		if err != nil {
			return "", "", err
		}
	}
	if namespaceID == "" {
		return publicHostname, "", nil
	}
	if namespaceID != types.LocalTLSNamespaceV1 {
		return "", "", fmt.Errorf("unsupported namespace %q", namespaceID)
	}
	canonicalHostname, err := namespace.LocalTLSHostname(leaseIdentity.Name, leaseIdentity.Address, r.rootHostname)
	if err != nil {
		return "", "", err
	}
	return publicHostname, canonicalHostname, nil
}

func clampRegisterStartedAt(requested time.Time, issuedAt time.Time) time.Time {
	if requested.IsZero() || !requested.Before(issuedAt) {
		return issuedAt
	}
	firstSeenAt := requested.UTC()
	if floor := issuedAt.Add(-maxClaimedStartedAge); firstSeenAt.Before(floor) {
		firstSeenAt = floor
	}
	return firstSeenAt
}

func validateLeaseDirectStatement(leaseIdentity types.Identity, raw string, now time.Time) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	stmt, err := direct.DecodeStatement(trimmed)
	if err != nil {
		return fmt.Errorf("invalid direct_statement metadata: %w", err)
	}
	verified, err := direct.VerifyStatement(stmt, now)
	if err != nil {
		return fmt.Errorf("invalid direct_statement metadata: %w", err)
	}
	if !strings.EqualFold(verified.Address, leaseIdentity.Address) {
		return errors.New("direct_statement signer does not match lease identity address")
	}
	leaseName := strings.TrimSpace(leaseIdentity.Name)
	if !strings.EqualFold(verified.Name, leaseName) {
		return errors.New("direct_statement service name does not match lease identity name")
	}
	return nil
}

func (r *leaseRegistry) buildRegisterRecord(req types.RegisterChallengeRequest, sourceAddr netip.Addr, reportedIP string, served *acme.TLSMaterial) (*leaseRecord, string, error) {
	leaseIdentity := req.Identity
	useOverlay := req.Overlay || req.OverlayRequire
	hasExclusiveTransport := req.UDPEnabled || req.TCPEnabled || req.Cache || useOverlay
	if req.Replica && hasExclusiveTransport {
		return nil, "", errReplicaMode
	}
	if req.OverlayRequire && req.UDPEnabled {
		return nil, "", errOverlayUDPIncompatible
	}
	if err := req.Metadata.Validate(); err != nil {
		return nil, "", err
	}
	if err := validateLeaseDirectStatement(leaseIdentity, req.Metadata.DirectStatement, time.Now().UTC()); err != nil {
		return nil, "", err
	}
	ttl, err := requestedLeaseTTL(req.TTL)
	if err != nil {
		return nil, "", err
	}
	publicHostname, canonicalHostname, err := r.resolveRegisterHostnames(leaseIdentity, req.Namespace)
	if err != nil {
		return nil, "", err
	}
	if publicHostname == "" && canonicalHostname == "" && !req.UDPEnabled && !req.TCPEnabled {
		return nil, "", errUnnamedHTTPNeedsLocalTLS
	}
	udpEnabled, _ := r.udpPolicy()
	tcpPortEnabled, _ := r.tcpPortPolicy()
	if req.UDPEnabled && !udpEnabled {
		return nil, "", errUDPDisabled
	}
	if req.TCPEnabled && !tcpPortEnabled {
		return nil, "", errTCPPortDisabled
	}
	leaseID := utils.RandomID("lease_")
	accessToken, claims, err := identity.IssueLeaseAccessToken(r.tokenAuthority, r.tokenIssuer, leaseIdentity, leaseID, ttl)
	if err != nil {
		return nil, "", err
	}
	expiresAt := claims.Expiry.Time().UTC()
	issuedAt := claims.IssuedAt.Time().UTC()
	sanitizedReportedIP := ""
	if !useOverlay {
		sanitizedReportedIP = utils.SanitizeReportedIP(reportedIP)
	}
	record := &leaseRecord{
		Identity:          leaseIdentity,
		Namespace:         req.Namespace,
		id:                leaseID,
		Hostname:          publicHostname,
		CanonicalHostname: canonicalHostname,
		Metadata:          req.Metadata.Copy(),
		Overlay:           useOverlay,
		OverlayRequire:    req.OverlayRequire,
		replica:           req.Replica,
		ExpiresAt:         expiresAt,
		FirstSeenAt:       clampRegisterStartedAt(req.StartedAt, issuedAt),
		LastSeenAt:        issuedAt,
		sourceAddr:        sourceAddr,
		registerSource:    sourceAddr,
		ReportedIP:        sanitizedReportedIP,
		reverse:           transport.NewReversePool(defaultIdleKeepalive, defaultReadyQueueLimit),
	}
	if served != nil {
		record.pinnedChain = served.CertPEM
	}
	return record, accessToken, nil
}

func (r *leaseRegistry) allocateRegisterTransportsLocked(record *leaseRecord, req types.RegisterChallengeRequest) error {
	if req.UDPEnabled {
		port, err := r.udpPorts.allocate(record)
		if err != nil {
			return errUDPPortExhausted
		}
		record.datagram = transport.NewRelayDatagram(record.ServiceKey(), port)
	}
	if req.TCPEnabled {
		port, err := r.tcpPorts.allocate(record)
		if err != nil {
			return errTCPPortExhausted
		}
		record.tcpPort = port
	}
	return nil
}

func (r *leaseRegistry) checkRegisterCapacityLocked(record *leaseRecord, now time.Time) error {
	checkUDP := record.datagram != nil && r.udpMaxLeases > 0
	checkTCP := record.tcpPort > 0 && r.tcpMaxLeases > 0
	if !checkUDP && !checkTCP {
		return nil
	}
	identityKey := record.ServiceKey()
	udpLeases := 0
	tcpLeases := 0
	for _, existing := range r.records {
		if existing == nil || existing.isExpired(now) || existing.ServiceKey() == identityKey {
			continue
		}
		if existing.datagram != nil {
			udpLeases++
		}
		if existing.tcpPort > 0 {
			tcpLeases++
		}
	}
	if checkUDP && udpLeases >= r.udpMaxLeases {
		return errUDPCapacityExceeded
	}
	if checkTCP && tcpLeases >= r.tcpMaxLeases {
		return errTCPPortCapacityExceeded
	}
	return nil
}

// joinRegisterReplicasLocked carries continuity from live leases of the same
// identity. A replica also shares their alias and may not join an exclusive
// lease; the alias epoch survives while this identity keeps the alias.
func (r *leaseRegistry) joinRegisterReplicasLocked(record *leaseRecord, identityKey types.ServiceIdentityKey, req types.RegisterChallengeRequest, now time.Time) error {
	replicas := 0
	for _, existing := range r.records {
		if existing == nil || existing.reverse == nil || existing.isExpired(now) {
			continue
		}
		if existing.ServiceKey() != identityKey {
			continue
		}
		if req.Replica {
			if !existing.replica {
				return errReplicaConflict
			}
			record.Hostname = existing.Hostname
			replicas++
		}
		if !existing.FirstSeenAt.IsZero() && existing.FirstSeenAt.Before(record.FirstSeenAt) {
			record.FirstSeenAt = existing.FirstSeenAt
		}
	}
	if replicas >= defaultReplicaLimit {
		return errReplicaLimit
	}
	return nil
}

func (r *leaseRegistry) assignAliasEpochLocked(record *leaseRecord, identityKey types.ServiceIdentityKey, now time.Time) {
	record.AliasEpoch = ""
	if record.Hostname == "" {
		return
	}
	for _, existing := range r.records {
		if existing == nil || existing.isExpired(now) || existing.ServiceKey() != identityKey {
			continue
		}
		if existing.Hostname == record.Hostname && existing.AliasEpoch != "" {
			record.AliasEpoch = existing.AliasEpoch
			return
		}
	}
	record.AliasEpoch = utils.RandomID("alias_")
}

func (r *leaseRegistry) checkRegisterHostnameLocked(record *leaseRecord, identityKey types.ServiceIdentityKey, req types.RegisterChallengeRequest, now time.Time) error {
	for _, existing := range r.records {
		if existing == nil || !existing.isPublicEntry() || existing.isExpired(now) {
			continue
		}
		if existing.ServiceKey() == identityKey {
			continue
		}
		if record.CanonicalHostname != "" && existing.CanonicalHostname == record.CanonicalHostname {
			return errHostnameConflict
		}
		if existing.Hostname != "" && existing.Hostname == record.Hostname {
			// Raw endpoints use <root>:<port> and Local TLS has its own canonical
			// hostname, so only alias-only HTTP leases need the alias.
			aliasOnlyHTTP := req.Namespace != types.LocalTLSNamespaceV1 && !req.UDPEnabled && !req.TCPEnabled
			if aliasOnlyHTTP {
				return errHostnameConflict
			}
			record.Hostname = ""
		}
	}
	return nil
}

func (r *leaseRegistry) validateRegisterLocked(record *leaseRecord, identityKey types.ServiceIdentityKey, req types.RegisterChallengeRequest, now time.Time) error {
	if err := r.joinRegisterReplicasLocked(record, identityKey, req, now); err != nil {
		return err
	}
	if err := r.checkRegisterHostnameLocked(record, identityKey, req, now); err != nil {
		return err
	}
	return r.checkRegisterCapacityLocked(record, now)
}

type preparedRegistration struct {
	record      *leaseRecord
	accessToken string
	endpoint    types.ReverseEndpoint
}

func (r *leaseRegistry) prepareRegister(req types.RegisterChallengeRequest, sourceAddr netip.Addr, reportedIP string, self types.RelayDescriptor, descriptors []types.RelayDescriptor, served *acme.TLSMaterial) (preparedRegistration, error) {
	if r == nil {
		return preparedRegistration{}, errFeatureUnavailable
	}
	record, accessToken, err := r.buildRegisterRecord(req, sourceAddr, reportedIP, served)
	if err != nil {
		return preparedRegistration{}, err
	}
	// A required gateway must be available before the HTTP handler suspends
	// the existing lease or registration allocates any transport resources.
	endpointInput := reverseEndpointInput{
		leaseIdentity:  record.Identity,
		leaseID:        record.id,
		expiresAt:      record.ExpiresAt,
		useOverlay:     record.Overlay,
		overlayRequire: record.OverlayRequire,
	}
	endpoint, err := r.buildReverseEndpoint(endpointInput, self, descriptors)
	if err != nil {
		if record.Overlay && r.overlay != nil {
			r.overlay.ForgetLease(record.id)
		}
		return preparedRegistration{}, err
	}
	return preparedRegistration{record: record, accessToken: accessToken, endpoint: endpoint}, nil
}

func (r *leaseRegistry) commitRegister(req types.RegisterChallengeRequest, registration preparedRegistration, suspendExclusive bool) (*leaseRecord, *leaseRecord, types.RegisterResponse, error) {
	record := registration.record
	forgetOverlay := func() {
		if record.Overlay && r.overlay != nil {
			r.overlay.ForgetLease(record.id)
		}
	}
	identityKey := record.ServiceKey()

	r.mu.Lock()
	if err := r.allocateRegisterTransportsLocked(record, req); err != nil {
		r.mu.Unlock()
		forgetOverlay()
		r.rollbackRecord(record)
		return nil, nil, types.RegisterResponse{}, err
	}
	r.mu.Unlock()

	if err := record.Start(); err != nil {
		forgetOverlay()
		r.rollbackRecord(record)
		return nil, nil, types.RegisterResponse{}, err
	}

	r.mu.Lock()
	now := time.Now()
	if err := r.validateRegisterLocked(record, identityKey, req, now); err != nil {
		r.mu.Unlock()
		forgetOverlay()
		r.rollbackRecord(record)
		return nil, nil, types.RegisterResponse{}, err
	}
	if suspendExclusive && !req.Replica {
		r.applyIdentityAccessLocked(identityKey, types.LeasePending)
		if record.datagram != nil {
			record.datagram.SetEnabled(false)
		}
	}
	r.assignAliasEpochLocked(record, identityKey, now)
	// An exclusive lease replaces every live lease of its identity, including
	// replicas. A replica joins its live siblings and replaces none of them.
	var replaced *leaseRecord
	var retired []*leaseRecord
	for i := 0; i < len(r.records); i++ {
		existing := r.records[i]
		if existing == nil || existing.ServiceKey() != identityKey {
			continue
		}
		if existing.reverse == nil {
			if existing.isPublicEntry() && existing.CanonicalHostname == record.CanonicalHostname {
				r.deleteRecord(i)
				i--
			}
			continue
		}
		if req.Replica {
			continue
		}
		if replaced == nil {
			replaced = existing
		} else {
			retired = append(retired, existing)
		}
		r.deleteRecord(i)
		i--
	}
	r.cache.Register(record.cacheLeaseLocked(), req)
	r.records = append(r.records, record)
	r.mu.Unlock()

	for _, previous := range retired {
		r.closeRecord(previous)
	}
	if replaced != nil {
		r.closeRecord(replaced)
	}

	r.mu.RLock()
	_, err := r.recordForVerifiedLeaseLocked(identityKey, record.id, time.Now().UTC())
	r.mu.RUnlock()
	if err != nil {
		r.mu.Lock()
		for i, current := range r.records {
			if current == record {
				r.deleteRecord(i)
				break
			}
		}
		r.mu.Unlock()
		if r.overlay != nil {
			r.overlay.ForgetLease(record.id)
		}
		r.rollbackRecord(record)
		return nil, replaced, types.RegisterResponse{}, err
	}

	resp := types.RegisterResponse{
		Identity:          record.Identity,
		Namespace:         record.Namespace,
		Hostname:          record.Hostname,
		AliasEpoch:        record.AliasEpoch,
		CanonicalHostname: record.CanonicalHostname,
		ExpiresAt:         record.ExpiresAt,
		AccessToken:       registration.accessToken,
		ReverseEndpoint:   registration.endpoint,
		UDPEnabled:        record.datagram != nil,
		TCPEnabled:        record.tcpPort > 0,
	}
	if record.datagram != nil {
		resp.UDPAddr = net.JoinHostPort(r.rootHostname, strconv.Itoa(record.datagram.UDPPort()))
	}
	if record.tcpPort > 0 {
		resp.TCPAddr = net.JoinHostPort(r.rootHostname, strconv.Itoa(record.tcpPort))
	}
	return record, replaced, resp, nil
}

func (r *leaseRegistry) admitLeaseByToken(token string, requireDatagram bool) (*leaseRecord, error) {
	if r == nil {
		return nil, errFeatureUnavailable
	}
	now := time.Now().UTC()
	claims, err := identity.VerifyLeaseAccessToken(token, r.tokenAuthority.Identity().PublicKey, r.tokenIssuer, now)
	if err != nil {
		return nil, errUnauthorized
	}
	return r.admitLeaseIdentity(claims.Identity.ServiceKey(), claims.LeaseID, now, requireDatagram)
}

func (r *leaseRegistry) admitReverseCapability(token string) (*leaseRecord, error) {
	if r == nil {
		return nil, errFeatureUnavailable
	}
	now := time.Now().UTC()
	claims, err := identity.VerifyReverseCapability(token, r.tokenAuthority.Identity().PublicKey, r.tokenIssuer, now)
	if err != nil {
		return nil, errUnauthorized
	}
	return r.admitLeaseIdentity(claims.Identity.ServiceKey(), claims.LeaseID, now, false)
}

func (r *leaseRegistry) admitLeaseIdentity(key types.ServiceIdentityKey, leaseID string, now time.Time, requireDatagram bool) (*leaseRecord, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	record, err := r.recordForVerifiedLeaseLocked(key, leaseID, now)
	if err != nil {
		return nil, err
	}
	if blocked, ok := r.blocked[record.ServiceKey()]; ok {
		return nil, blocked.refusal
	}
	if record.reverse == nil || (requireDatagram && record.datagram == nil) {
		return nil, errTransportMismatch
	}
	return record, nil
}

type reverseEndpointInput struct {
	leaseIdentity  types.Identity
	leaseID        string
	expiresAt      time.Time
	failedURL      string
	useOverlay     bool
	overlayRequire bool
}

func (r *leaseRegistry) verifyRenewClaim(req types.RenewRequest) (identity.LeaseAccessTokenClaims, time.Duration, types.ServiceIdentityKey, error) {
	claims, err := identity.VerifyLeaseAccessToken(req.AccessToken, r.tokenAuthority.Identity().PublicKey, r.tokenIssuer, time.Now().UTC())
	if err != nil {
		return identity.LeaseAccessTokenClaims{}, 0, types.ServiceIdentityKey{}, errUnauthorized
	}
	if err := req.Metadata.Validate(); err != nil {
		return identity.LeaseAccessTokenClaims{}, 0, types.ServiceIdentityKey{}, err
	}
	if err := validateLeaseDirectStatement(claims.Identity, req.Metadata.DirectStatement, time.Now().UTC()); err != nil {
		return identity.LeaseAccessTokenClaims{}, 0, types.ServiceIdentityKey{}, err
	}
	ttl, err := requestedLeaseTTL(req.TTL)
	if err != nil {
		return identity.LeaseAccessTokenClaims{}, 0, types.ServiceIdentityKey{}, err
	}
	return claims, ttl, claims.Identity.ServiceKey(), nil
}

func (r *leaseRegistry) refreshRenewRecordLocked(record *leaseRecord, req types.RenewRequest, now time.Time, expiresAt time.Time, sourceAddr netip.Addr) (types.Identity, string, bool, bool, time.Time) {
	record.ExpiresAt = expiresAt
	record.LastSeenAt = now
	if sourceAddr.IsValid() {
		record.sourceAddr = sourceAddr
	}
	if !record.Overlay && !record.OverlayRequire {
		if reportedIP := utils.SanitizeReportedIP(req.ReportedIP); strings.TrimSpace(reportedIP) != "" {
			record.ReportedIP = reportedIP
		}
	} else {
		record.ReportedIP = ""
	}
	record.Metadata = req.Metadata.Copy()
	if record.Namespace == types.LocalTLSNamespaceV1 {
		record.localTLSNotAfter = req.LocalTLSNotAfter
	}
	r.cache.Renew(record.cacheLeaseLocked())
	return record.Identity, record.id, record.Overlay, record.OverlayRequire, expiresAt
}

func (r *leaseRegistry) Renew(req types.RenewRequest, sourceAddr netip.Addr, current *acme.TLSMaterial) (types.RenewResponse, reverseEndpointInput, error) {
	if r == nil {
		return types.RenewResponse{}, reverseEndpointInput{}, errFeatureUnavailable
	}
	claims, ttl, leaseKey, err := r.verifyRenewClaim(req)
	if err != nil {
		return types.RenewResponse{}, reverseEndpointInput{}, err
	}
	r.mu.Lock()
	record, err := r.recordForVerifiedLeaseLocked(leaseKey, claims.LeaseID, time.Time{})
	if err != nil {
		r.mu.Unlock()
		return types.RenewResponse{}, reverseEndpointInput{}, err
	}
	if !req.RepinsChain && r.stalePinLocked(record, current) {
		r.mu.Unlock()
		return types.RenewResponse{}, reverseEndpointInput{}, errLeaseNotFound
	}
	now := time.Now()
	expiresAt := now.Add(ttl).UTC().Truncate(time.Second)
	recordIdentity, leaseID, useOverlay, overlayRequire, expiresAt := r.refreshRenewRecordLocked(record, req, now, expiresAt, sourceAddr)
	r.mu.Unlock()

	nextAccessToken, _, err := identity.IssueLeaseAccessToken(r.tokenAuthority, r.tokenIssuer, recordIdentity, leaseID, ttl)
	if err != nil {
		return types.RenewResponse{}, reverseEndpointInput{}, &apiError{types.APIErrorCodeInternal, err.Error(), http.StatusInternalServerError}
	}
	return types.RenewResponse{
		ExpiresAt:   expiresAt,
		AccessToken: nextAccessToken,
	}, reverseEndpointInput{
		leaseIdentity:  recordIdentity,
		leaseID:        leaseID,
		expiresAt:      expiresAt,
		useOverlay:     useOverlay,
		overlayRequire: overlayRequire,
	}, nil
}

func (r *leaseRegistry) renewWithEndpoint(req types.RenewRequest, sourceAddr netip.Addr, current *acme.TLSMaterial, issueEndpoint func(reverseEndpointInput) (types.ReverseEndpoint, error)) (types.RenewResponse, error) {
	if r == nil {
		return types.RenewResponse{}, errFeatureUnavailable
	}
	claims, ttl, leaseKey, err := r.verifyRenewClaim(req)
	if err != nil {
		return types.RenewResponse{}, err
	}
	r.mu.Lock()
	record, err := r.recordForVerifiedLeaseLocked(leaseKey, claims.LeaseID, time.Time{})
	if err != nil {
		r.mu.Unlock()
		return types.RenewResponse{}, err
	}
	if !req.RepinsChain && r.stalePinLocked(record, current) {
		r.mu.Unlock()
		return types.RenewResponse{}, errLeaseNotFound
	}
	now := time.Now()
	expiresAt := now.Add(ttl).UTC().Truncate(time.Second)
	plannedInput := reverseEndpointInput{
		leaseIdentity:  record.Identity,
		leaseID:        record.id,
		expiresAt:      expiresAt,
		useOverlay:     record.Overlay,
		overlayRequire: record.OverlayRequire,
	}
	r.mu.Unlock()

	// Issue the reverse endpoint BEFORE mutating the lease record so a strict
	// overlay failure (503) never extends expiry or overwrites lease metadata.
	var preissued types.ReverseEndpoint
	if issueEndpoint != nil {
		preissued, err = issueEndpoint(plannedInput)
		if err != nil {
			return types.RenewResponse{}, err
		}
	}

	r.mu.Lock()
	record, err = r.recordForVerifiedLeaseLocked(leaseKey, claims.LeaseID, time.Time{})
	if err != nil {
		r.mu.Unlock()
		return types.RenewResponse{}, err
	}
	if !req.RepinsChain && r.stalePinLocked(record, current) {
		r.mu.Unlock()
		return types.RenewResponse{}, errLeaseNotFound
	}
	recordIdentity, leaseID, _, _, expiresAt := r.refreshRenewRecordLocked(record, req, now, expiresAt, sourceAddr)
	r.mu.Unlock()

	nextAccessToken, _, err := identity.IssueLeaseAccessToken(r.tokenAuthority, r.tokenIssuer, recordIdentity, leaseID, ttl)
	if err != nil {
		return types.RenewResponse{}, &apiError{types.APIErrorCodeInternal, err.Error(), http.StatusInternalServerError}
	}
	return types.RenewResponse{
		ExpiresAt:       expiresAt,
		AccessToken:     nextAccessToken,
		ReverseEndpoint: preissued,
	}, nil
}

func (r *leaseRegistry) stalePinLocked(record *leaseRecord, current *acme.TLSMaterial) bool {
	if record.pinnedChain == nil || current == nil || bytes.Equal(record.pinnedChain, current.CertPEM) || bytes.Equal(record.verifiedChain, current.CertPEM) {
		return false
	}
	if !current.TrustedBy(record.pinnedChain, r.rootHostname) {
		return true
	}
	record.verifiedChain = current.CertPEM
	return false
}

func (r *leaseRegistry) tryRenewOverlayEndpoint(input reverseEndpointInput, self types.RelayDescriptor, descriptors []types.RelayDescriptor) types.ReverseEndpoint {
	var endpoint types.ReverseEndpoint
	if input.useOverlay && r.overlay != nil && self.Address != "" {
		overlayEndpoint, ok, err := r.overlay.IssueEndpoint(overlay.IssueInput{
			LeaseIdentity: input.leaseIdentity,
			LeaseID:       input.leaseID,
			ExpiresAt:     input.expiresAt,
			FailedURL:     input.failedURL,
			Self:          self,
			Descriptors:   descriptors,
		})
		if err == nil && ok {
			endpoint = overlayEndpoint
		}
		if err != nil {
			log.Warn().Err(err).Str("lease", input.leaseIdentity.Key()).Msg("relay overlay endpoint unavailable; using direct reverse transport")
		}
	}
	return endpoint
}

func (r *leaseRegistry) buildReverseEndpoint(input reverseEndpointInput, self types.RelayDescriptor, descriptors []types.RelayDescriptor) (types.ReverseEndpoint, error) {
	endpoint := r.tryRenewOverlayEndpoint(input, self, descriptors)
	if endpoint.URL == "" {
		if input.overlayRequire {
			return types.ReverseEndpoint{}, errOverlayUnavailable
		}
		capability, claims, err := identity.IssueReverseCapability(r.tokenAuthority, r.tokenIssuer, input.leaseIdentity, input.leaseID, input.expiresAt)
		if err != nil {
			return types.ReverseEndpoint{}, err
		}
		endpoint = types.ReverseEndpoint{
			URL:        r.reverseURL,
			Capability: capability,
			ExpiresAt:  claims.Expiry.Time().UTC(),
		}
	}
	return endpoint, nil
}

func (r *leaseRegistry) issueReverseEndpoint(input reverseEndpointInput, self types.RelayDescriptor, descriptors []types.RelayDescriptor) (types.ReverseEndpoint, error) {
	endpoint, err := r.buildReverseEndpoint(input, self, descriptors)
	if err != nil {
		return types.ReverseEndpoint{}, err
	}
	r.mu.RLock()
	_, activeErr := r.recordForVerifiedLeaseLocked(input.leaseIdentity.ServiceKey(), input.leaseID, time.Now().UTC())
	r.mu.RUnlock()
	if activeErr != nil {
		if r.overlay != nil {
			r.overlay.ForgetLease(input.leaseID)
		}
		return types.ReverseEndpoint{}, activeErr
	}
	return endpoint, nil
}

func (r *leaseRegistry) resolveReverseEndpoint(req types.ReverseEndpointRequest) (reverseEndpointInput, error) {
	if r == nil {
		return reverseEndpointInput{}, errFeatureUnavailable
	}
	now := time.Now().UTC()
	claims, err := identity.VerifyLeaseAccessToken(req.AccessToken, r.tokenAuthority.Identity().PublicKey, r.tokenIssuer, now)
	if err != nil {
		return reverseEndpointInput{}, errUnauthorized
	}
	r.mu.RLock()
	record, err := r.recordForVerifiedLeaseLocked(claims.Identity.ServiceKey(), claims.LeaseID, now)
	if err != nil {
		r.mu.RUnlock()
		return reverseEndpointInput{}, err
	}
	leaseIdentity := record.Identity
	leaseID := record.id
	expiresAt := record.ExpiresAt
	useOverlay := record.Overlay
	overlayRequire := record.OverlayRequire
	r.mu.RUnlock()
	return reverseEndpointInput{
		leaseIdentity:  leaseIdentity,
		leaseID:        leaseID,
		expiresAt:      expiresAt,
		failedURL:      strings.TrimSpace(req.FailedURL),
		useOverlay:     useOverlay,
		overlayRequire: overlayRequire,
	}, nil
}

func (r *leaseRegistry) Unregister(req types.UnregisterRequest) (*leaseRecord, error) {
	if r == nil {
		return nil, errFeatureUnavailable
	}
	claims, err := identity.VerifyLeaseAccessToken(req.AccessToken, r.tokenAuthority.Identity().PublicKey, r.tokenIssuer, time.Now().UTC())
	if err != nil {
		return nil, errUnauthorized
	}
	r.mu.Lock()

	key := claims.Identity.ServiceKey()
	record := r.recordByLease(key, claims.LeaseID, time.Time{})
	if record == nil {
		r.mu.Unlock()
		return nil, errUnauthorized
	}
	for i, current := range r.records {
		if current != record {
			continue
		}
		r.deleteRecord(i)
		r.mu.Unlock()
		r.closeRecord(record)
		return record, nil
	}
	r.mu.Unlock()
	return nil, errLeaseNotFound
}

// tenantCertificateNames snapshots exact live ownership. A replacement lease
// must not complete an earlier owner's issuance request. Reassignable aliases
// are deliberately excluded from automatic certificate issuance.
func (r *leaseRegistry) tenantCertificateNames(record *leaseRecord) ([]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	current, err := r.recordForVerifiedLeaseLocked(record.ServiceKey(), record.id, time.Now())
	if err != nil {
		return nil, err
	}
	if blocked, ok := r.blocked[current.ServiceKey()]; ok {
		return nil, blocked.refusal
	}
	if current.Namespace != types.LocalTLSNamespaceV1 || !namespace.IsLocalTLSHostname(current.CanonicalHostname, r.rootHostname) {
		return nil, errUnauthorized
	}
	if current.reverse == nil {
		return nil, errTransportMismatch
	}
	return []string{current.CanonicalHostname}, nil
}

// HandleTenantCertificate authenticates issuance with the existing lease token.
// The relay receives only a signed CSR and never handles the tenant private key.
func (s *Server) HandleTenantCertificate(w http.ResponseWriter, r *http.Request, approved []types.ServiceIdentityKey) {
	if !utils.RequireMethod(w, r, http.MethodPost) {
		return
	}
	if !s.config().TenantCertificates || !s.acmeManager.TenantIssuanceConfigured() {
		utils.WriteAPIError(w, http.StatusServiceUnavailable, types.APIErrorCodeTenantIssuanceDisabled, "automatic tenant certificate issuance is disabled on this relay")
		return
	}
	record, err := s.registry.admitLeaseByToken(r.Header.Get(types.HeaderAccessToken), false)
	if err != nil {
		writeAPIErrorResponse(w, err)
		return
	}
	names, err := s.registry.tenantCertificateNames(record)
	if err != nil {
		writeAPIErrorResponse(w, err)
		return
	}
	// Free registration is not a public CA issuance grant. Local development
	// certificates consume no public quota and retain automatic issuance.
	if !utils.IsLocalRelayHost(s.identity.Name) && !slices.Contains(approved, record.ServiceKey()) {
		utils.WriteAPIError(w, http.StatusForbidden, types.APIErrorCodeTenantIssuanceNotApproved, "this service is not approved for automatic tenant certificate issuance")
		return
	}
	request, ok := utils.DecodeJSONRequest[types.TenantCertificateRequest](w, r, 16<<10)
	if !ok {
		return
	}
	csr, err := acme.ParseTenantCSR(request.CSRPEM, names)
	if err != nil {
		writeAPIErrorResponse(w, err)
		return
	}
	cert, err := s.acmeManager.ObtainTenantCertificate(r.Context(), csr)
	if err != nil {
		if errors.Is(err, acme.ErrTenantIssuanceDisabled) {
			utils.WriteAPIError(w, http.StatusServiceUnavailable, types.APIErrorCodeTenantIssuanceDisabled, err.Error())
			return
		}
		if errors.Is(err, acme.ErrTenantOrderLimited) || errors.Is(err, acme.ErrTenantIssuerBusy) {
			w.Header().Set("Retry-After", "10")
			if errors.Is(err, acme.ErrTenantOrderLimited) {
				w.Header().Set("Retry-After", "3600")
			}
			utils.WriteAPIError(w, http.StatusTooManyRequests, types.APIErrorCodeRateLimited, err.Error())
			return
		}
		utils.WriteAPIError(w, http.StatusServiceUnavailable, types.APIErrorCodeFeatureUnavailable, err.Error())
		return
	}
	names, err = s.registry.tenantCertificateNames(record)
	if err != nil {
		writeAPIErrorResponse(w, err)
		return
	}
	if !tenantCSRStillOwned(csr, names) {
		writeAPIErrorResponse(w, errUnauthorized)
		return
	}
	utils.WriteAPIData(w, http.StatusOK, types.TenantCertificateResponse{CertificatePEM: string(cert)})
}

func tenantCSRStillOwned(csr *x509.CertificateRequest, names []string) bool {
	for _, name := range csr.DNSNames {
		if !slices.Contains(names, name) {
			return false
		}
	}
	return true
}
