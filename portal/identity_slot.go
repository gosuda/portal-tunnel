package portal

import (
	"slices"
	"time"

	"github.com/gosuda/portal-tunnel/v2/types"
)

// sessions indexes registered leases, not challenges. Continuity lives only on
// the live leases: an expired session awaiting cleanup cannot revive an epoch.
func (r *leaseRegistry) attachSessionLocked(record *leaseRecord, now time.Time) {
	key := record.ServiceKey()
	for _, sibling := range r.sessions[key] {
		if !sibling.isExpired(now) && record.FirstSeenAt.Before(sibling.FirstSeenAt) {
			sibling.FirstSeenAt = record.FirstSeenAt
		}
	}
	r.sessions[key] = append(r.sessions[key], record)
	r.records = append(r.records, record)
}

func (r *leaseRegistry) detachSessionLocked(record *leaseRecord) {
	key := record.ServiceKey()
	sessions := r.sessions[key]
	i := slices.Index(sessions, record)
	if i < 0 {
		return
	}
	if len(sessions) == 1 {
		delete(r.sessions, key)
		r.bps.ResetIdentityLimiter(key)
		return
	}
	r.sessions[key] = slices.Delete(sessions, i, i+1)
}

func (r *leaseRegistry) portOwnerLocked(key types.ServiceIdentityKey) *leaseRecord {
	for _, record := range r.sessions[key] {
		if record.tcpPort > 0 || record.datagram != nil {
			return record
		}
	}
	return nil
}
