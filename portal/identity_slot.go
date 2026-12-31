package portal

import (
	"slices"
	"time"

	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

// identitySlot owns persistent per-service-identity continuity (FirstSeenAt,
// AliasEpoch) and indexes live lease sessions (exclusive or replica) for one
// ServiceIdentityKey. All access is serialized under leaseRegistry.mu.
type identitySlot struct {
	key           types.ServiceIdentityKey
	firstSeenAt   time.Time
	aliasHostname string
	aliasEpoch    string
	sessions      []*leaseRecord
}

func (s *identitySlot) firstLiveSession(now time.Time) *leaseRecord {
	if s == nil {
		return nil
	}
	for _, session := range s.sessions {
		if session != nil && session.reverse != nil && !session.isExpired(now) {
			return session
		}
	}
	return nil
}

func (s *identitySlot) sessionByID(leaseID string, now time.Time) *leaseRecord {
	if s == nil {
		return nil
	}
	for _, session := range s.sessions {
		if session != nil && session.reverse != nil && session.id == leaseID && !session.isExpired(now) {
			return session
		}
	}
	return nil
}

func (s *identitySlot) carryFirstSeen(candidate, now time.Time) time.Time {
	earliest := candidate
	if s == nil {
		return earliest
	}
	live := false
	for _, session := range s.sessions {
		if session == nil || session.reverse == nil || session.isExpired(now) {
			continue
		}
		live = true
		if !session.FirstSeenAt.IsZero() && (earliest.IsZero() || session.FirstSeenAt.Before(earliest)) {
			earliest = session.FirstSeenAt
		}
	}
	if live && !s.firstSeenAt.IsZero() && (earliest.IsZero() || s.firstSeenAt.Before(earliest)) {
		earliest = s.firstSeenAt
	}
	return earliest
}

func (s *identitySlot) carryAliasEpoch(hostname string, now time.Time) string {
	if hostname == "" {
		return ""
	}
	if s != nil {
		if s.aliasHostname == hostname && s.aliasEpoch != "" && s.firstLiveSession(now) != nil {
			return s.aliasEpoch
		}
		for _, session := range s.sessions {
			if session == nil || session.isExpired(now) {
				continue
			}
			if session.Hostname == hostname && session.AliasEpoch != "" {
				return session.AliasEpoch
			}
		}
	}
	return utils.RandomID("alias_")
}

func (r *leaseRegistry) attachSessionLocked(record *leaseRecord) {
	if record == nil || record.reverse == nil {
		return
	}
	key := record.ServiceKey()
	if r.slots == nil {
		r.slots = make(map[types.ServiceIdentityKey]*identitySlot)
	}
	slot := r.slots[key]
	if slot == nil {
		slot = &identitySlot{key: key}
		r.slots[key] = slot
	}
	if slot.firstSeenAt.IsZero() || (!record.FirstSeenAt.IsZero() && record.FirstSeenAt.Before(slot.firstSeenAt)) {
		slot.firstSeenAt = record.FirstSeenAt
	}
	if record.Hostname != "" && record.AliasEpoch != "" {
		slot.aliasHostname = record.Hostname
		slot.aliasEpoch = record.AliasEpoch
	} else if !record.replica && record.Hostname == "" {
		slot.aliasHostname = ""
		slot.aliasEpoch = ""
	}
	slot.sessions = append(slot.sessions, record)
}

func (r *leaseRegistry) detachSessionLocked(record *leaseRecord) bool {
	if record == nil || record.reverse == nil || r.slots == nil {
		return false
	}
	key := record.ServiceKey()
	slot := r.slots[key]
	if slot == nil {
		return true
	}
	slot.sessions = slices.DeleteFunc(slot.sessions, func(cur *leaseRecord) bool {
		return cur == record
	})
	if len(slot.sessions) == 0 {
		delete(r.slots, key)
		return true
	}
	return false
}
