package portal

import (
	"errors"
	"time"

	"github.com/gosuda/portal-tunnel/v2/types"
)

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

func newPortPool(minPort, maxPort int, grace time.Duration) portPool {
	if minPort <= 0 || maxPort <= 0 || minPort > maxPort {
		return portPool{
			inUse:    make(map[int]portAllocation),
			reserved: make(map[types.ServiceIdentityKey]portReservation),
			grace:    grace,
		}
	}

	available := make([]int, 0, maxPort-minPort+1)
	for port := minPort; port <= maxPort; port++ {
		available = append(available, port)
	}
	return portPool{
		available: available,
		inUse:     make(map[int]portAllocation),
		reserved:  make(map[types.ServiceIdentityKey]portReservation),
		grace:     grace,
	}
}

func (a *portPool) canAllocate(key types.ServiceIdentityKey, now time.Time) bool {
	a.cleanupExpired(now)
	if _, ok := a.reserved[key]; ok {
		return true
	}
	return len(a.available) > 0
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

// transfer moves an in-use port directly from an outgoing exclusive session to
// its replacement session of the same service identity without allocating a
// second port or dropping sticky reconnect grace on rollback.
func (a *portPool) transfer(port int, from, to *leaseRecord, now time.Time) bool {
	owner, ok := a.inUse[port]
	if !ok || owner.record != from || owner.discard {
		return false
	}
	owner.record = to
	if owner.reservation.port == 0 || !now.Before(owner.reservation.expiresAt) {
		owner.reservation = portReservation{
			port:      port,
			expiresAt: now.Add(a.grace),
		}
	}
	a.inUse[port] = owner
	return true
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
