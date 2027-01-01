package transport

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

var errReverseConnectionIsRequired = errors.New("reverse connection is required")

var (
	errPoolFull   = errors.New("reverse ready queue full")
	errPoolPaused = errors.New("reverse pool paused")
)

// ReversePool owns idle connections until Acquire transfers them to a caller.
// Idle keepalives detect disconnected peers; activation framing and carriers
// belong to the caller.
type ReversePool struct {
	mu            sync.Mutex
	cond          *sync.Cond
	notify        chan struct{}
	ready         []*pooledConn
	idleInterval  time.Duration
	readyLimit    int
	reserved      int
	probing       int
	pauseGen      uint64
	paused        bool
	closing       bool
	keepaliveStop chan struct{}
	keepaliveDone chan struct{}
	closeOnce     sync.Once
}

type pooledConn struct {
	net.Conn
	nextKeepalive time.Time
}

type offerReservation struct {
	pool     *ReversePool
	conn     net.Conn
	finished bool
}

func NewReversePool(idleInterval time.Duration, readyLimit int) *ReversePool {
	p := &ReversePool{idleInterval: idleInterval, readyLimit: readyLimit, notify: make(chan struct{})}
	p.cond = sync.NewCond(&p.mu)
	return p
}

// Offer transfers conn to the pool, closing it if admission fails.
func (p *ReversePool) Offer(conn net.Conn) error {
	r, err := p.ReserveOffer(conn)
	if err == nil {
		err = r.Commit()
	}
	if err != nil && conn != nil {
		_ = conn.Close()
	}
	return err
}

// ReserveOffer reserves capacity before the caller acknowledges a remote
// offer. Rejection leaves conn with the caller so it can send a refusal.
// Close waits for outstanding reservations; no new offers enter after it begins.
// Pause is checked at Commit, the one step that parks a connection.
func (p *ReversePool) ReserveOffer(conn net.Conn) (*offerReservation, error) {
	if conn == nil {
		return nil, errReverseConnectionIsRequired
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing {
		return nil, net.ErrClosed
	}
	if p.readyLimit > 0 && len(p.ready)+p.reserved+p.probing >= p.readyLimit {
		return nil, errPoolFull
	}
	p.reserved++
	return &offerReservation{pool: p, conn: conn}, nil
}

func (r *offerReservation) Commit() error {
	p := r.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.finished {
		return net.ErrClosed
	}
	r.finished = true
	p.reserved--
	if p.paused {
		p.cond.Broadcast()
		return errPoolPaused
	}
	// Close drains acknowledged reservations after their ownership transfers.
	var nextKeepalive time.Time
	if p.idleInterval > 0 {
		nextKeepalive = time.Now().Add(p.idleInterval)
		p.ensureKeepaliveLocked()
	}
	p.ready = append(p.ready, &pooledConn{Conn: r.conn, nextKeepalive: nextKeepalive})
	p.signalLocked()
	p.cond.Broadcast()
	return nil
}

func (r *offerReservation) Cancel() {
	p := r.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if !r.finished {
		r.finished = true
		p.reserved--
		p.cond.Broadcast()
	}
}

// Acquire transfers a ready connection to its caller with no concurrent idle
// writes. It does not write a raw/TLS start frame or retain the connection.
func (p *ReversePool) Acquire(ctx context.Context) (net.Conn, error) {
	return p.acquire(ctx, true)
}

// TryAcquire claims an already-ready stream. A nil connection and nil error mean
// another lease can be tried immediately instead of waiting on this pool.
func (p *ReversePool) TryAcquire(ctx context.Context) (net.Conn, error) {
	return p.acquire(ctx, false)
}

func (p *ReversePool) acquire(ctx context.Context, wait bool) (net.Conn, error) {
	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		p.mu.Lock()
		if p.closing {
			p.mu.Unlock()
			return nil, net.ErrClosed
		}
		if n := len(p.ready); n > 0 {
			c := p.ready[n-1]
			p.ready[n-1] = nil
			p.ready = p.ready[:n-1]
			p.mu.Unlock()
			if err := ctx.Err(); err != nil {
				_ = c.Close()
				return nil, err
			}
			return c.Conn, nil
		}
		if !wait {
			p.mu.Unlock()
			return nil, nil
		}
		notify := p.notify
		p.mu.Unlock()
		if waitNotifyForAcquire(ctx, notify) != nil {
			return nil, ctx.Err()
		}
	}
}

func waitNotifyForAcquire(ctx context.Context, notify <-chan struct{}) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-notify:
		return nil
	}
}

// Pause refuses offers until Resume and detaches the idle connections. It
// returns a function that closes them, nil when there are none, for the caller
// to run outside its own locks. Acquired connections are not affected.
func (p *ReversePool) Pause() (closeIdle func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.paused = true
	p.pauseGen++
	ready := p.detachReadyLocked()
	if len(ready) == 0 {
		return nil
	}
	return func() { closeDetached(ready) }
}

// Resume accepts offers again after Pause.
func (p *ReversePool) Resume() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.paused = false
}

func (p *ReversePool) Close() {
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closing = true
		stop := p.keepaliveStop
		done := p.keepaliveDone
		p.keepaliveStop = nil
		if stop != nil {
			close(stop)
		}
		p.signalLocked()
		for p.reserved > 0 || p.probing > 0 {
			p.cond.Wait()
		}
		ready := p.detachReadyLocked()
		p.mu.Unlock()
		closeDetached(ready)
		if done != nil {
			<-done
		}
	})
}

func (p *ReversePool) detachReadyLocked() []*pooledConn {
	ready := p.ready
	p.ready = nil
	return ready
}

func closeDetached(ready []*pooledConn) {
	for _, c := range ready {
		_ = c.Close()
	}
}

func (p *ReversePool) ReadyCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.ready)
}

func (p *ReversePool) signalLocked() {
	close(p.notify)
	p.notify = make(chan struct{})
}

func (p *ReversePool) ensureKeepaliveLocked() {
	if p.idleInterval <= 0 || p.closing || p.keepaliveStop != nil {
		return
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	p.keepaliveStop = stop
	p.keepaliveDone = done
	go p.runKeepalive(stop, done)
}

func (p *ReversePool) runKeepalive(stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	step := max(p.idleInterval/2, 5*time.Millisecond)
	ticker := time.NewTicker(step)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-ticker.C:
			p.probeDueIdle(now)
		}
	}
}

func (p *ReversePool) probeDueIdle(now time.Time) {
	const maxConcurrentProbes = 4
	p.mu.Lock()
	defer p.mu.Unlock()
	for p.probing < maxConcurrentProbes {
		c := p.takeDueLocked(now)
		if c == nil {
			return
		}
		p.probing++
		go p.probeIdle(c, p.pauseGen, now)
	}
}

// Offers and successful probes append under mu with the same idle interval.
// The oldest deadline is always at the front; acquisitions pop from the back.
func (p *ReversePool) takeDueLocked(now time.Time) *pooledConn {
	if p.closing || p.paused || len(p.ready) == 0 || now.Before(p.ready[0].nextKeepalive) {
		return nil
	}
	c := p.ready[0]
	p.ready[0] = nil
	p.ready = p.ready[1:]
	return c
}

func (p *ReversePool) probeIdle(c *pooledConn, gen uint64, now time.Time) {
	for {
		err := WriteKeepalive(c.Conn)
		p.mu.Lock()
		if err == nil && !p.closing && !p.paused && p.pauseGen == gen {
			c.nextKeepalive = time.Now().Add(p.idleInterval)
			p.ready = append(p.ready, c)
			p.signalLocked()
		} else {
			p.mu.Unlock()
			_ = c.Close()
			p.mu.Lock()
		}
		if p.pauseGen != gen {
			c = nil
		} else {
			c = p.takeDueLocked(now)
		}
		if c == nil {
			p.probing--
			p.cond.Broadcast()
			p.mu.Unlock()
			return
		}
		p.mu.Unlock()
	}
}
