package portal

import (
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

type proxy struct {
	activeConns  atomic.Int64
	tcpBytes     atomic.Int64
	tcpLoadMu    sync.Mutex
	tcpLoadAt    time.Time
	tcpLoadBytes int64
}

func (p *proxy) bridge(ctx context.Context, left, right net.Conn, identityKey types.ServiceIdentityKey, bpsManager *BPSManager) {
	p.activeConns.Add(1)
	defer p.activeConns.Add(-1)

	defer left.Close()
	defer right.Close()

	ctx, cancel, waitBridgeCancel := p.bridgeCancelSetup(ctx, left, right)
	defer cancel()
	defer waitBridgeCancel()
	var group errgroup.Group
	group.Go(func() error {
		err := p.copy(ctx, right, left, identityKey, bpsManager)
		if err != nil {
			cancel()
		}
		closeWrite(right)
		return err
	})
	group.Go(func() error {
		err := p.copy(ctx, left, right, identityKey, bpsManager)
		if err != nil {
			cancel()
		}
		closeWrite(left)
		return err
	})
	_ = group.Wait()
}

func (p *proxy) bridgeCancelSetup(ctx context.Context, left, right net.Conn) (context.Context, context.CancelFunc, func()) {
	ctx, cancel := context.WithCancel(ctx)
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(closed)
		_ = left.SetDeadline(time.Now())
		_ = right.SetDeadline(time.Now())
		_ = left.Close()
		_ = right.Close()
	})
	return ctx, cancel, func() {
		if !stop() {
			<-closed
		}
	}
}

func (p *proxy) activeConnectionCount() int64 {
	return p.activeConns.Load()
}

func (p *proxy) currentTCPBPS(now time.Time) float64 {
	totalTCPBytes := p.tcpBytes.Load()

	p.tcpLoadMu.Lock()
	defer p.tcpLoadMu.Unlock()

	if p.tcpLoadAt.IsZero() {
		p.tcpLoadAt = now
		p.tcpLoadBytes = totalTCPBytes
		return 0
	}

	if elapsed := now.Sub(p.tcpLoadAt); elapsed > 0 {
		tcpTrafficBPS := float64(totalTCPBytes-p.tcpLoadBytes) / elapsed.Seconds()
		p.tcpLoadAt = now
		p.tcpLoadBytes = totalTCPBytes
		return tcpTrafficBPS
	}

	return 0
}

// copy streams src into dst, re-reading the identity's BPS limit on every
// chunk so runtime limit changes apply to connections already open: a limit
// set mid-stream starts pacing from the next chunk, and removing it releases
// the connection at full speed. ThrottleIdentityBPS returns the full length
// without sleeping when no limit is set, so one loop serves both modes.
func (p *proxy) copy(ctx context.Context, dst, src net.Conn, identityKey types.ServiceIdentityKey, bpsManager *BPSManager) error {
	buf := make([]byte, 32*1024)
	for {
		nr, readErr := src.Read(buf)
		if nr > 0 {
			if err := p.copyProxyDrain(ctx, dst, identityKey, bpsManager, buf[:nr]); err != nil {
				return err
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
	}
}

func (p *proxy) copyProxyDrain(ctx context.Context, dst net.Conn, identityKey types.ServiceIdentityKey, bpsManager *BPSManager, data []byte) error {
	for len(data) > 0 {
		var err error
		data, err = p.copyProxyWriteChunk(ctx, dst, identityKey, bpsManager, data)
		if err != nil {
			return err
		}
	}
	return nil
}

func (p *proxy) copyProxyWriteChunk(ctx context.Context, dst net.Conn, identityKey types.ServiceIdentityKey, bpsManager *BPSManager, data []byte) ([]byte, error) {
	chunkSize, err := bpsManager.ThrottleIdentityBPS(ctx, identityKey, len(data))
	if err != nil {
		return data, err
	}
	n, err := dst.Write(data[:chunkSize])
	if n > 0 {
		p.tcpBytes.Add(int64(n))
		data = data[n:]
	}
	if err != nil {
		return data, err
	}
	if n == 0 {
		return data, io.ErrShortWrite
	}
	return data, nil
}

func closeWrite(conn net.Conn) {
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := conn.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}

type throttledConn struct {
	net.Conn
	ctx         context.Context
	proxy       *proxy
	identityKey types.ServiceIdentityKey
	bps         *BPSManager
	stop        func() bool
	closed      chan struct{}
	closeOnce   sync.Once
}

func (p *proxy) wrapConn(ctx context.Context, conn net.Conn, identityKey types.ServiceIdentityKey, bps *BPSManager) net.Conn {
	p.activeConns.Add(1)
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(closed)
		_ = conn.SetDeadline(time.Now())
		_ = conn.Close()
	})
	return &throttledConn{
		Conn:        conn,
		ctx:         ctx,
		proxy:       p,
		identityKey: identityKey,
		bps:         bps,
		stop:        stop,
		closed:      closed,
	}
}

func (c *throttledConn) Read(b []byte) (int, error) {
	nr, err := c.Conn.Read(b)
	if nr > 0 {
		c.proxy.tcpBytes.Add(int64(nr))
		for remaining := nr; remaining > 0; {
			chunk, throttleErr := c.bps.ThrottleIdentityBPS(c.ctx, c.identityKey, remaining)
			if throttleErr != nil {
				return nr, throttleErr
			}
			remaining -= chunk
		}
	}
	return nr, err
}

func (c *throttledConn) Write(b []byte) (int, error) {
	if err := c.proxy.copyProxyDrain(c.ctx, c.Conn, c.identityKey, c.bps, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *throttledConn) CloseWrite() error {
	closeWrite(c.Conn)
	return nil
}

func (c *throttledConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		if !c.stop() {
			<-c.closed
		}
		c.proxy.activeConns.Add(-1)
	})
	return err
}

const (
	maxIdentityLimiters    = 8192
	identityLimiterIdleTTL = 5 * time.Minute
	identityLimiterPruneAt = 128
)

type BPSManager struct {
	defaultBPS       int64
	identityBPS      *utils.Snapshot[map[types.ServiceIdentityKey]int64]
	identityLimiters map[types.ServiceIdentityKey]*bpsLimiter
	lastPruned       time.Time
	mu               sync.RWMutex
}

func NewBPSManager(defaultBPS int64) *BPSManager {
	return &BPSManager{
		defaultBPS:       defaultBPS,
		identityBPS:      utils.NewSnapshot(map[types.ServiceIdentityKey]int64{}, maps.Clone[map[types.ServiceIdentityKey]int64]),
		identityLimiters: make(map[types.ServiceIdentityKey]*bpsLimiter),
	}
}

func (m *BPSManager) IdentityBPS(key types.ServiceIdentityKey) int64 {
	if m == nil || !key.Valid() {
		return 0
	}
	if m.identityBPS == nil {
		return 0
	}
	if bps, configured := m.identityBPS.Load()[key]; configured {
		return bps
	}
	return m.defaultBPS
}

// ResetIdentityLimiter forgets ephemeral token state while preserving the
// operator-configured limit for the stable identity.
func (m *BPSManager) ResetIdentityLimiter(key types.ServiceIdentityKey) {
	if m == nil || !key.Valid() {
		return
	}
	m.mu.Lock()
	delete(m.identityLimiters, key)
	m.mu.Unlock()
}

func (m *BPSManager) SetServiceIdentityBPSLimits(next map[types.ServiceIdentityKey]int64) {
	if m == nil {
		return
	}
	limits := make(map[types.ServiceIdentityKey]int64, len(next))
	for key, bps := range next {
		if key.Valid() && bps >= 0 {
			limits[key] = bps
		}
	}
	if m.identityBPS != nil {
		m.identityBPS.Store(limits)
	}
	m.mu.Lock()
	for key := range m.identityLimiters {
		bps, configured := limits[key]
		if !configured {
			bps = m.defaultBPS
		}
		if bps <= 0 {
			delete(m.identityLimiters, key)
		}
	}
	m.mu.Unlock()
}

func (m *BPSManager) ThrottleIdentityBPS(ctx context.Context, key types.ServiceIdentityKey, maxBytes int) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if m == nil || !key.Valid() || maxBytes <= 0 {
		return maxBytes, nil
	}

	for {
		bps, limiter := m.identityLimiter(key)
		if bps <= 0 || limiter == nil {
			return maxBytes, nil
		}
		chunkSize := bpsChunkSize(maxBytes, bps)
		if wait := limiter.reserve(float64(chunkSize), float64(bps)); wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return 0, ctx.Err()
			case <-timer.C:
			}
			continue
		}
		return chunkSize, nil
	}
}

func (m *BPSManager) identityLimiter(key types.ServiceIdentityKey) (int64, *bpsLimiter) {
	bps := m.IdentityBPS(key)
	if bps <= 0 {
		return 0, nil
	}

	m.mu.RLock()
	limiter := m.identityLimiters[key]
	m.mu.RUnlock()
	if limiter != nil {
		return bps, limiter
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	bps = m.IdentityBPS(key)
	if bps <= 0 {
		return 0, nil
	}
	if m.identityLimiters == nil {
		m.identityLimiters = make(map[types.ServiceIdentityKey]*bpsLimiter)
	}
	limiter = m.identityLimiters[key]
	if limiter == nil {
		now := time.Now()
		m.pruneIdentityLimitersLocked(now)
		limiter = &bpsLimiter{}
		limiter.lastUsedUnix.Store(now.UnixNano())
		m.identityLimiters[key] = limiter
	}
	return bps, limiter
}

func (m *BPSManager) pruneIdentityLimitersLocked(now time.Time) {
	if len(m.identityLimiters) < identityLimiterPruneAt && len(m.identityLimiters) < maxIdentityLimiters {
		return
	}
	if len(m.identityLimiters) < maxIdentityLimiters && !m.lastPruned.IsZero() && now.Sub(m.lastPruned) < time.Minute {
		return
	}
	m.lastPruned = now
	cutoff := now.Add(-identityLimiterIdleTTL).UnixNano()
	for key, limiter := range m.identityLimiters {
		if limiter == nil || limiter.lastUsedUnix.Load() < cutoff {
			delete(m.identityLimiters, key)
		}
	}
	for len(m.identityLimiters) >= maxIdentityLimiters {
		var (
			oldestKey  types.ServiceIdentityKey
			oldestTime int64
			hasOldest  bool
		)
		for key, limiter := range m.identityLimiters {
			used := int64(0)
			if limiter != nil {
				used = limiter.lastUsedUnix.Load()
			}
			if !hasOldest || used < oldestTime {
				oldestKey = key
				oldestTime = used
				hasOldest = true
			}
		}
		if !hasOldest {
			break
		}
		delete(m.identityLimiters, oldestKey)
	}
}

func bpsChunkSize(length int, bps int64) int {
	if bps <= 0 {
		return length
	}
	chunk := max(bps/10, 1)
	if chunk > int64(length) {
		chunk = int64(length)
	}
	return int(chunk)
}

type bpsLimiter struct {
	mu           sync.Mutex
	tokens       float64
	updatedAt    time.Time
	lastUsedUnix atomic.Int64
}

func (l *bpsLimiter) reserve(bytes, bps float64) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	l.lastUsedUnix.Store(now.UnixNano())
	if l.updatedAt.IsZero() {
		l.updatedAt = now
	} else if elapsed := now.Sub(l.updatedAt).Seconds(); elapsed > 0 {
		l.tokens += elapsed * bps
		l.updatedAt = now
	}
	if l.tokens > bps {
		l.tokens = bps
	}

	if l.tokens >= bytes {
		l.tokens -= bytes
		return 0
	}

	missing := bytes - l.tokens
	l.updatedAt = now
	return time.Duration(missing / bps * float64(time.Second))
}
