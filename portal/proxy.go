package portal

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal/transport"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

var bridgeBufferPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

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

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(closed)
		_ = left.SetDeadline(time.Now())
		_ = right.SetDeadline(time.Now())
		_ = left.Close()
		transport.AbortReverseStream(right)
	})
	pump := func(dst, src net.Conn) {
		bufPtr := bridgeBufferPool.Get().(*[]byte)
		defer bridgeBufferPool.Put(bufPtr)
		writer := throttledConn{dst, ctx, p, identityKey, bpsManager}
		if _, err := io.CopyBuffer(&writer, src, *bufPtr); err != nil && !errors.Is(err, io.EOF) {
			cancel()
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() { pump(right, left) })
	pump(left, right)
	wg.Wait()
	if !stop() {
		<-closed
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

// Raw bridges meter each destination. The HTTP fallback meters both directions
// on the origin connection, below TLS.
type throttledConn struct {
	net.Conn
	ctx         context.Context
	proxy       *proxy
	identityKey types.ServiceIdentityKey
	bps         *BPSManager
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
	written := 0
	for written < len(b) {
		// Policy changes apply to the next chunk, even on existing streams.
		size, err := c.bps.ThrottleIdentityBPS(c.ctx, c.identityKey, len(b)-written)
		if err != nil {
			return written, err
		}
		n, err := c.Conn.Write(b[written : written+size])
		c.proxy.tcpBytes.Add(int64(n))
		written += n
		if err != nil {
			return written, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}

const (
	maxIdentityLimiters    = 8192
	identityLimiterIdleTTL = 5 * time.Minute
	identityLimiterPruneAt = 128
)

type BPSManager struct {
	defaultBPS       int64
	anyLimit         atomic.Bool
	identityBPS      *utils.Snapshot[map[types.ServiceIdentityKey]int64]
	identityLimiters map[types.ServiceIdentityKey]*bpsLimiter
	lastPruned       time.Time
	mu               sync.RWMutex
}

func NewBPSManager(defaultBPS int64) *BPSManager {
	m := &BPSManager{
		defaultBPS:       defaultBPS,
		identityBPS:      utils.NewSnapshot(map[types.ServiceIdentityKey]int64{}),
		identityLimiters: make(map[types.ServiceIdentityKey]*bpsLimiter),
	}
	m.anyLimit.Store(defaultBPS > 0)
	return m
}

func (m *BPSManager) IdentityBPS(key types.ServiceIdentityKey) int64 {
	if m == nil || !m.anyLimit.Load() || !key.Valid() {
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
	hasPositive := m.defaultBPS > 0
	for key, bps := range next {
		if key.Valid() && bps >= 0 {
			limits[key] = bps
			if bps > 0 {
				hasPositive = true
			}
		}
	}
	if m.identityBPS != nil {
		m.identityBPS.Store(limits)
	}
	m.anyLimit.Store(hasPositive)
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
	if m == nil || !m.anyLimit.Load() || !key.Valid() || maxBytes <= 0 {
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
