package utils

import (
	"math"
	"net/netip"
	"sync"
	"time"
)

const (
	sourceLimiterPruneInterval = time.Minute
	sourceLimiterIdleTTL       = 30 * time.Minute
	maxSourceBuckets           = 65536
)

// SourceLimiter owns weighted source and global admission budgets. State is
// bounded, expires on demand, and never becomes durable authorization policy.
type SourceLimiter struct {
	mu                      sync.Mutex
	buckets                 map[netip.Prefix]*sourceBucket
	ratePerMinute, burst    float64
	globalRate, globalBurst float64
	global                  sourceBucket
	lastPrune               time.Time
	lastNow                 time.Time
}

type sourceBucket struct {
	tokens    float64
	updatedAt time.Time
}

// NewSourceLimiter requires positive source limits. A zero global rate disables
// the global bucket for callers that already have a separate capacity boundary.
func NewSourceLimiter(ratePerMinute, burst, globalRate, globalBurst int) *SourceLimiter {
	return &SourceLimiter{
		buckets:       make(map[netip.Prefix]*sourceBucket),
		ratePerMinute: float64(ratePerMinute),
		burst:         float64(burst),
		globalRate:    float64(globalRate),
		globalBurst:   float64(globalBurst),
		global:        sourceBucket{tokens: float64(globalBurst)},
	}
}

// Allow deducts cost at the current time only if both budgets admit the request.
// Rejections return retry guidance; no IP history is persisted.
func (l *SourceLimiter) Allow(source netip.Addr, cost int) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.allowLocked(source, cost, time.Now())
}

// SourceRetry reports how long source must wait for cost tokens without
// spending budget or allocating state for sources with no prior deductions.
func (l *SourceLimiter) SourceRetry(source netip.Addr, cost int) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.advanceNowLocked(time.Now())
	bucket := l.buckets[SourcePrefix(source)]
	if bucket == nil {
		return 0
	}
	return bucket.retry(now, l.ratePerMinute, l.burst, cost)
}

// Penalize charges a failed authentication attempt against both the per-source
// and global budgets, clamping tokens at zero so global saturation cannot mask
// per-source lockout accumulation.
func (l *SourceLimiter) Penalize(source netip.Addr, cost int) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.advanceNowLocked(time.Now())
	l.pruneIdleLocked(now)
	var globalRetry time.Duration
	if l.globalRate > 0 {
		globalRetry = l.global.retry(now, l.globalRate, l.globalBurst, cost)
		l.global.tokens = max(0, l.global.tokens-float64(cost))
	}
	prefix := SourcePrefix(source)
	bucket := l.buckets[prefix]
	if bucket == nil {
		if len(l.buckets) >= maxSourceBuckets {
			return max(globalRetry, sourceLimiterPruneInterval)
		}
		bucket = &sourceBucket{tokens: l.burst, updatedAt: now}
		l.buckets[prefix] = bucket
	}
	sourceRetry := bucket.retry(now, l.ratePerMinute, l.burst, cost)
	bucket.tokens = max(0, bucket.tokens-float64(cost))
	return max(sourceRetry, globalRetry)
}

func (l *SourceLimiter) allowAt(source netip.Addr, cost int, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.allowLocked(source, cost, now)
}

func (l *SourceLimiter) advanceNowLocked(now time.Time) time.Time {
	if l.lastNow.After(now) {
		return l.lastNow
	}
	l.lastNow = now
	return now
}

func (l *SourceLimiter) pruneIdleLocked(now time.Time) {
	if l.lastPrune.IsZero() || now.Sub(l.lastPrune) >= sourceLimiterPruneInterval {
		l.lastPrune = now
		for key, bucket := range l.buckets {
			if now.Sub(bucket.updatedAt) >= sourceLimiterIdleTTL {
				delete(l.buckets, key)
			}
		}
	}
}

func (l *SourceLimiter) allowLocked(source netip.Addr, cost int, now time.Time) time.Duration {
	now = l.advanceNowLocked(now)
	l.pruneIdleLocked(now)
	if l.globalRate > 0 {
		if retry := l.global.retry(now, l.globalRate, l.globalBurst, cost); retry > 0 {
			return retry
		}
	}
	prefix := SourcePrefix(source)
	bucket := l.buckets[prefix]
	if bucket == nil {
		if len(l.buckets) >= maxSourceBuckets {
			return sourceLimiterPruneInterval
		}
		bucket = &sourceBucket{tokens: l.burst, updatedAt: now}
		l.buckets[prefix] = bucket
	}
	if retry := bucket.retry(now, l.ratePerMinute, l.burst, cost); retry > 0 {
		return retry
	}
	bucket.tokens -= float64(cost)
	if l.globalRate > 0 {
		l.global.tokens -= float64(cost)
	}
	return 0
}

func (b *sourceBucket) retry(now time.Time, rate, burst float64, cost int) time.Duration {
	if now.After(b.updatedAt) {
		b.tokens = math.Min(burst, b.tokens+rate*now.Sub(b.updatedAt).Minutes())
		b.updatedAt = now
	}
	if b.tokens >= float64(cost) {
		return 0
	}
	return time.Duration(math.Ceil((float64(cost) - b.tokens) / rate * float64(time.Minute)))
}
