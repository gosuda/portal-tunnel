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

func (l *SourceLimiter) allowAt(source netip.Addr, cost int, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.allowLocked(source, cost, now)
}

func (l *SourceLimiter) allowLocked(source netip.Addr, cost int, now time.Time) time.Duration {
	if l.lastNow.After(now) {
		now = l.lastNow
	} else {
		l.lastNow = now
	}
	if l.lastPrune.IsZero() || now.Sub(l.lastPrune) >= sourceLimiterPruneInterval {
		l.lastPrune = now
		for key, bucket := range l.buckets {
			if now.Sub(bucket.updatedAt) >= sourceLimiterIdleTTL {
				delete(l.buckets, key)
			}
		}
	}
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
