package overlay

import (
	"math"
	"net/netip"
	"sync"
	"time"

	"github.com/gosuda/portal-tunnel/v2/utils"
)

const (
	sourceLimiterPruneInterval = time.Minute
	sourceLimiterIdleTTL       = 30 * time.Minute
	maxSourceBuckets           = 65536
)

type sourceLimiter struct {
	mu                   sync.Mutex
	buckets              map[netip.Prefix]*sourceBucket
	ratePerMinute, burst float64
	lastPrune            time.Time
}

type sourceBucket struct {
	tokens     float64
	updatedAt  time.Time
	lastUsedAt time.Time
}

func newSourceLimiter(ratePerMinute, burst int) *sourceLimiter {
	return &sourceLimiter{
		buckets:       make(map[netip.Prefix]*sourceBucket),
		ratePerMinute: float64(ratePerMinute),
		burst:         float64(burst),
	}
}

func (l *sourceLimiter) Allow(source netip.Addr, cost int) time.Duration {
	prefix := utils.SourcePrefix(source)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.lastPrune.IsZero() || now.Sub(l.lastPrune) >= sourceLimiterPruneInterval {
		l.lastPrune = now
		for key, bucket := range l.buckets {
			if now.Sub(bucket.lastUsedAt) >= sourceLimiterIdleTTL {
				delete(l.buckets, key)
			}
		}
	}
	bucket := l.buckets[prefix]
	if bucket == nil {
		if len(l.buckets) >= maxSourceBuckets {
			return sourceLimiterPruneInterval
		}
		bucket = &sourceBucket{tokens: l.burst, updatedAt: now}
		l.buckets[prefix] = bucket
	}
	bucket.lastUsedAt = now
	if retry := bucket.retry(now, l.ratePerMinute, l.burst, cost); retry > 0 {
		return retry
	}
	bucket.tokens -= float64(cost)
	return 0
}

func (b *sourceBucket) retry(now time.Time, rate, burst float64, cost int) time.Duration {
	if !b.updatedAt.IsZero() && now.After(b.updatedAt) {
		b.tokens = math.Min(burst, b.tokens+rate*now.Sub(b.updatedAt).Minutes())
	}
	b.updatedAt = now
	if b.tokens >= float64(cost) {
		return 0
	}
	return time.Duration(math.Ceil((float64(cost) - b.tokens) / rate * float64(time.Minute)))
}
