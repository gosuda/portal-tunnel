package utils_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/utils"
)

func TestSourceLimiterSharesIPv6PrefixBudget(t *testing.T) {
	t.Parallel()
	limiter := utils.NewSourceLimiter(1, 1, 0, 0)
	now := time.Unix(1700000000, 0)
	if retry := limiter.AllowAt(netip.MustParseAddr("2001:db8:1::1"), 1, now); retry != 0 {
		t.Fatal("first request refused")
	}
	if retry := limiter.AllowAt(netip.MustParseAddr("2001:db8:1::2"), 1, now); retry == 0 {
		t.Fatal("rotating IPv6 address bypassed admission budget")
	}
	if retry := limiter.AllowAt(netip.MustParseAddr("2001:db8:2::1"), 1, now); retry != 0 {
		t.Fatal("unrelated prefix was refused")
	}
}

func TestWeightedAdmissionIsolatesSourcesAndRefills(t *testing.T) {
	t.Parallel()
	limiter := utils.NewSourceLimiter(10, 20, 600, 200)
	now := time.Unix(1700000000, 0)
	for range 3 {
		for _, cost := range []int{1, 5} {
			if retry := limiter.AllowAt(netip.MustParseAddr("192.0.2.1"), cost, now); retry != 0 {
				t.Fatal("normal startup burst rejected")
			}
		}
	}
	if retry := limiter.AllowAt(netip.MustParseAddr("192.0.2.1"), 5, now); retry != 18*time.Second {
		t.Fatalf("weighted rejection = %v, want 18s", retry)
	}
	if retry := limiter.AllowAt(netip.MustParseAddr("192.0.2.2"), 5, now); retry != 0 {
		t.Fatal("unrelated source rejected")
	}
	now = now.Add(18 * time.Second)
	if retry := limiter.AllowAt(netip.MustParseAddr("192.0.2.1"), 5, now); retry != 0 {
		t.Fatal("continuous refill failed")
	}
}

func TestSourceLimiterDoesNotRefillTwiceAfterEarlierTime(t *testing.T) {
	t.Parallel()
	source := netip.MustParseAddr("192.0.2.1")
	now := time.Unix(1700000000, 0)
	for _, tc := range []struct {
		name    string
		limiter *utils.SourceLimiter
	}{
		{"source", utils.NewSourceLimiter(1, 2, 0, 0)},
		{"global", utils.NewSourceLimiter(10, 20, 1, 2)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			earlier := now.Add(-30 * time.Minute)
			for _, at := range []time.Time{earlier, now} {
				if retry := tc.limiter.AllowAt(source, 2, at); retry != 0 {
					t.Fatalf("burst at %v rejected: %v", at, retry)
				}
			}
			if retry := tc.limiter.AllowAt(source, 1, earlier); retry != time.Minute {
				t.Fatalf("retry at earlier time = %v, want 1m", retry)
			}
			// The stale request must not make the source expire at the next prune.
			if retry := tc.limiter.AllowAt(source, 2, now.Add(time.Minute)); retry != time.Minute {
				t.Fatalf("retry after one minute = %v, want 1m", retry)
			}
			if retry := tc.limiter.AllowAt(source, 2, now.Add(2*time.Minute)); retry != 0 {
				t.Fatalf("two minutes of refill rejected: %v", retry)
			}
		})
	}
}

func TestGlobalAdmissionBoundsRotatingSources(t *testing.T) {
	t.Parallel()
	limiter := utils.NewSourceLimiter(10, 20, 10, 5)
	now := time.Unix(1700000000, 0)
	if retry := limiter.AllowAt(netip.MustParseAddr("192.0.2.1"), 5, now); retry != 0 {
		t.Fatal("first source rejected")
	}
	if retry := limiter.AllowAt(netip.MustParseAddr("192.0.2.2"), 1, now); retry != 6*time.Second {
		t.Fatalf("global rejection = %v, want 6s", retry)
	}
	now = now.Add(6 * time.Second)
	if retry := limiter.AllowAt(netip.MustParseAddr("192.0.2.2"), 1, now); retry != 0 {
		t.Fatal("global budget did not refill")
	}
}

func TestSourceRejectionDoesNotSpendGlobalBudget(t *testing.T) {
	t.Parallel()
	limiter := utils.NewSourceLimiter(1, 1, 10, 2)
	if retry := limiter.Allow(netip.MustParseAddr("192.0.2.1"), 1); retry != 0 {
		t.Fatal("first request rejected")
	}
	if retry := limiter.Allow(netip.MustParseAddr("192.0.2.1"), 1); retry == 0 {
		t.Fatal("source budget not enforced")
	}
	if retry := limiter.Allow(netip.MustParseAddr("192.0.2.2"), 1); retry != 0 {
		t.Fatal("rejected source drained global capacity")
	}
}

func TestSourceLimiterBoundsStorageAndExpiresIdleSources(t *testing.T) {
	t.Parallel()
	limiter := utils.NewSourceLimiter(60, 1, 0, 0)
	now := time.Unix(1700000000, 0)
	for i := range 65536 {
		addr := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		if retry := limiter.AllowAt(addr, 1, now); retry != 0 {
			t.Fatalf("source %d rejected before ceiling: %v", i, retry)
		}
	}
	overflow := netip.MustParseAddr("192.0.2.1")
	if retry := limiter.AllowAt(overflow, 1, now); retry == 0 {
		t.Fatal("storage ceiling not enforced")
	}
	now = now.Add(30*time.Minute + time.Second)
	if retry := limiter.AllowAt(overflow, 1, now); retry != 0 {
		t.Fatal("idle sources did not release storage")
	}
}

func TestSourceLimiterUsesOneUnknownSourceIdentity(t *testing.T) {
	t.Parallel()
	limiter := utils.NewSourceLimiter(1, 1, 0, 0)
	if retry := limiter.Allow(netip.Addr{}, 1); retry != 0 {
		t.Fatal("first unknown source rejected")
	}
	if retry := limiter.Allow(netip.Addr{}, 1); retry == 0 {
		t.Fatal("second unknown source unexpectedly admitted")
	}
}

func TestPreAuthRejectionChargesNoFailurePenalty(t *testing.T) {
	t.Parallel()
	limiter := utils.NewSourceLimiter(10, 20, 600, 200)
	now := time.Unix(1700000000, 0)
	for range 4 {
		if retry := limiter.AllowAt(netip.MustParseAddr("192.0.2.1"), 5, now); retry != 0 {
			t.Fatalf("register-weighted attempt rejected: %v", retry)
		}
	}
	var guidance time.Duration
	for range 3 {
		retry := limiter.AllowAt(netip.MustParseAddr("192.0.2.1"), 1, now)
		if retry == 0 {
			t.Fatal("exhausted source admitted cost-1 attempt")
		}
		if guidance == 0 {
			guidance = retry
		} else if retry != guidance {
			t.Fatalf("rejected attempt changed retry guidance to %v, want stable %v", retry, guidance)
		}
	}
	if guidance != 6*time.Second {
		t.Fatalf("retry guidance = %v, want 6s for cost 1 at 10/min", guidance)
	}
	now = now.Add(guidance)
	if retry := limiter.AllowAt(netip.MustParseAddr("192.0.2.1"), 1, now); retry != 0 {
		t.Fatalf("post-retry admission = %v, want admitted", retry)
	}
}
