package utils

import (
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

func TestSourceLimiterSharesIPv6PrefixBudget(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		limiter := NewSourceLimiter(1, 1, 0, 0)
		if retry := limiter.Allow(netip.MustParseAddr("2001:db8:1::1"), 1); retry != 0 {
			t.Fatal("first request refused")
		}
		if retry := limiter.Allow(netip.MustParseAddr("2001:db8:1::2"), 1); retry == 0 {
			t.Fatal("rotating IPv6 address bypassed admission budget")
		}
		if retry := limiter.Allow(netip.MustParseAddr("2001:db8:2::1"), 1); retry != 0 {
			t.Fatal("unrelated prefix was refused")
		}
	})
}

func TestWeightedAdmissionIsolatesSourcesAndRefills(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		limiter := NewSourceLimiter(10, 20, 600, 200)
		for range 3 {
			for _, cost := range []int{1, 5} {
				if retry := limiter.Allow(netip.MustParseAddr("192.0.2.1"), cost); retry != 0 {
					t.Fatal("normal startup burst rejected")
				}
			}
		}
		if retry := limiter.Allow(netip.MustParseAddr("192.0.2.1"), 5); retry != 18*time.Second {
			t.Fatalf("weighted rejection = %v, want 18s", retry)
		}
		if retry := limiter.Allow(netip.MustParseAddr("192.0.2.2"), 5); retry != 0 {
			t.Fatal("unrelated source rejected")
		}
		time.Sleep(18 * time.Second)
		if retry := limiter.Allow(netip.MustParseAddr("192.0.2.1"), 5); retry != 0 {
			t.Fatal("continuous refill failed")
		}
	})
}

func TestSourceLimiterDoesNotRefillTwiceAfterEarlierTime(t *testing.T) {
	t.Parallel()
	source := netip.MustParseAddr("192.0.2.1")
	now := time.Unix(1700000000, 0)
	for _, tc := range []struct {
		name    string
		limiter *SourceLimiter
	}{
		{"source", NewSourceLimiter(1, 2, 0, 0)},
		{"global", NewSourceLimiter(10, 20, 1, 2)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			earlier := now.Add(-30 * time.Minute)
			for _, at := range []time.Time{earlier, now} {
				if retry := tc.limiter.allowAt(source, 2, at); retry != 0 {
					t.Fatalf("burst at %v rejected: %v", at, retry)
				}
			}
			if retry := tc.limiter.allowAt(source, 1, earlier); retry != time.Minute {
				t.Fatalf("retry at earlier time = %v, want 1m", retry)
			}
			// An out-of-order earlier timestamp must not move bucket state backward
			// or create a newly seen source with a past updatedAt that grants 2x burst.
			other := netip.MustParseAddr("198.51.100.9")
			if retry := tc.limiter.allowAt(other, 2, earlier); tc.name == "source" && retry != 0 {
				t.Fatalf("other burst rejected: %v", retry)
			}
			if retry := tc.limiter.allowAt(other, 1, now); tc.name == "source" && retry != time.Minute {
				t.Fatalf("other got extra refill from stale clock: retry = %v, want 1m", retry)
			}
			if retry := tc.limiter.allowAt(source, 2, now.Add(time.Minute)); retry != time.Minute {
				t.Fatalf("retry after one minute = %v, want 1m", retry)
			}
			if retry := tc.limiter.allowAt(source, 2, now.Add(2*time.Minute)); retry != 0 {
				t.Fatalf("two minutes of refill rejected: %v", retry)
			}
		})
	}
}

func TestGlobalAdmissionBoundsRotatingSources(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		limiter := NewSourceLimiter(10, 20, 10, 5)
		if retry := limiter.Allow(netip.MustParseAddr("192.0.2.1"), 5); retry != 0 {
			t.Fatal("first source rejected")
		}
		if retry := limiter.Allow(netip.MustParseAddr("192.0.2.2"), 1); retry != 6*time.Second {
			t.Fatalf("global rejection = %v, want 6s", retry)
		}
		time.Sleep(6 * time.Second)
		if retry := limiter.Allow(netip.MustParseAddr("192.0.2.2"), 1); retry != 0 {
			t.Fatal("global budget did not refill")
		}
	})
}

func TestSourceRejectionDoesNotSpendGlobalBudget(t *testing.T) {
	t.Parallel()
	limiter := NewSourceLimiter(1, 1, 10, 2)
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
	synctest.Test(t, func(t *testing.T) {
		limiter := NewSourceLimiter(60, 1, 0, 0)
		for i := range 65536 {
			addr := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
			if retry := limiter.Allow(addr, 1); retry != 0 {
				t.Fatalf("source %d rejected before ceiling: %v", i, retry)
			}
		}
		overflow := netip.MustParseAddr("192.0.2.1")
		if retry := limiter.Allow(overflow, 1); retry == 0 {
			t.Fatal("storage ceiling not enforced")
		}
		time.Sleep(30*time.Minute + time.Second)
		if retry := limiter.Allow(overflow, 1); retry != 0 {
			t.Fatal("idle sources did not release storage")
		}
	})
}

func TestSourceLimiterUsesOneUnknownSourceIdentity(t *testing.T) {
	t.Parallel()
	limiter := NewSourceLimiter(1, 1, 0, 0)
	if retry := limiter.Allow(netip.Addr{}, 1); retry != 0 {
		t.Fatal("first unknown source rejected")
	}
	if retry := limiter.Allow(netip.Addr{}, 1); retry == 0 {
		t.Fatal("second unknown source unexpectedly admitted")
	}
}

func TestPreAuthRejectionChargesNoFailurePenalty(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		limiter := NewSourceLimiter(10, 20, 600, 200)
		for range 4 {
			if retry := limiter.Allow(netip.MustParseAddr("192.0.2.1"), 5); retry != 0 {
				t.Fatalf("register-weighted attempt rejected: %v", retry)
			}
		}
		var guidance time.Duration
		for range 3 {
			retry := limiter.Allow(netip.MustParseAddr("192.0.2.1"), 1)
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
		time.Sleep(guidance)
		if retry := limiter.Allow(netip.MustParseAddr("192.0.2.1"), 1); retry != 0 {
			t.Fatalf("post-retry admission = %v, want admitted", retry)
		}
	})
}

func TestSourceRetryAndPenalizeAccumulateUnderGlobalSaturation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		limiter := NewSourceLimiter(10, 2, 10, 2)
		clean := netip.MustParseAddr("192.0.2.10")
		firstAttacker := netip.MustParseAddr("192.0.2.21")
		secondAttacker := netip.MustParseAddr("192.0.2.22")

		if retry := limiter.SourceRetry(clean, 1); retry != 0 {
			t.Fatalf("unseen source retry = %v, want 0", retry)
		}
		// Exhaust global budget with firstAttacker.
		for range 2 {
			if retry := limiter.Penalize(firstAttacker, 1); retry != 0 {
				t.Fatalf("initial penalty retry = %v, want 0", retry)
			}
		}
		// Clean source still has zero per-source retry despite global saturation.
		if retry := limiter.SourceRetry(clean, 1); retry != 0 {
			t.Fatalf("clean source throttled by global saturation: %v", retry)
		}
		// Second attacker gets immediate global retry AND accumulates per-source lockout.
		for range 2 {
			if retry := limiter.Penalize(secondAttacker, 1); retry == 0 {
				t.Fatal("expected global retry during saturation")
			}
		}
		if retry := limiter.SourceRetry(secondAttacker, 1); retry == 0 {
			t.Fatal("second attacker bypassed per-source lockout during global saturation")
		}
	})
}
