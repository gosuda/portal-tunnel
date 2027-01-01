package portal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gosuda/portal-tunnel/v2/types"
)

func TestIdentityBPSDefaultAndOverrides(t *testing.T) {
	manager := NewBPSManager(types.DefaultIdentityBPS)
	key := types.NewServiceIdentityKey("tenant", "address")
	other := types.NewServiceIdentityKey("other", "address")
	if got := manager.IdentityBPS(key); got != types.DefaultIdentityBPS {
		t.Fatalf("new identity limit = %d, want %d", got, types.DefaultIdentityBPS)
	}
	manager.SetServiceIdentityBPSLimits(map[types.ServiceIdentityKey]int64{key: 4 * types.DefaultIdentityBPS})
	if manager.IdentityBPS(key) != 4*types.DefaultIdentityBPS || manager.IdentityBPS(other) != types.DefaultIdentityBPS {
		t.Fatal("individual override changed the default for other identities")
	}
	manager.SetServiceIdentityBPSLimits(map[types.ServiceIdentityKey]int64{key: 0})
	if got := manager.IdentityBPS(key); got != 0 {
		t.Fatalf("explicit unlimited inherited default: %d", got)
	}
	manager.SetServiceIdentityBPSLimits(nil)
	if got := manager.IdentityBPS(key); got != types.DefaultIdentityBPS {
		t.Fatalf("absent override did not inherit default: %d", got)
	}
}

type sharedBudgetStreamResult struct {
	key     types.ServiceIdentityKey
	elapsed time.Duration
}

func TestConcurrentStreamsShareDefaultIdentityBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, shared, other := newSharedBudgetManager(t)
		done := make(chan sharedBudgetStreamResult, 3)
		start := time.Now()
		for _, key := range []types.ServiceIdentityKey{shared, shared, other} {
			go func() {
				for remaining := 50; remaining > 0; {
					n, err := manager.ThrottleIdentityBPS(t.Context(), key, remaining)
					if err != nil || n <= 0 || n > remaining {
						t.Errorf("stream throttle returned %d bytes: %v", n, err)
						break
					}
					remaining -= n
				}
				done <- sharedBudgetStreamResult{key: key, elapsed: time.Since(start)}
			}()
		}
		checkSharedBudgetElapsed(t, done, shared)
	})
}

func newSharedBudgetManager(t *testing.T) (*BPSManager, types.ServiceIdentityKey, types.ServiceIdentityKey) {
	t.Helper()
	manager := NewBPSManager(100)
	shared := types.NewServiceIdentityKey("shared", "address")
	other := types.NewServiceIdentityKey("other", "address")
	return manager, shared, other
}

func checkSharedBudgetElapsed(t *testing.T, done <-chan sharedBudgetStreamResult, shared types.ServiceIdentityKey) {
	t.Helper()
	var sharedElapsed time.Duration
	for range 3 {
		finished := <-done
		if finished.key == shared {
			sharedElapsed = max(sharedElapsed, finished.elapsed)
		} else if finished.elapsed != 500*time.Millisecond {
			t.Errorf("independent identity's 50 bytes took %v, want 500ms", finished.elapsed)
		}
	}
	if sharedElapsed != time.Second {
		t.Fatalf("two streams' combined 100 bytes took %v, want 1s", sharedElapsed)
	}
}

func TestDefaultBPSRetainsCreditAcrossPolicyUpdates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := NewBPSManager(100)
		key := types.NewServiceIdentityKey("tenant", "address")
		done := make(chan int, 1)
		go func() {
			n, err := manager.ThrottleIdentityBPS(t.Context(), key, 10)
			if err != nil {
				t.Error(err)
			}
			done <- n
		}()
		synctest.Wait()
		synctest.Sleep(60 * time.Millisecond)
		manager.SetServiceIdentityBPSLimits(nil)
		synctest.Sleep(40 * time.Millisecond)
		synctest.Wait()
		select {
		case n := <-done:
			if n != 10 {
				t.Fatalf("throttle returned %d bytes, want 10", n)
			}
		default:
			t.Fatal("default-limited identity lost credit during policy update")
		}
	})
}

func TestBPSWaitRetainsAccruedCredit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var limiter bpsLimiter
		if wait := limiter.reserve(10, 100); wait != 100*time.Millisecond {
			t.Fatalf("initial wait = %v, want 100ms", wait)
		}
		synctest.Sleep(60 * time.Millisecond)
		if wait := limiter.reserve(10, 100); wait != 40*time.Millisecond {
			t.Fatalf("remaining wait = %v, want 40ms", wait)
		}
		synctest.Sleep(40 * time.Millisecond)
		if wait := limiter.reserve(10, 100); wait != 0 {
			t.Fatalf("10 bytes still throttled after 100ms at 100 B/s: %v", wait)
		}
	})
}

func TestReplacingBPSLimitsPreservesAccruedCredit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		manager := NewBPSManager(0)
		key := types.NewServiceIdentityKey("tenant", "address")
		manager.SetServiceIdentityBPSLimits(map[types.ServiceIdentityKey]int64{key: 100})
		done := make(chan int, 1)
		go func() {
			n, err := manager.ThrottleIdentityBPS(ctx, key, 10)
			if err != nil {
				n = -1
			}
			done <- n
		}()
		synctest.Wait()
		synctest.Sleep(60 * time.Millisecond)
		manager.SetServiceIdentityBPSLimits(map[types.ServiceIdentityKey]int64{key: 100})
		synctest.Sleep(40 * time.Millisecond)
		synctest.Wait()
		select {
		case n := <-done:
			if n != 10 {
				t.Fatalf("throttle returned %d bytes, want 10", n)
			}
		default:
			t.Fatal("reapplying the limit discarded already accrued bandwidth credit")
		}
	})
}

func TestBridgeCancellationInterruptsThrottle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		left, client := net.Pipe()
		right, peer := net.Pipe()
		defer client.Close()
		defer peer.Close()
		bps := NewBPSManager(0)
		key := types.NewServiceIdentityKey("lease", "0x1")
		bps.SetServiceIdentityBPSLimits(map[types.ServiceIdentityKey]int64{key: 1})
		done := make(chan struct{})
		go func() { defer close(done); var p proxy; p.bridge(ctx, left, right, key, bps) }()
		go func() { _, _ = client.Write([]byte("throttled")) }()
		synctest.Wait()
		cancel()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("bridge retained workers while throttle canceled")
		}
	})
}

type proxyShortWriteConn struct {
	net.Conn
}

func (c *proxyShortWriteConn) Write(b []byte) (int, error) {
	return 0, nil
}

func TestCopyProxyZeroWriteReturnsShortWrite(t *testing.T) {
	var p proxy
	bps := NewBPSManager(0)
	key := types.NewServiceIdentityKey("tenant", "address")
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	dst := &proxyShortWriteConn{Conn: local}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		conn := throttledConn{dst, ctx, &p, key, bps}
		_, err := conn.Write([]byte("proxy-short-write"))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("Write() error = %v, want %v", err, io.ErrShortWrite)
		}
	case <-ctx.Done():
		t.Fatal("Write() did not return on zero-byte write")
	}
}

func TestBPSManagerBoundsIdentityLimitersUnderChurn(t *testing.T) {
	manager := NewBPSManager(1024)
	for i := range maxIdentityLimiters + 256 {
		key := types.NewServiceIdentityKey(fmt.Sprintf("svc-%d", i), "0x1111111111111111111111111111111111111111")
		_, limiter := manager.identityLimiter(key)
		if limiter == nil {
			t.Fatalf("identityLimiter(%d) returned nil", i)
		}
	}
	manager.mu.RLock()
	count := len(manager.identityLimiters)
	manager.mu.RUnlock()
	if count > maxIdentityLimiters {
		t.Fatalf("identityLimiters count = %d, want <= %d", count, maxIdentityLimiters)
	}
}
