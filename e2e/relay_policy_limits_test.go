package e2e_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/cmd/relay-server/policy"
	"github.com/gosuda/portal-tunnel/v2/portal"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

// requestChallenge starts a registration, which every tunnel does first.
func requestChallenge(t *testing.T, client *http.Client, base *url.URL, id types.Identity) *types.APIRequestError {
	t.Helper()
	err := utils.HTTPDoAPIPath(t.Context(), client, base, http.MethodPost, types.PathSDKRegisterChallenge,
		types.RegisterChallengeRequest{Identity: id}, nil, new(types.RegisterChallengeResponse))
	if err == nil {
		return nil
	}
	refusal, ok := errors.AsType[*types.APIRequestError](err)
	if !ok {
		t.Fatal(err)
	}
	return refusal
}

// fromIPv6 returns client with ::1 as its source address on the relay at base.
func fromIPv6(t *testing.T, client *http.Client, base *url.URL) *http.Client {
	t.Helper()
	probe, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback is unavailable: %v", err)
	}
	_ = probe.Close()
	return relayTenantClient(t, client, &url.URL{Host: net.JoinHostPort("::1", base.Port())})
}

func TestTunnelSourceNetworks(t *testing.T) {
	t.Parallel()
	t.Run("a tunnel from elsewhere fails", func(t *testing.T) {
		ctx, base, _ := startPolicyRelay(t, t.TempDir(), "--tunnel-source-cidrs", "203.0.113.0/24")
		exposure, err := sdk.Expose(ctx, generatePolicyIdentities(t, "outside")[0], []string{"https://localhost:" + base.Port()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = exposure.Close() })
		readyCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		if _, err := exposure.WaitReady(readyCtx); !errors.Is(err, &types.APIRequestError{Code: types.APIErrorCodeSourceNotAllowed}) {
			t.Fatalf("tunnel from outside the list: %v", err)
		}
		if relays := exposure.Relays(); len(relays) != 1 || relays[0].State != sdk.RelayFailed || relays[0].Failure != sdk.RelayFailureTerminal {
			t.Errorf("relay status = %+v, want failed for good", relays)
		}
	})
	t.Run("visitors come from anywhere", func(t *testing.T) {
		ingress, err := policy.NewIngress(false, "", "127.0.0.1/32")
		if err != nil {
			t.Fatal(err)
		}
		port := harnessPort(t, "")
		stateDir := t.TempDir()
		base := &url.URL{Scheme: "https", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
		relay, err := portal.NewServer(portal.ServerConfig{
			PortalURL: base.String(), StateDir: stateDir, SNIListenAddr: ":" + strconv.Itoa(port), SNIPort: port,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := relay.Start(context.Background(), policy.Mux(relay, nil, ingress, nil, nil, policy.DefaultPreAuthConfig())); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = relay.Shutdown(context.Background())
			_ = relay.Wait()
		})
		outside := fromIPv6(t, relayControlClient(t, stateDir), base)

		refusal := requestChallenge(t, outside, base, generatePolicyIdentities(t, "outside")[0])
		if refusal == nil || refusal.StatusCode != http.StatusForbidden || !strings.Contains(refusal.Error(), "this relay does not accept tunnels from ::1") {
			t.Errorf("registration from outside the list: %#v", refusal)
		}
		service, target := listenOriginService(t, "127.0.0.1")
		t.Cleanup(service.Close)
		started := exposeTunnel(t, tunnel.Config{Name: "inside", TargetAddr: target.Host, RelayURLs: []string{base.String()}})
		visitor := newVisitor(t, membershipRelay{sniAddr: net.JoinHostPort("::1", base.Port()), certPath: filepath.Join(stateDir, "fullchain.pem")})
		if _, body := visitPath(t, visitor, started.urls[base.String()]); body != marker {
			t.Errorf("visitor from outside the list got %q", body)
		}
	})
}

func TestRegistrationBudget(t *testing.T) {
	t.Parallel()
	bin := buildRelayBinary(t)
	id := generatePolicyIdentities(t, "budget")[0]
	t.Run("per source and relay-wide", func(t *testing.T) {
		_, base, client := startPolicyRelayBinary(t, t.TempDir(), bin,
			"--preauth-source-per-minute=1", "--preauth-source-burst=6", "--preauth-global-per-minute=1", "--preauth-global-burst=8")
		other := fromIPv6(t, client, base)
		for range 6 {
			if refusal := requestChallenge(t, client, base, id); refusal != nil {
				t.Fatalf("a source within its budget: %v", refusal)
			}
		}
		assertOverBudget(t, "a source over its own budget", requestChallenge(t, client, base, id))
		for range 2 {
			if refusal := requestChallenge(t, other, base, id); refusal != nil {
				t.Fatalf("another source while the first is over budget: %v", refusal)
			}
		}
		assertOverBudget(t, "a source with units left on a relay without", requestChallenge(t, other, base, id))
	})
	t.Run("a tunnel waits for its turn", func(t *testing.T) {
		// A registration costs 6 units, so a relay without any has them after 3 s.
		ctx, base, client := startPolicyRelayBinary(t, t.TempDir(), bin, "--preauth-global-per-minute=120", "--preauth-global-burst=20")
		var spent time.Time
		refusal := requestChallenge(t, client, base, id)
		for ; refusal == nil; refusal = requestChallenge(t, client, base, id) {
			spent = time.Now()
		}
		assertOverBudget(t, "the relay without units", refusal)
		exposePolicyIdentities(t, ctx, base.Port(), []types.Identity{id})
		if waited := time.Since(spent); waited < 2*time.Second {
			t.Errorf("the tunnel registered %v after the relay ran out of units", waited)
		}
	})
}

func assertOverBudget(t *testing.T, who string, refusal *types.APIRequestError) {
	t.Helper()
	if refusal == nil || refusal.StatusCode != http.StatusTooManyRequests || refusal.Code != types.APIErrorCodeRateLimited || refusal.RetryAfter <= 0 {
		t.Errorf("%s: %#v, want 429 with a time to retry after", who, refusal)
	}
}

func TestIdentityBandwidthIsShared(t *testing.T) {
	t.Parallel()
	const limit, transfer = 256 << 10, 512 << 10
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		size, _ := strconv.Atoi(r.URL.Query().Get("size"))
		_, _ = w.Write(make([]byte, size))
	}))
	t.Cleanup(service.Close)
	port := strconv.Itoa(harnessPort(t, ""))
	ctx, base, control := startPolicyRelay(t, t.TempDir(), "--default-identity-bps", strconv.Itoa(limit),
		"--tcp-enabled=true", "--min-port="+port, "--max-port="+port)
	id := generatePolicyIdentities(t, "limited")[0]
	exposure, err := sdk.Expose(ctx, id, []string{"https://localhost:" + base.Port()}, sdk.WithTCP())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exposure.Close() })
	go func() { _ = sdk.Proxy(ctx, exposure, service.Listener.Addr().String()) }()
	readyCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ready, err := exposure.WaitReady(readyCtx)
	if err != nil {
		t.Fatal(err)
	}
	visitor := relayTenantClient(t, control, base)
	visitor.Timeout = 20 * time.Second
	download := func(size int) error {
		response, err := visitor.Get(ready[0].PublicURL + "/?size=" + strconv.Itoa(size))
		if err != nil {
			return err
		}
		defer response.Body.Close()
		got, err := io.Copy(io.Discard, response.Body)
		if err == nil && got != int64(size) {
			err = io.ErrUnexpectedEOF
		}
		return err
	}

	started := time.Now()
	uploaded := make(chan error, 1)
	go func() {
		client := &http.Client{Timeout: visitor.Timeout}
		response, err := client.Post("http://127.0.0.1:"+port, "application/octet-stream", bytes.NewReader(make([]byte, transfer)))
		if err == nil {
			err = response.Body.Close()
		}
		uploaded <- err
	}()
	if err := errors.Join(download(transfer), <-uploaded); err != nil {
		t.Fatal(err)
	}
	// The relay may first spend one second of saved units. With a limit for each
	// connection or direction, both would end after 2 s.
	if took, least := time.Since(started), (2*transfer-limit)/limit*time.Second; took < least {
		t.Errorf("HTTPS download and raw TCP upload took %v, want at least %v", took, least)
	}

	unlimited := int64(0)
	postLeasePolicyUpdate(t, ctx, control, base, types.LeasePolicyUpdate{IdentityKey: id.Key(), BPS: &unlimited})
	// At the old limit this takes longer than the visitor waits.
	if err := download(32 * limit); err != nil {
		t.Errorf("download without a limit: %v", err)
	}
}
