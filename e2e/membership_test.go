package e2e_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/portal"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/sdk"
)

type observedRelay struct {
	relay     membershipRelay
	publicURL string
}

func establishDualRelay(t *testing.T, ctx context.Context, targetHost string, relayA, relayB membershipRelay) (*sdk.Exposure, string, string) {
	t.Helper()
	clientIdentity, err := identity.Generate("membership")
	if err != nil {
		t.Fatalf("generate client identity: %v", err)
	}
	exposure, err := sdk.Expose(ctx, clientIdentity, []string{relayA.relayURL, relayB.relayURL})
	if err != nil {
		t.Fatalf("expose local service: %v", err)
	}
	t.Cleanup(func() { _ = exposure.Close() })
	proxyDone := make(chan error, 1)
	go func() {
		proxyDone <- sdk.Proxy(ctx, exposure, targetHost)
	}()
	t.Cleanup(func() {
		select {
		case err := <-proxyDone:
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("proxy exposure: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("proxy exposure did not stop")
		}
	})

	readyDeadline := time.Now().Add(15 * time.Second)
	publicA := waitPublicURLOnPort(t, exposure, relayA.sniPort, readyDeadline)
	publicB := waitPublicURLOnPort(t, exposure, relayB.sniPort, readyDeadline)
	waitServesMarker(t, "relay A before removal", relayA, publicA, 15*time.Second)
	waitServesMarker(t, "relay B before removal", relayB, publicB, 15*time.Second)
	return exposure, publicA, publicB
}

func awaitRelayRemoval(t *testing.T, exposure *sdk.Exposure, removed, kept observedRelay) {
	t.Helper()
	removedDeadline := time.Now().Add(15 * time.Second)
	for {
		_, servedA := tenantGet(removed.relay.sniAddr, removed.relay.certPath, removed.publicURL)
		gotB, servedB := tenantGet(kept.relay.sniAddr, kept.relay.certPath, kept.publicURL)
		_, stillMember := relayStatusOnPort(exposure.Relays(), removed.relay.sniPort)
		if !servedA && servedB && gotB == marker && !stillMember {
			return
		}
		if !time.Now().Before(removedDeadline) {
			t.Fatalf("relay A removal did not converge: A served=%v, B served=%v body=%q, relays=%+v",
				servedA, servedB, gotB, exposure.Relays())
		}
		<-time.After(250 * time.Millisecond)
	}
}

func cycleRelayA(t *testing.T, exposure *sdk.Exposure, removed, kept observedRelay) {
	t.Helper()
	if err := exposure.RemoveRelay(removed.relay.relayURL); err != nil {
		t.Fatalf("remove relay A: %v", err)
	}
	awaitRelayRemoval(t, exposure, removed, kept)
	if err := exposure.AddRelay(removed.relay.relayURL); err != nil {
		t.Fatalf("add relay A back: %v", err)
	}
	publicAAfterAdd := waitPublicURLOnPort(t, exposure, removed.relay.sniPort, time.Now().Add(30*time.Second))
	waitServesMarker(t, "relay A after re-add", removed.relay, publicAAfterAdd, 30*time.Second)
	waitServesMarker(t, "relay B after re-add", kept.relay, kept.publicURL, 15*time.Second)
}

func TestRelayMembershipRemoveAndAdd(t *testing.T) {
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, marker)
	}))
	defer service.Close()
	target, err := url.Parse(service.URL)
	if err != nil {
		t.Fatalf("parse local service URL: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	relayA := startMembershipRelay(t, ctx)
	relayB := startMembershipRelay(t, ctx)
	exposure, publicA, publicB := establishDualRelay(t, ctx, target.Host, relayA, relayB)
	cycleRelayA(t, exposure, observedRelay{relay: relayA, publicURL: publicA}, observedRelay{relay: relayB, publicURL: publicB})
}

func TestRelayFailover(t *testing.T) {
	t.Parallel()
	testRelayFailover(t, exposeTunnel)
}

func TestAgentRelayFailover(t *testing.T) {
	t.Parallel()
	testRelayFailover(t, exposeAgentTunnel)
}

func testRelayFailover(t *testing.T, start startTunnel) {
	t.Helper()
	service, target := listenOriginService(t, "127.0.0.1")
	t.Cleanup(service.Close)
	failing, server := startMembershipRelayServer(t, context.Background())
	surviving := startMembershipRelay(t, context.Background())
	started := start(t, tunnel.Config{Name: "web", TargetAddr: target.Host, RelayURLs: []string{failing.relayURL, surviving.relayURL}})
	visitors := map[string]*http.Client{failing.relayURL: newVisitor(t, failing), surviving.relayURL: newVisitor(t, surviving)}
	for relayURL, visitor := range visitors {
		if _, body := visitPath(t, visitor, started.urls[relayURL]); body != marker {
			t.Fatalf("%s served %q before the failure", relayURL, body)
		}
	}

	if err := server.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, ok := tenantGet(failing.sniAddr, failing.certPath, started.urls[failing.relayURL]); ok {
		t.Fatal("the failed relay still serves the tunnel")
	}
	reused := false
	trace := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }})
	// The tunnel tries the failed relay again after 3 s.
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); <-time.After(100 * time.Millisecond) {
		req, err := http.NewRequestWithContext(trace, http.MethodGet, started.urls[surviving.relayURL], nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, body := visit(t, visitors[surviving.relayURL], req); body != marker || !reused {
			t.Fatalf("open connection on the surviving relay: body %q, still open %v", body, reused)
		}
		if body, ok := tenantGet(surviving.sniAddr, surviving.certPath, started.urls[surviving.relayURL]); !ok || body != marker {
			t.Fatalf("new connection on the surviving relay: served %v, body %q", ok, body)
		}
	}
}

type membershipRelay struct {
	relayURL string
	sniAddr  string
	sniPort  int
	certPath string
	stateDir string
}

func startMembershipRelay(t *testing.T, ctx context.Context) membershipRelay {
	t.Helper()
	relay, _ := startMembershipRelayServer(t, ctx)
	return relay
}

// startMembershipRelayServer starts a relay without tenant certificate issuance.
func startMembershipRelayServer(t *testing.T, ctx context.Context) (membershipRelay, *portal.Server) {
	t.Helper()
	sniPort := harnessPort(t, "127.0.0.1")
	sniAddr := "127.0.0.1:" + strconv.Itoa(sniPort)
	relayURL := "https://" + sniAddr
	stateDir := t.TempDir()
	relay := startRelayServer(t, ctx, portal.ServerConfig{
		PortalURL:     relayURL,
		StateDir:      stateDir,
		SNIListenAddr: sniAddr,
		SNIPort:       sniPort,
	})
	return membershipRelay{
		relayURL: relayURL,
		sniAddr:  sniAddr,
		sniPort:  sniPort,
		certPath: filepath.Join(stateDir, "fullchain.pem"),
		stateDir: stateDir,
	}, relay
}

func startRelayServer(t *testing.T, ctx context.Context, config portal.ServerConfig) *portal.Server {
	t.Helper()
	relay, err := portal.NewServer(config)
	if err != nil {
		t.Fatalf("create relay: %v", err)
	}
	if err := relay.Start(ctx, relayHandler(relay, nil)); err != nil {
		t.Fatalf("start relay: %v", err)
	}
	t.Cleanup(func() {
		_ = relay.Shutdown(context.Background())
		_ = relay.Wait()
	})
	return relay
}

func relayStatusOnPort(relays []sdk.RelayStatus, sniPort int) (sdk.RelayStatus, bool) {
	suffix := ":" + strconv.Itoa(sniPort)
	for _, status := range relays {
		if strings.HasSuffix(status.RelayURL, suffix) {
			return status, true
		}
	}
	return sdk.RelayStatus{}, false
}

func waitPublicURLOnPort(t *testing.T, exposure *sdk.Exposure, sniPort int, deadline time.Time) string {
	t.Helper()
	for {
		if status, ok := relayStatusOnPort(exposure.Relays(), sniPort); ok && status.PublicURL != "" {
			return status.PublicURL
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("relay on port %d never reported a public URL; relays = %+v", sniPort, exposure.Relays())
		}
		<-time.After(250 * time.Millisecond)
	}
}

func waitServesMarker(t *testing.T, label string, relay membershipRelay, publicURL string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if got, ok := tenantGet(relay.sniAddr, relay.certPath, publicURL); ok && got == marker {
			return
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("%s: public URL %s never served the marker", label, publicURL)
		}
		<-time.After(250 * time.Millisecond)
	}
}

func TestAgentExposureReRegistersAfterRelayRestart(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	service, origin := listenOriginService(t, "127.0.0.1")
	t.Cleanup(service.Close)

	relay, server := startMembershipRelayServer(t, ctx)
	started := exposeAgentTunnel(t, tunnel.Config{
		Name:       "recover-agent",
		TargetAddr: origin.Host,
		RelayURLs:  []string{relay.relayURL},
	})
	publicURL := started.urls[relay.relayURL]
	waitServesMarker(t, "agent before relay restart", relay, publicURL, 15*time.Second)

	stopRelay(t, server)
	stopJSONRelay(t, relay.sniAddr)
	restarted := restartJSONRelay(t, ctx, relay.stateDir, relay.sniAddr, relay.sniPort)
	t.Cleanup(func() { stopRelay(t, restarted) })

	waitServesMarker(t, "agent after relay restart", relay, publicURL, 30*time.Second)
}
