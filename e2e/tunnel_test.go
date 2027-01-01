package e2e_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/namespace"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/types"
)

func assertFriendlyTunnelServes(t *testing.T, h *harness, friendlyURL string) {
	t.Helper()
	if got := h.get(friendlyURL); got != marker {
		t.Fatalf("friendly tenant response = %q, want %q", got, marker)
	}
	if relays := h.exposure.Relays(); len(relays) != 1 || relays[0].AliasURL != friendlyURL {
		t.Fatalf("relay status = %+v, want AliasURL %q", relays, friendlyURL)
	}
}

func assertFriendlyCanonical(t *testing.T, h *harness, publicOrigin *url.URL, leases []types.Lease) {
	t.Helper()
	friendlyURL := *publicOrigin
	friendlyURL.Host = leases[0].Hostname
	if port := publicOrigin.Port(); port != "" {
		friendlyURL.Host = net.JoinHostPort(leases[0].Hostname, port)
	}
	assertFriendlyTunnelServes(t, h, friendlyURL.String())
}

func assertCanonicalTunnel(t *testing.T, h *harness, publicURL string) {
	t.Helper()
	publicOrigin, err := url.Parse(publicURL)
	if err != nil {
		t.Fatalf("parse public URL: %v", err)
	}
	portalOrigin, err := url.Parse(h.server.PortalURL())
	if err != nil {
		t.Fatalf("parse portal URL: %v", err)
	}
	if publicOrigin.Port() != portalOrigin.Port() {
		t.Fatalf("public URL port = %q, want canonical PORTAL_URL port %q", publicOrigin.Port(), portalOrigin.Port())
	}
	leases := h.server.PublicLeases()
	if len(leases) != 1 || publicOrigin.Hostname() != leases[0].CanonicalHostname {
		t.Fatalf("public URL hostname = %q, leases = %+v; want returned canonical hostname", publicOrigin.Hostname(), leases)
	}
	if got := h.get(publicURL); got != marker {
		t.Fatalf("canonical tenant response = %q, want %q", got, marker)
	}
	assertFriendlyCanonical(t, h, publicOrigin, leases)
}

func TestCanonicalTunnel(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			h := newHarnessWithName(t, "e2e", host, "", sdk.WithAutomaticTLS(t.TempDir(), true))
			assertCanonicalTunnel(t, h, h.waitForPublicURL())
		})
	}
}

func assertUnnamedCanonicalTunnel(t *testing.T, h *harness, publicURL string) {
	t.Helper()
	publicOrigin, err := url.Parse(publicURL)
	if err != nil {
		t.Fatalf("parse public URL: %v", err)
	}
	portalOrigin, err := url.Parse(h.server.PortalURL())
	if err != nil {
		t.Fatalf("parse portal URL: %v", err)
	}
	if publicOrigin.Port() != portalOrigin.Port() {
		t.Fatalf("public URL port = %q, want canonical PORTAL_URL port %q", publicOrigin.Port(), portalOrigin.Port())
	}
	leases := h.server.PublicLeases()
	if len(leases) != 1 || publicOrigin.Hostname() != leases[0].CanonicalHostname {
		t.Fatalf("public URL hostname = %q, leases = %+v; want returned canonical hostname", publicOrigin.Hostname(), leases)
	}
	if leases[0].Hostname != "" {
		t.Fatalf("unnamed lease hostname = %q, want empty", leases[0].Hostname)
	}
	if relays := h.exposure.Relays(); len(relays) != 1 || relays[0].AliasURL != "" {
		t.Fatalf("relay status = %+v, want no AliasURL", relays)
	}
	if got := h.get(publicURL); got != marker {
		t.Fatalf("canonical tenant response = %q, want %q", got, marker)
	}
}

// assertRandomServiceName checks that the default is an ordinary short service
// name that does not carry the signing address.
func assertRandomServiceName(t *testing.T, hostname, address string) string {
	t.Helper()
	label, _, _ := strings.Cut(hostname, ".")
	if normalized, err := namespace.NormalizeServiceName(label); err != nil || normalized != label || len(label) > 40 {
		t.Fatalf("alias %q is not a short service name: %v", hostname, err)
	}
	if strings.Contains(hostname, strings.ToLower(strings.TrimPrefix(address, "0x"))) {
		t.Fatalf("random service name %q exposes the signing address", hostname)
	}
	return label
}

func exposeUnnamed(t *testing.T, ctx context.Context, id types.Identity, relays ...membershipRelay) *sdk.Exposure {
	t.Helper()
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, marker)
	}))
	t.Cleanup(service.Close)
	target, _ := url.Parse(service.URL)
	relayURLs := make([]string, 0, len(relays))
	for _, relay := range relays {
		relayURLs = append(relayURLs, relay.relayURL)
	}
	exposure, err := sdk.Expose(ctx, id, relayURLs)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- sdk.Proxy(ctx, exposure, target.Host) }()
	t.Cleanup(func() {
		_ = exposure.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("unnamed proxy did not stop")
		}
	})
	return exposure
}

// waitKeylessAlias waits for a ready alias on one relay and checks that it
// serves and that the lease never entered the Local TLS namespace.
func waitKeylessAlias(t *testing.T, server *portal.Server, exposure *sdk.Exposure, id types.Identity, relay membershipRelay) string {
	t.Helper()
	publicURL := waitPublicURLOnPort(t, exposure, relay.sniPort, time.Now().Add(15*time.Second))
	status, _ := relayStatusOnPort(exposure.Relays(), relay.sniPort)
	if status.AliasURL != publicURL || status.CertificateError != nil {
		t.Fatalf("unnamed readiness = %+v, want a Keyless alias URL", status)
	}
	parsed, _ := url.Parse(publicURL)
	label := assertRandomServiceName(t, parsed.Hostname(), id.Address)
	found := false
	for _, lease := range server.PublicLeases() {
		if lease.Address != id.Address || lease.Hostname != parsed.Hostname() {
			continue
		}
		found = true
		if lease.Name != label || lease.Namespace != "" || lease.CanonicalHostname != "" {
			t.Fatalf("default Keyless lease is not an ordinary named service: %+v", lease)
		}
	}
	if !found {
		t.Fatalf("no public lease for %q owned by %s", publicURL, id.Address)
	}
	waitServesMarker(t, "random service name", relay, publicURL, 15*time.Second)
	return publicURL
}

// TestUnnamedKeylessDefault protects the one-command default on a relay
// without tenant certificate issuance: an unnamed HTTP exposure gets a short
// random Keyless URL, distinct exposures get distinct URLs, and no URL is
// derived from the identity.
func TestUnnamedKeylessDefault(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	relay, server := startMembershipRelayServer(t, ctx)
	first, err := identity.Generate("")
	if err != nil {
		t.Fatal(err)
	}
	second, err := identity.Generate("")
	if err != nil {
		t.Fatal(err)
	}
	firstURL := waitKeylessAlias(t, server, exposeUnnamed(t, ctx, first, relay), first, relay)
	secondURL := waitKeylessAlias(t, server, exposeUnnamed(t, ctx, second, relay), second, relay)
	if firstURL == secondURL {
		t.Fatalf("two unnamed exposures share %q", firstURL)
	}
	// A new exposure of the same identity draws a new name; the URL is per
	// exposure, not per identity.
	again := exposeUnnamed(t, ctx, first, relay)
	if againURL := waitKeylessAlias(t, server, again, first, relay); againURL == firstURL || againURL == secondURL {
		t.Fatalf("new exposure reused alias %q", againURL)
	}
	waitServesMarker(t, "first exposure remains available", relay, firstURL, 15*time.Second)
}

// TestUnnamedAliasCollisionRetry chooses a fresh name while the initial relay
// still requires approval and no public URL has ever been ready.
func TestUnnamedAliasCollisionRetry(t *testing.T) {
	ctx, baseA, controlA := startPolicyRelay(t, t.TempDir(), "--approval-mode", "manual")
	relayB, serverB := startMembershipRelayServer(t, ctx)
	id, err := identity.Generate("")
	if err != nil {
		t.Fatal(err)
	}
	exposure := exposeUnnamed(t, ctx, id, membershipRelay{relayURL: "https://localhost:" + baseA.Port()})
	waitRelayApproval(t, exposure, sdk.RelayApprovalPending)
	pending := waitPendingApproval(t, ctx, controlA, baseA)
	label, _, ok := strings.Cut(pending.IdentityKey, types.IdentityKeySeparator)
	if !ok || label == "" {
		t.Fatalf("pending default service has no generated name: %+v", pending)
	}
	squatter, err := identity.Generate(label)
	if err != nil {
		t.Fatal(err)
	}
	baseB, _ := url.Parse(relayB.relayURL)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, Timeout: 10 * time.Second}
	held, err := tryRegisterLease(ctx, client, baseB, types.RegisterChallengeRequest{Identity: squatter})
	if err != nil || !strings.HasPrefix(held.Hostname, label+".") {
		t.Fatalf("hold name %q on relay B = %q, %v", label, held.Hostname, err)
	}
	if err := exposure.AddRelay(relayB.relayURL); err != nil {
		t.Fatal(err)
	}
	retried := waitKeylessAlias(t, serverB, exposure, id, relayB)
	retriedHost, _ := url.Parse(retried)
	if strings.HasPrefix(retriedHost.Hostname(), label+".") {
		t.Fatalf("exposure took the name held by another identity: %q", retried)
	}
	if err := exposure.RemoveRelay(relayB.relayURL); err != nil {
		t.Fatal(err)
	}
	if err := exposure.AddRelay(relayB.relayURL); err != nil {
		t.Fatal(err)
	}
	if after := waitKeylessAlias(t, serverB, exposure, id, relayB); after != retried {
		t.Fatalf("recreated listener changed URL from %q to %q", retried, after)
	}
}

// TestPublishedDefaultNameSurvivesLateConflict preserves a shared URL when a
// later relay refuses its name, including after every ready relay is removed.
func TestPublishedDefaultNameSurvivesLateConflict(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	relayA, serverA := startMembershipRelayServer(t, ctx)
	relayB, _ := startMembershipRelayServer(t, ctx)
	id, err := identity.Generate("")
	if err != nil {
		t.Fatal(err)
	}
	exposure := exposeUnnamed(t, ctx, id, relayA)
	original := waitKeylessAlias(t, serverA, exposure, id, relayA)
	parsed, _ := url.Parse(original)
	label, _, _ := strings.Cut(parsed.Hostname(), ".")
	squatter, err := identity.Generate(label)
	if err != nil {
		t.Fatal(err)
	}
	baseB, _ := url.Parse(relayB.relayURL)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, Timeout: 10 * time.Second}
	if _, err := tryRegisterLease(ctx, client, baseB, types.RegisterChallengeRequest{Identity: squatter}); err != nil {
		t.Fatal(err)
	}
	if err := exposure.AddRelay(relayB.relayURL); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		status, ok := relayStatusOnPort(exposure.Relays(), relayB.sniPort)
		if ok && status.State == sdk.RelayFailed && errors.Is(status.Err, &types.APIRequestError{Code: types.APIErrorCodeHostnameConflict}) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("late conflict did not fail only relay B: %+v", exposure.Relays())
		}
		<-time.After(20 * time.Millisecond)
	}
	if after := waitKeylessAlias(t, serverA, exposure, id, relayA); after != original {
		t.Fatalf("late conflict changed URL from %q to %q", original, after)
	}
	if err := exposure.RemoveRelay(relayA.relayURL); err != nil {
		t.Fatal(err)
	}
	if err := exposure.RemoveRelay(relayB.relayURL); err != nil {
		t.Fatal(err)
	}
	if err := exposure.AddRelay(relayB.relayURL); err != nil {
		t.Fatal(err)
	}
	readyCtx, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	if _, err := exposure.WaitReady(readyCtx); !errors.Is(err, &types.APIRequestError{Code: types.APIErrorCodeHostnameConflict}) {
		t.Fatalf("published name changed while no relay was ready: %v", err)
	}
	if err := exposure.AddRelay(relayA.relayURL); err != nil {
		t.Fatal(err)
	}
	if after := waitKeylessAlias(t, serverA, exposure, id, relayA); after != original {
		t.Fatalf("reconnecting changed published URL from %q to %q", original, after)
	}
}

// TestUnnamedAliasSurvivesRelayRestart protects reconnect continuity: the
// same exposure registers its alias again after the relay loses all leases.
func TestUnnamedAliasSurvivesRelayRestart(t *testing.T) {
	t.Parallel()
	h := newHarnessWithName(t, "", "127.0.0.1", "")
	publicURL := h.waitForPublicURL()
	if relays := h.exposure.Relays(); len(relays) != 1 || relays[0].AliasURL != publicURL {
		t.Fatalf("unnamed readiness = %+v, want the alias as PublicURL", relays)
	}
	parsed, _ := url.Parse(publicURL)
	assertRandomServiceName(t, parsed.Hostname(), h.server.PublicLeases()[0].Address)
	if got := h.get(publicURL); got != marker {
		t.Fatalf("alias response before restart = %q", got)
	}
	shutdownRelayForRestart(t, h)
	startRestartedRelay(t, h)
	if !awaitExposureRouted(t, h, publicURL) {
		t.Fatal("unnamed exposure did not route its alias again after relay restart")
	}
}

func TestUnnamedCanonicalTunnel(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			h := newHarnessWithName(t, "", host, "", sdk.WithAutomaticTLS(t.TempDir(), true))
			assertUnnamedCanonicalTunnel(t, h, h.waitForPublicURL())
		})
	}
}

func exposeSecondIdentity(t *testing.T, ctx context.Context, sniAddr string) ([]sdk.RelayStatus, *sdk.Exposure) {
	t.Helper()
	other, err := identity.Generate("e2e")
	if err != nil {
		t.Fatal(err)
	}
	exposure, err := sdk.Expose(ctx, other, []string{"https://" + sniAddr}, sdk.WithAutomaticTLS(t.TempDir(), true))
	if err != nil {
		t.Fatalf("expose second identity: %v", err)
	}
	ready, err := exposure.WaitReady(ctx)
	if err != nil {
		t.Fatalf("second identity did not become ready: %v", err)
	}
	return ready, exposure
}

func TestAliasURLOnlyForAliasOwner(t *testing.T) {
	h := newHarnessWithName(t, "e2e", "127.0.0.1", "", sdk.WithAutomaticTLS(t.TempDir(), true))
	h.waitForPublicURL()
	owner := h.exposure.Relays()
	if len(owner) != 1 || owner[0].AliasURL == "" {
		t.Fatalf("alias owner status = %+v, want AliasURL", owner)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ready, exposure := exposeSecondIdentity(t, ctx, h.sniAddr)
	defer exposure.Close()
	if len(ready) != 1 || ready[0].PublicURL == "" || ready[0].PublicURL == owner[0].PublicURL {
		t.Fatalf("second identity status = %+v, want its own canonical PublicURL", ready)
	}
	if ready[0].AliasURL != "" {
		t.Fatalf("second identity AliasURL = %q, want empty after canonical fallback", ready[0].AliasURL)
	}
	if got := h.exposure.Relays(); len(got) != 1 || got[0].AliasURL != owner[0].AliasURL {
		t.Fatalf("alias owner status after fallback = %+v, want AliasURL %q", got, owner[0].AliasURL)
	}
}

func refuteUntrustedHandshake(t *testing.T, h *harness, parsed *url.URL) {
	t.Helper()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", h.sniAddr, &tls.Config{
		ServerName: parsed.Hostname(),
		MinVersion: tls.VersionTLS12,
	})
	if err == nil {
		_ = conn.Close()
		t.Fatal("untrusted tenant TLS handshake unexpectedly succeeded")
	}
	var verificationErr *tls.CertificateVerificationError
	if !errors.As(err, &verificationErr) {
		t.Fatalf("tenant TLS handshake error = %v, want certificate verification failure", err)
	}
}

func TestTunnelRemainsUsableAfterFailedTenantHandshake(t *testing.T) {
	h := newHarness(t)
	publicURL := h.waitForPublicURL()
	parsed, err := url.Parse(publicURL)
	if err != nil {
		t.Fatalf("parse public URL: %v", err)
	}
	refuteUntrustedHandshake(t, h, parsed)

	if got := h.get(publicURL); got != marker {
		t.Fatalf("tenant response after failed handshake = %q, want %q", got, marker)
	}
}

// TestChosenRandomShapedName uses the exact same public registration contract
// as an automatically generated name: users can explicitly choose this shape.
func TestChosenRandomShapedName(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	relay, server := startMembershipRelayServer(t, ctx)
	id, err := identity.Generate(namespace.RandomServiceName())
	if err != nil {
		t.Fatal(err)
	}
	publicURL := waitKeylessAlias(t, server, exposeUnnamed(t, ctx, id, relay), id, relay)
	parsed, _ := url.Parse(publicURL)
	if !strings.HasPrefix(parsed.Hostname(), id.Name+".") {
		t.Fatalf("explicit name changed: %q", publicURL)
	}
	other, err := identity.Generate(id.Name)
	if err != nil {
		t.Fatal(err)
	}
	conflict := exposeUnnamed(t, ctx, other, relay)
	readyCtx, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	if _, err := conflict.WaitReady(readyCtx); !errors.Is(err, &types.APIRequestError{Code: types.APIErrorCodeHostnameConflict}) {
		t.Fatalf("explicit name collision = %v, want hostname conflict without renaming", err)
	}
	waitServesMarker(t, "explicit owner remains available", relay, publicURL, 15*time.Second)
}

// Property: when a TLS 1.3 visitor writes a request and half-closes its write
// side with RFC 8446 close_notify (CloseWrite), Keyless TLS propagates clean
// EOF (CloseWrite) to the local origin without aborting the reverse direction,
// delivering the origin's full response back to the visitor.
// Seam: sdk.Expose + sdk.Proxy over a real Keyless TLS relay.
// Fault detected: TerminateConn returning non-EOF errClosedRecord on
// close_notify, causing sdk.Proxy copyHalf to call abort() and drop the reply.
func TestKeylessTLSTunnelPreservesResponseAfterClientCloseWrite(t *testing.T) {
	originLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer originLn.Close()

	originErrCh := make(chan error, 1)
	go func() {
		conn, acceptErr := originLn.Accept()
		if acceptErr != nil {
			originErrCh <- acceptErr
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		reqBytes, readErr := io.ReadAll(conn)
		if readErr != nil {
			originErrCh <- fmt.Errorf("origin ReadAll: %w", readErr)
			return
		}
		if !strings.HasPrefix(string(reqBytes), "GET /marker HTTP/1.1\r\n") {
			originErrCh <- fmt.Errorf("unexpected origin request: %q", reqBytes)
			return
		}
		resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(marker), marker)
		_, writeErr := io.WriteString(conn, resp)
		originErrCh <- writeErr
	}()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	relay := startMembershipRelay(t, ctx)
	id, err := identity.Generate("halfclose-tls")
	if err != nil {
		t.Fatal(err)
	}
	exposure, err := sdk.Expose(ctx, id, []string{relay.relayURL})
	if err != nil {
		t.Fatal(err)
	}
	proxyDone := make(chan error, 1)
	go func() { proxyDone <- sdk.Proxy(ctx, exposure, originLn.Addr().String()) }()
	t.Cleanup(func() {
		_ = exposure.Close()
		select {
		case <-proxyDone:
		case <-time.After(5 * time.Second):
			t.Error("half-close proxy did not stop")
		}
	})

	readyCtx, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	ready, err := exposure.WaitReady(readyCtx)
	if err != nil || len(ready) == 0 || ready[0].PublicURL == "" {
		t.Fatalf("WaitReady() = (%+v, %v)", ready, err)
	}
	parsed, err := url.Parse(ready[0].PublicURL)
	if err != nil {
		t.Fatal(err)
	}

	certPEM, err := os.ReadFile(relay.certPath)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("append relay cert PEM failed")
	}

	rawConn, err := net.DialTimeout("tcp", relay.sniAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(10 * time.Second))

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName: parsed.Hostname(),
		RootCAs:    roots,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"},
	})
	defer tlsConn.Close()
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS handshake failed: %v", err)
	}
	reqText := "GET /marker HTTP/1.1\r\nHost: " + parsed.Hostname() + "\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(tlsConn, reqText); err != nil {
		t.Fatalf("write HTTP request: %v", err)
	}
	if err := tlsConn.CloseWrite(); err != nil {
		t.Fatalf("tlsConn.CloseWrite(): %v", err)
	}

	rawResp, err := io.ReadAll(tlsConn)
	if err != nil {
		t.Fatalf("read HTTP response after TLS CloseWrite: %v (partial=%q)", err, rawResp)
	}
	if !strings.Contains(string(rawResp), "200 OK") || !strings.HasSuffix(string(rawResp), marker) {
		t.Fatalf("unexpected HTTP response after TLS CloseWrite: %q", rawResp)
	}
	select {
	case originErr := <-originErrCh:
		if originErr != nil {
			t.Fatalf("origin error: %v", originErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for origin handler completion")
	}
}
