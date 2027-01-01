package sdk

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal/discovery"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/localtls"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

func TestPublicURLForLeaseUsesRelayAuthority(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		relayURL string
		want     string
	}{
		{"default HTTPS port", "https://relay.example.com", "https://demo.relay.example.com:443"},
		{"explicit default port", "https://relay.example.com:443", "https://demo.relay.example.com:443"},
		{"explicit public port", "https://relay.example.com:9443", "https://demo.relay.example.com:9443"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			relayURL, err := url.Parse(tc.relayURL)
			if err != nil {
				t.Fatal(err)
			}
			l := &listener{api: &apiClient{relayURL: relayURL}}
			got := l.publicURLForLease(listenerSnapshot{
				hostname: "demo.relay.example.com",
			})
			if got != tc.want {
				t.Fatalf("publicURLForLease() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAliasSinceDatesTheCurrentHold(t *testing.T) {
	const relayURL, public, alias = "https://relay.example", "https://long.relay.example", "https://short.relay.example"
	fixture := newAliasSinceHoldFixture(t, relayURL, public, alias)
	checkAliasSinceHoldInitial(t, fixture)
	checkAliasSinceHoldBurst(t, fixture)
	checkAliasSinceHoldLoss(t, fixture)
	checkAliasSinceHoldReacquire(t, fixture)
}

type aliasSinceHoldFixture struct {
	exposure  *Exposure
	relayURL  string
	publicURL string
	aliasURL  string
	first     time.Time
}

func newAliasSinceHoldFixture(t *testing.T, relayURL, publicURL, aliasURL string) *aliasSinceHoldFixture {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	exposure := &Exposure{
		cancel:         cancel,
		done:           ctx.Done(),
		accepted:       make(chan net.Conn, 1),
		relayListeners: make(map[string]*listener),
	}
	return &aliasSinceHoldFixture{exposure: exposure, relayURL: relayURL, publicURL: publicURL, aliasURL: aliasURL}
}

func checkAliasSinceHoldInitial(t *testing.T, fixture *aliasSinceHoldFixture) {
	t.Helper()
	fixture.exposure.applyRelayStatus(fixture.relayURL, listenerStatus{state: RelayReady, publicURL: fixture.publicURL, aliasURL: fixture.aliasURL}, nil)
	first := fixture.exposure.statuses[fixture.relayURL].AliasSince
	if first.IsZero() {
		t.Fatal("a held alias has no date")
	}
	fixture.first = first
}

func checkAliasSinceHoldBurst(t *testing.T, fixture *aliasSinceHoldFixture) {
	t.Helper()
	held := fixture.exposure.statuses[fixture.relayURL]
	held.AliasSince = fixture.first.Add(-time.Hour)
	fixture.exposure.statuses[fixture.relayURL] = held
	fixture.first = held.AliasSince
	fixture.exposure.applyRelayStatus(fixture.relayURL, listenerStatus{state: RelayConnecting, publicURL: fixture.publicURL, aliasURL: fixture.aliasURL}, nil)
	if got := fixture.exposure.statuses[fixture.relayURL].AliasSince; !got.Equal(fixture.first) {
		t.Fatalf("a burst moved the date from %v to %v", fixture.first, got)
	}
}

func checkAliasSinceHoldLoss(t *testing.T, fixture *aliasSinceHoldFixture) {
	t.Helper()
	fixture.exposure.applyRelayStatus(fixture.relayURL, listenerStatus{state: RelayConnecting}, nil)
	if got := fixture.exposure.statuses[fixture.relayURL]; got.AliasURL != "" || !got.AliasSince.IsZero() {
		t.Fatalf("a lost alias kept %q since %v", got.AliasURL, got.AliasSince)
	}
}

func checkAliasSinceHoldReacquire(t *testing.T, fixture *aliasSinceHoldFixture) {
	t.Helper()
	fixture.exposure.applyRelayStatus(fixture.relayURL, listenerStatus{state: RelayReady, publicURL: fixture.publicURL, aliasURL: fixture.aliasURL}, nil)
	if got := fixture.exposure.statuses[fixture.relayURL].AliasSince; got.IsZero() || got.Equal(fixture.first) {
		t.Fatalf("an alias that came back has date %v, the old hold's was %v", got, fixture.first)
	}
}

func TestAliasEpochUsesRelayOwnership(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	exposure := &Exposure{
		cancel: cancel, done: ctx.Done(), accepted: make(chan net.Conn, 1),
		relayListeners: make(map[string]*listener),
	}
	const relay = "https://relay.example"
	update := listenerStatus{state: RelayReady, publicURL: "https://canonical.example", aliasURL: "https://alias.example", aliasEpoch: "first"}
	exposure.applyRelayStatus(relay, update, nil)
	if got := exposure.statuses[relay]; got.AliasEpoch != "first" || !got.AliasSince.IsZero() {
		t.Fatalf("relay ownership was replaced by local time: %+v", got)
	}
	exposure.applyRelayStatus(relay, listenerStatus{state: RelayConnecting}, nil)
	if got := exposure.statuses[relay]; got.AliasEpoch != "" || got.AliasURL != "" {
		t.Fatalf("lost alias retained ownership: %+v", got)
	}
	exposure.applyRelayStatus(relay, update, nil)
	if got := exposure.statuses[relay]; got.AliasEpoch != "first" {
		t.Fatalf("reconnecting changed relay ownership: %+v", got)
	}
	update.aliasEpoch = "second"
	exposure.applyRelayStatus(relay, update, nil)
	if got := exposure.statuses[relay]; got.AliasEpoch != "second" {
		t.Fatalf("reassigned alias kept the old epoch: %+v", got)
	}
}

func TestProxyValidationDoesNotCloseExposure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	exposure := &Exposure{
		cancel:         cancel,
		done:           ctx.Done(),
		accepted:       make(chan net.Conn, 1),
		relayListeners: make(map[string]*listener),
	}
	if err := ProxyWithConfig(ctx, exposure, ProxyConfig{}); err == nil {
		t.Fatal("ProxyWithConfig() succeeded without a target")
	}
	select {
	case <-ctx.Done():
		t.Fatal("ProxyWithConfig() closed exposure during validation")
	default:
	}
	_ = exposure.Close()
}

func TestExposureTransportDone(t *testing.T) {
	for _, name := range []string{"direct", "buffered", "tenant", "absent"} {
		t.Run(name, func(t *testing.T) {
			server, peer := net.Pipe()
			defer server.Close()
			defer peer.Close()

			conn := server
			var done chan struct{}
			if name != "absent" {
				done = make(chan struct{})
				conn = admissionCarrier{Conn: conn, done: done, reset: true}
			}
			if name == "buffered" || name == "absent" {
				reader := bufio.NewReader(strings.NewReader("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"))
				if _, err := reader.Peek(1); err != nil {
					t.Fatal(err)
				}
				conn = wrapBufferedConn(conn, reader)
			}

			l := &listener{accepted: make(chan net.Conn, 1), admitting: make(chan struct{}, 1)}
			l.mitmManager = newMITMManager(l, false)
			l.admitting <- struct{}{}
			var binding []byte
			if name == "tenant" {
				binding = []byte{1}
			}
			l.admit(t.Context(), conn, hidingTenantTLS{}, binding)
			if len(l.accepted) == 0 {
				t.Fatal("stream not admitted")
			}

			e := &Exposure{accepted: l.accepted}
			accepted, err := e.Accept()
			if err != nil {
				t.Fatal(err)
			}
			got := accepted.(interface{ TransportDone() <-chan struct{} }).TransportDone()
			if got != done {
				t.Fatalf("TransportDone() = %v, want carrier channel %v", got, done)
			}
			if reset := accepted.(interface{ ProbeReset() bool }).ProbeReset(); reset != (name != "absent") {
				t.Fatalf("ProbeReset() = %v, want %v", reset, name != "absent")
			}
			if done != nil {
				close(done)
				select {
				case <-got:
				default:
					t.Fatal("carrier loss did not wake the accepted stream")
				}
			}
		})
	}
}

type admissionCarrier struct {
	net.Conn
	done  <-chan struct{}
	reset bool
}

func (c admissionCarrier) TransportDone() <-chan struct{} {
	return c.done
}

func (c admissionCarrier) ProbeReset() bool {
	return c.reset
}

type hidingTenantTLS struct {
	tenantTLSClient
}

func (hidingTenantTLS) TerminateConn(_ context.Context, conn net.Conn, _ []byte) (net.Conn, error) {
	return struct{ net.Conn }{conn}, nil
}

// heldTLS is tenant TLS material whose worker stops only after release.
type heldTLS struct {
	tenantTLSClient
	release <-chan struct{}
	err     error
}

func (h heldTLS) Close() error {
	<-h.release
	return h.err
}

func TestExposureClosePreservesListenerErrorAfterParentCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		e := &Exposure{cancel: cancel, done: ctx.Done(), relayListeners: make(map[string]*listener)}
		relay := &url.URL{Scheme: "https", Host: "relay.example"}
		want := errors.New("tenant TLS cleanup failed")
		l := &listener{
			api:      &apiClient{relayURL: relay},
			doneCh:   ctx.Done(),
			accepted: make(chan net.Conn),
			lease:    utils.NewSnapshot(listenerSnapshot{tenantTLS: heldTLS{release: ctx.Done(), err: want}}),
		}
		if !e.publishCreatedListener(relay.String(), l) {
			t.Fatal("listener was not published")
		}
		cancel()
		synctest.Wait() // Let the accept loop close the listener first.
		for range 2 {
			if err := e.Close(); !errors.Is(err, want) {
				t.Fatalf("Close() = %v, want %v", err, want)
			}
		}
	})
}

func TestCloseWaitsForAListenerClosingItself(t *testing.T) {
	for _, tc := range []struct {
		name string
		hold func(l *listener) (release func())
	}{
		{"tenant TLS still stopping", func(l *listener) func() {
			release := make(chan struct{})
			l.lease.Store(listenerSnapshot{tenantTLS: heldTLS{release: release}})
			return func() { close(release) }
		}},
		{"registration still stopping", func(l *listener) func() {
			l.metadataMu.Lock() // Registration reads the metadata first.
			return l.metadataMu.Unlock
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const relay = "https://relay.example"
			l, err := newListener(context.Background(), relay, listenerConfig{})
			if err != nil {
				t.Fatal(err)
			}
			release := sync.OnceFunc(tc.hold(l))
			defer release()
			go func() { _ = l.Close() }()
			<-l.doneCh

			ctx, cancel := context.WithCancel(context.Background())
			exposure := &Exposure{
				cancel: cancel, done: ctx.Done(), accepted: make(chan net.Conn, 1),
				relayListeners: make(map[string]*listener),
			}
			if !exposure.publishCreatedListener(relay, l) {
				t.Fatal("listener was not published")
			}
			for deadline := time.Now().Add(10 * time.Second); len(exposure.listenerRelayURLs()) != 0; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the closing listener was not removed")
				}
			}

			closed := make(chan struct{})
			go func() {
				_ = exposure.Close()
				close(closed)
			}()
			select {
			case <-closed:
				t.Fatal("Close returned while the listener was still stopping")
			case <-time.After(100 * time.Millisecond):
			}
			release()
			select {
			case <-closed:
			case <-time.After(10 * time.Second):
				t.Fatal("Close did not return after the listener stopped")
			}
		})
	}
}

func TestRelayApprovalReadsTheRefusalCode(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want RelayApproval
	}{
		{&types.APIRequestError{Code: types.APIErrorCodeLeaseRejected}, RelayApprovalPending},
		{fmt.Errorf("open: %w", &types.APIRequestError{Code: types.APIErrorCodeLeaseDenied}), RelayApprovalRefused},
		{&types.APIRequestError{Code: types.APIErrorCodeRateLimited}, ""},
		{&types.APIRequestError{Code: types.APIErrorCodeUnauthorized}, ""},
		{io.EOF, ""},
	} {
		if got := relayApprovalFromError(tc.err); got != tc.want {
			t.Fatalf("relayApprovalFromError(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func newRefusalListener(t *testing.T) (*listener, func() listenerStatus, func()) {
	t.Helper()
	relayURL, err := url.Parse("https://relay.example")
	if err != nil {
		t.Fatal(err)
	}
	l := &listener{
		api:           &apiClient{relayURL: relayURL},
		statusUpdates: make(chan listenerStatus, 8),
		lease: utils.NewSnapshot(listenerSnapshot{
			accessToken: "token",
			hostname:    "demo.relay.example",
			tcpAddr:     "demo.relay.example:40000",
		}),
	}
	update := func() listenerStatus {
		t.Helper()
		select {
		case status := <-l.statusUpdates:
			return status
		default:
			t.Fatal("no status update")
			return listenerStatus{}
		}
	}
	quiet := func() {
		t.Helper()
		select {
		case status := <-l.statusUpdates:
			t.Fatalf("unexpected status update: %+v", status)
		default:
		}
	}
	return l, update, quiet
}

func TestListenerReportsARefusalUntilAStreamOpens(t *testing.T) {
	fixture := newListenerRefusalFixture(t)
	checkListenerRefusalWaiting(t, fixture)
	checkListenerRefusalDenied(t, fixture)
	checkListenerRefusalReady(t, fixture)
	checkListenerRefusalReconnecting(t, fixture)
}

type listenerRefusalFixture struct {
	l       *listener
	update  func() listenerStatus
	quiet   func()
	pending *types.APIRequestError
	denied  *types.APIRequestError
}

func newListenerRefusalFixture(t *testing.T) *listenerRefusalFixture {
	t.Helper()
	l, update, quiet := newRefusalListener(t)
	return &listenerRefusalFixture{
		l:       l,
		update:  update,
		quiet:   quiet,
		pending: &types.APIRequestError{Code: types.APIErrorCodeLeaseRejected},
		denied:  &types.APIRequestError{Code: types.APIErrorCodeLeaseDenied},
	}
}

func checkListenerRefusalWaiting(t *testing.T, fixture *listenerRefusalFixture) {
	t.Helper()
	fixture.l.reportRefusal(fixture.pending)
	if got := fixture.update(); got.state != RelayConnecting || got.approval != RelayApprovalPending || got.publicURL != "" || got.tcpAddr != "" {
		t.Fatalf("waiting status = %+v", got)
	}
}

func checkListenerRefusalDenied(t *testing.T, fixture *listenerRefusalFixture) {
	t.Helper()
	fixture.l.reportRefusal(fixture.pending)
	fixture.quiet()
	fixture.l.reportRefusal(fixture.denied)
	if got := fixture.update(); got.approval != RelayApprovalRefused {
		t.Fatalf("denied status = %+v", got)
	}
}

func checkListenerRefusalReady(t *testing.T, fixture *listenerRefusalFixture) {
	t.Helper()
	fixture.l.reportStreamReady()
	if got := fixture.update(); got.state != RelayReady || got.approval != "" || got.publicURL == "" {
		t.Fatalf("ready status = %+v", got)
	}
	fixture.l.reportRefusal(fixture.pending)
	fixture.quiet()
}

func checkListenerRefusalReconnecting(t *testing.T, fixture *listenerRefusalFixture) {
	t.Helper()
	fixture.l.reportStreamClosed()
	if got := fixture.update(); got.state != RelayConnecting || got.approval != "" {
		t.Fatalf("reconnecting status = %+v", got)
	}
	fixture.l.reportRefusal(fixture.pending)
	if got := fixture.update(); got.approval != RelayApprovalPending {
		t.Fatalf("revoked status = %+v", got)
	}
	fixture.l.clearLease("")
	fixture.l.reportRefusal(fixture.pending)
	fixture.quiet()
}

// Sessions open and close on their own goroutines. The last report is what
// people see until something else changes, so it must count all of them.
func TestLastAvailabilityReportIsCurrent(t *testing.T) {
	for _, tc := range []struct {
		name  string
		open  int32
		other func(*listener)
		want  RelayState
	}{
		{"the last two sessions close", 2, (*listener).reportStreamClosed, RelayConnecting},
		{"one session closes while another opens", 1, (*listener).reportStreamReady, RelayReady},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, _, _ := newRefusalListener(t)
			for range 20000 {
				l.readySessions.Store(tc.open)
				var reports sync.WaitGroup
				reports.Go(l.reportStreamClosed)
				reports.Go(func() { tc.other(l) })
				reports.Wait()
				var last listenerStatus
				for len(l.statusUpdates) > 0 {
					last = <-l.statusUpdates
				}
				if last.state != tc.want {
					t.Fatalf("last report = %s, want %s", last.state, tc.want)
				}
			}
		})
	}
}

func TestRegisterDenialEndsTheListenerAsRefused(t *testing.T) {
	l, update, _ := newRefusalListener(t)
	l.lease = utils.NewSnapshot(listenerSnapshot{})
	denied := &types.APIRequestError{StatusCode: http.StatusForbidden, Code: types.APIErrorCodeLeaseDenied}
	if !l.closeForTerminalRelayError(denied) {
		t.Fatal("a register denial did not end the listener")
	}
	if got := update(); got.state != RelayFailed || got.failure != RelayFailureTerminal || got.approval != RelayApprovalRefused || !errors.Is(got.err, denied) {
		t.Fatalf("denied status = %+v", got)
	}
}

func TestApprovalKeepsARelayOutOfTheActiveSet(t *testing.T) {
	const relayURL = "https://relay.example"
	exposure := &Exposure{done: make(chan struct{}), updates: make(chan RelayStatus, 8)}
	exposure.applyRelayStatus(relayURL, listenerStatus{state: RelayReady, publicURL: "https://demo.relay.example", tcpAddr: "demo.relay.example:40000"}, nil)
	if got := exposure.ActiveRelays(); len(got) != 1 {
		t.Fatalf("ActiveRelays() = %v", got)
	}
	exposure.applyRelayStatus(relayURL, listenerStatus{state: RelayConnecting, approval: RelayApprovalPending}, nil)
	status := exposure.Relays()[0]
	if status.Approval != RelayApprovalPending || status.PublicURL != "" || status.TCPAddr != "" || status.Active() {
		t.Fatalf("waiting status = %+v", status)
	}
	if got := exposure.ActiveRelays(); len(got) != 0 {
		t.Fatalf("ActiveRelays() = %v while the relay refuses the lease", got)
	}
	exposure.applyRelayStatus(relayURL, listenerStatus{state: RelayConnecting, approval: RelayApprovalRefused}, nil)
	if status := exposure.Relays()[0]; status.Approval != RelayApprovalRefused {
		t.Fatalf("refused status = %+v", status)
	}
	exposure.applyRelayStatus(relayURL, listenerStatus{state: RelayReady, publicURL: "https://demo.relay.example"}, nil)
	if status := exposure.Relays()[0]; status.Approval != "" || status.State != RelayReady {
		t.Fatalf("approved status = %+v", status)
	}
}

func TestRelaySetChangeKeepsTheStatus(t *testing.T) {
	const waiting, ready = "https://waiting.example", "https://ready.example"
	exposure := &Exposure{done: make(chan struct{}), updates: make(chan RelayStatus, 8)}
	exposure.applyRelayStatus(waiting, listenerStatus{state: RelayConnecting, approval: RelayApprovalPending}, nil)
	exposure.applyRelayStatus(ready, listenerStatus{state: RelayReady, publicURL: "https://demo.ready.example", tcpAddr: "ready.example:40000"}, nil)
	before := exposure.Relays()

	exposure.syncRelayStatuses([]string{waiting, ready, "https://added.example"})

	statuses := make(map[string]RelayStatus)
	for _, status := range exposure.Relays() {
		statuses[status.RelayURL] = status
	}
	if len(statuses) != 3 {
		t.Fatalf("Relays() = %+v", statuses)
	}
	for _, status := range before {
		if got := statuses[status.RelayURL]; !relayStatusEqual(got, status) {
			t.Fatalf("status of %s = %+v; want %+v", status.RelayURL, got, status)
		}
	}
}

func TestExposureMetadataCopiesDoNotShareMutableState(t *testing.T) {
	fixture := newExposureMetadataFixture()
	checkExposureMetadataCopyIsolated(t, fixture)
	checkExposureMetadataPropagates(t, fixture)
	checkMetadataRejectsOversize(t, fixture)
}

type exposureMetadataFixture struct {
	exposure *Exposure
	ln       *listener
}

func newExposureMetadataFixture() *exposureMetadataFixture {
	ln := &listener{
		metadata: types.LeaseMetadata{Tags: []string{"initial"}},
	}
	exposure := &Exposure{
		metadata:       types.LeaseMetadata{Tags: []string{"initial"}},
		relayListeners: map[string]*listener{"https://relay.example": ln},
	}
	return &exposureMetadataFixture{exposure: exposure, ln: ln}
}

func checkExposureMetadataCopyIsolated(t *testing.T, fixture *exposureMetadataFixture) {
	t.Helper()
	metadata := fixture.exposure.metadata.Copy()
	metadata.Tags[0] = "mutated"
	if got := fixture.exposure.metadata.Tags[0]; got != "initial" {
		t.Fatalf("Metadata.Tags[0] = %q, want initial", got)
	}
}

func checkExposureMetadataPropagates(t *testing.T, fixture *exposureMetadataFixture) {
	t.Helper()
	if err := fixture.exposure.UpdateMetadata(types.LeaseMetadata{Tags: []string{"updated"}}); err != nil {
		t.Fatalf("UpdateMetadata() error = %v", err)
	}
	if got := fixture.ln.metadataSnapshot().Tags[0]; got != "updated" {
		t.Fatalf("listener Metadata.Tags[0] = %q, want updated", got)
	}
}

func checkMetadataRejectsOversize(t *testing.T, fixture *exposureMetadataFixture) {
	t.Helper()
	if err := fixture.exposure.UpdateMetadata(types.LeaseMetadata{Description: strings.Repeat("a", 4097)}); err == nil {
		t.Fatal("UpdateMetadata() accepted oversized metadata")
	}
	if fixture.exposure.metadata.Description != "" || fixture.exposure.metadata.Tags[0] != "updated" || fixture.ln.metadataSnapshot().Tags[0] != "updated" {
		t.Fatal("rejected metadata update changed exposure or listener metadata")
	}
}

func TestExposeRejectsUnnamedKeylessReplicas(t *testing.T) {
	baseIdentity, err := identity.Generate("")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", "  "} {
		t.Run(fmt.Sprintf("name=%q", name), func(t *testing.T) {
			id := baseIdentity
			id.Name = name
			exposure, err := Expose(t.Context(), id, []string{"https://127.0.0.1:1"}, WithReplicas())
			if exposure != nil {
				_ = exposure.Close()
				t.Fatal("unnamed Keyless replica unexpectedly started")
			}
			if !errors.Is(err, errReplicaServiceNameRequired) {
				t.Fatalf("Expose() = %v, want explicit service name requirement", err)
			}
		})
	}
}

func TestExposeRejectsInvalidLocalTLSOptions(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []Option
	}{
		{"certificate only", []Option{WithTLSCertificate("cert.pem", "")}},
		{"key only", []Option{WithTLSCertificate("", "key.pem")}},
		{"raw TCP", []Option{WithTLSCertificate("cert.pem", "key.pem"), WithTCP()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Expose(t.Context(), types.Identity{}, []string{"https://relay.example"}, tc.opts...)
			if err == nil || !strings.Contains(err.Error(), "TLS") {
				t.Fatalf("expected local TLS option error, got %v", err)
			}
		})
	}
}

func TestExposeRejectsInvalidAutomaticTLSOptions(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []Option
	}{
		{"missing state", []Option{WithAutomaticTLS("", false)}},
		{"blank state", []Option{WithAutomaticTLS(" ", true)}},
		{"manual files", []Option{WithAutomaticTLS("state", false), WithTLSCertificate("cert.pem", "key.pem")}},
		{"raw TCP", []Option{WithAutomaticTLS("state", true), WithTCP()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Expose(t.Context(), types.Identity{}, []string{"https://relay.example"}, tc.opts...)
			if err == nil || !strings.Contains(err.Error(), "TLS") {
				t.Fatalf("expected automatic TLS option error, got %v", err)
			}
		})
	}
}

func TestExposeRejectsInvalidCertificateFiles(t *testing.T) {
	clientIdentity, err := identity.Generate("local-tls")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	corrupt := filepath.Join(dir, "corrupt.pem")
	if err := os.WriteFile(corrupt, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{filepath.Join(dir, "missing.pem"), corrupt} {
		t.Run(filepath.Base(file), func(t *testing.T) {
			exposure, err := Expose(t.Context(), clientIdentity, []string{"https://127.0.0.1:1"}, WithTLSCertificate(file, file))
			if exposure != nil {
				_ = exposure.Close()
				t.Fatal("Expose started with invalid manual certificate files")
			}
			if !errors.Is(err, localtls.ErrLocalCertificate) {
				t.Fatalf("Expose() = %v, want local certificate error before relay registration", err)
			}
		})
	}
}

func TestTerminalRelayErrorsPreserveTransportRetries(t *testing.T) {
	for _, tc := range []struct {
		err      error
		terminal bool
	}{
		{fmt.Errorf("manual TLS: %w", localtls.ErrLocalCertificate), true},
		{&types.APIRequestError{StatusCode: http.StatusServiceUnavailable, Code: types.APIErrorCodeInternal}, false},
		{context.Canceled, false},
		{context.DeadlineExceeded, false},
		{io.EOF, false},
		{&net.OpError{Op: "dial", Net: "tcp", Err: io.EOF}, false},
	} {
		if got := isTerminalRelayError(tc.err); got != tc.terminal {
			t.Fatalf("isTerminalRelayError(%v) = %v, want %v", tc.err, got, tc.terminal)
		}
	}
}

func TestWaitReadyOnlyReturnsFailuresWhenAllRelaysAreTerminal(t *testing.T) {
	const badRelay, otherRelay = "https://bad.example", "https://other.example"
	exposure := &Exposure{done: make(chan struct{}), updates: make(chan RelayStatus, 1)}
	readyCtx, readyCancel := context.WithTimeout(t.Context(), time.Second)
	defer readyCancel()
	exposure.applyRelayStatus(badRelay, listenerStatus{state: RelayFailed, failure: RelayFailureTerminal, err: localtls.ErrLocalCertificate}, nil)
	if _, err := exposure.WaitReady(readyCtx); !errors.Is(err, localtls.ErrLocalCertificate) {
		t.Fatalf("terminal relay returned %v", err)
	}
	exposure.syncRelayStatuses([]string{badRelay, otherRelay})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := exposure.WaitReady(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("connecting relay was discarded: %v", err)
	}
	exposure.applyRelayStatus(otherRelay, listenerStatus{state: RelayReady, publicURL: "https://tenant.other.example"}, nil)
	ready, err := exposure.WaitReady(readyCtx)
	if err != nil || len(ready) != 1 || ready[0].RelayURL != otherRelay {
		t.Fatalf("healthy relay was discarded: %v, %v", ready, err)
	}
}

func TestExposeRejectsInvalidCertificateMonitoringOptions(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []Option
	}{
		{"missing state", []Option{WithCertificateMonitoring("", "", "")}},
		{"blank state", []Option{WithCertificateMonitoring(" ", "", "")}},
		{"invalid resolver", []Option{WithCertificateMonitoring("evidence", "", "dns.example:53")}},
		{"relay cache", []Option{WithCertificateMonitoring("evidence", "", ""), WithStaticRelayCache(".", time.Hour)}},
		{"raw TCP", []Option{WithCertificateMonitoring("evidence", "", ""), WithTCP()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Expose(t.Context(), types.Identity{}, []string{"https://relay.example"}, tc.opts...)
			if err == nil || errors.Is(err, errPortalSDKIdentityMustIncludeAddress) {
				t.Fatalf("expected certificate monitoring option error, got %v", err)
			}
		})
	}
}

func TestCanonicalWithdrawalUpdatesSnapshotsAndWaiters(t *testing.T) {
	const relay = "https://relay.example"
	const legacy = "https://legacy.relay.example"
	owner := &listener{lease: utils.NewSnapshot(listenerSnapshot{
		accessToken: "token", tenantTLS: &namespaceTLS{local: &localtls.Client{}},
	})}
	e := &Exposure{
		relayListeners: map[string]*listener{relay: owner},
		statuses:       map[string]RelayStatus{relay: {RelayURL: relay, State: RelayReady, PublicURL: "https://service.address.relay.example", AliasURL: legacy}},
		done:           make(chan struct{}),
		updates:        make(chan RelayStatus, 1),
		stateChanged:   make(chan struct{}),
	}
	changed := e.stateChanged
	e.applyRelayStatus(relay, listenerStatus{state: RelayReady, aliasURL: legacy}, owner)
	status := e.Relays()[0]
	if status.PublicURL != "" || status.State != RelayReady || status.AliasURL != legacy {
		t.Fatalf("unavailable canonical status: %+v", status)
	}
	ready, _, err := e.readyRelays(func(status RelayStatus) bool { return status.State == RelayReady && status.PublicURL != "" }, true)
	if err != nil || len(ready) != 0 {
		t.Fatalf("unavailable canonical marked ready: %+v, %v", ready, err)
	}
	select {
	case <-changed:
	default:
		t.Fatal("canonical withdrawal did not wake readiness waiters")
	}
	select {
	case update := <-e.Updates():
		if !relayStatusEqual(update, status) {
			t.Fatalf("update = %+v, snapshot = %+v", update, status)
		}
	default:
		t.Fatal("canonical withdrawal did not publish an update")
	}
	// A report constructed while material was usable may arrive after the
	// withdrawal. It must not restore a URL against unavailable local material.
	e.applyRelayStatus(relay, listenerStatus{
		state: RelayReady, aliasURL: legacy, publicURL: "https://service.address.relay.example",
	}, owner)
	if status := e.Relays()[0]; status.PublicURL != "" || status.AliasURL != legacy {
		t.Fatalf("late ready report restored the canonical: %+v", status)
	}
	ready, _, err = e.readyRelays(func(status RelayStatus) bool { return status.State == RelayReady && status.PublicURL != "" }, true)
	if err != nil || len(ready) != 0 {
		t.Fatalf("late ready report made canonical ready: %+v, %v", ready, err)
	}
	select {
	case update := <-e.Updates():
		if update.PublicURL != "" {
			t.Fatalf("late ready report advertised the canonical: %+v", update)
		}
	default:
	}
}

func TestOverlayReportedIPSuppressionAndStrictValidation(t *testing.T) {
	relayURL, err := url.Parse("https://relay.example")
	if err != nil {
		t.Fatal(err)
	}
	gatewayURL := "https://gateway.example"
	gatewayID, err := identity.ResolveSecp256k1Identity("")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	gatewayDesc, err := discovery.SignRelayDescriptor(types.RelayDescriptor{
		APIHTTPSAddr:    gatewayURL,
		IVNPDestination: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbba.b32.i2p",
		IssuedAt:        now,
		ExpiresAt:       now.Add(time.Hour),
	}, identity.NewLocalAuthority(gatewayID))
	if err != nil {
		t.Fatal(err)
	}

	// Overlay mode suppresses public IP self-reporting without any external lookup.
	overlayListener := &listener{overlay: true, api: &apiClient{relayURL: relayURL}}
	if ip := overlayListener.reportedIP(t.Context()); ip != "" {
		t.Fatalf("overlay listener reportedIP = %q, want empty", ip)
	}
	strictListener := &listener{overlay: true, overlayRequire: true, api: &apiClient{relayURL: relayURL}}
	if ip := strictListener.reportedIP(t.Context()); ip != "" {
		t.Fatalf("strict overlay listener reportedIP = %q, want empty", ip)
	}

	// Best-effort overlay accepts direct fallback.
	if err := overlayListener.validateReverseEndpointTransport(types.ReverseEndpoint{
		Overlay: false,
		URL:     "https://relay.example/sdk/connect",
	}); err != nil {
		t.Fatalf("best-effort overlay rejected direct fallback: %v", err)
	}

	// Strict overlay rejects direct fallback with a terminal relay error and accepts signed overlay gateway transport.
	directFallbackErr := strictListener.validateReverseEndpointTransport(types.ReverseEndpoint{
		Overlay: false,
		URL:     "https://relay.example/sdk/connect",
	})
	if !errors.Is(directFallbackErr, errOverlayRequiredButRelayServedDirect) {
		t.Fatalf("strict overlay direct error = %v, want %v", directFallbackErr, errOverlayRequiredButRelayServedDirect)
	}
	if !isTerminalRelayError(directFallbackErr) {
		t.Fatalf("errOverlayRequiredButRelayServedDirect must be terminal so discovery rotates away")
	}
	if err := validateExposeConfig(options{Overlay: true, UDPEnabled: true}, "linux"); err != nil {
		t.Fatalf("validateExposeConfig rejected best-effort overlay + UDPEnabled: %v", err)
	}
	if err := validateExposeConfig(options{OverlayRequire: true, UDPEnabled: true}, "linux"); err == nil {
		t.Fatal("validateExposeConfig accepted OverlayRequire + UDPEnabled")
	}
	if err := strictListener.validateReverseEndpointTransport(types.ReverseEndpoint{
		Overlay: true,
		URL:     gatewayURL + "/sdk/connect",
		Gateway: &gatewayDesc,
	}); err != nil {
		t.Fatalf("strict overlay rejected overlay transport: %v", err)
	}
}

func TestBrowserRuntimeConfigValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cfg     options
		wantErr error
	}{
		{"https", options{}, nil},
		{"https replica", options{Replica: true}, nil},
		{"raw tcp", options{TCPEnabled: true}, nil},
		{"udp unsupported", options{UDPEnabled: true}, errPortalSDKUnsupportedBrowserTransport},
		{"overlay unsupported", options{Overlay: true}, errPortalSDKUnsupportedBrowserTransport},
		{"strict overlay unsupported", options{OverlayRequire: true}, errPortalSDKUnsupportedBrowserTransport},
		{"mitm probe unsupported", options{BanMITM: true}, errPortalSDKUnsupportedBrowserTransport},
		{"local tls unsupported", options{AutomaticTLS: true, TLSStateDir: "certs"}, errLocalTLSModeUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateExposeConfig(tc.cfg, "js")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("validateExposeConfig(%+v, \"js\") = %v, want %v", tc.cfg, err, tc.wantErr)
			}
		})
	}
}
