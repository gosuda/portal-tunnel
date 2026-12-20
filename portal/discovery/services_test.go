package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/internal/directstatement"
	"github.com/gosuda/portal-tunnel/v2/portal/namespace"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

const serviceTestAddress = "0x1111111111111111111111111111111111111111"

func TestServiceLookupRejectsOverloadWithoutWaiting(t *testing.T) {
	lookup := NewServiceLookup(nil)
	for range serviceLookupLimit {
		lookup.lookups <- struct{}{}
	}
	if _, err := lookup.Lookup(t.Context(), "https://local.example", nil, serviceTestAddress, nil); !errors.Is(err, errServiceLookupBusy) {
		t.Fatalf("overloaded lookup error = %v", err)
	}
	for range serviceLookupLimit {
		<-lookup.lookups
	}
	// Completed lookups must return admission capacity to later visitors.
	for range serviceLookupLimit + 1 {
		if _, err := lookup.Lookup(t.Context(), "https://local.example", nil, serviceTestAddress, nil); err != nil {
			t.Fatal(err)
		}
	}
}

// INV: comment reads and directory lookups have separate admission, so a
// saturated comment budget never refuses directory browsing (and vice versa).
func TestCommentReadsDoNotConsumeDirectoryAdmission(t *testing.T) {
	const self = "https://local.example"
	lookup := NewServiceLookup(nil)
	for range commentLookupLimit {
		lookup.commentLookups <- struct{}{}
	}
	if _, err := lookup.Comments(t.Context(), self, serviceTestAddress, "blog"); !errors.Is(err, errServiceLookupBusy) {
		t.Fatalf("overloaded comment read error = %v", err)
	}
	if _, err := lookup.Lookup(t.Context(), self, nil, "", nil); err != nil {
		t.Fatalf("comment pressure refused directory lookup: %v", err)
	}
	for range commentLookupLimit {
		<-lookup.commentLookups
	}
	for range serviceLookupLimit {
		lookup.lookups <- struct{}{}
	}
	if _, err := lookup.Comments(t.Context(), self, serviceTestAddress, "blog"); err != nil {
		t.Fatalf("directory pressure refused comment read: %v", err)
	}
}

func TestServiceLookupBoundsObservationsAndResults(t *testing.T) {
	now := time.Now().UTC()
	set := NewRelaySet(nil)
	lookup := NewServiceLookup(set)
	for i := range serviceRelayLimit + 3 {
		relay := fmt.Sprintf("https://relay-%02d.example", i)
		set.relays[relay] = relayState{Descriptor: types.RelayDescriptor{APIHTTPSAddr: relay, ExpiresAt: now.Add(time.Minute)}, Trust: relayVerified, LastSeenAt: now}
		lookup.cache[relay] = serviceObservation{at: now, until: now.Add(serviceCacheTTL)}
	}
	var local []types.Lease
	for i := range serviceResultLimit + 1 {
		name := fmt.Sprintf("service-%03d", i)
		local = append(local, types.Lease{Name: name, Address: serviceTestAddress, Hostname: name + ".local.example", ExpiresAt: now.Add(time.Minute)})
	}
	result, err := lookup.Lookup(t.Context(), "https://local.example", local, serviceTestAddress, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Partial || result.RelaysChecked != serviceRelayLimit+4 || result.RelaysSkipped != 0 || len(result.Services) != serviceResultLimit {
		t.Fatalf("lookup did not report its bounds: %+v", result)
	}
}

// Real HTTPS exercises directory fetching at its owner. Only the fixture's
// destination/trust is substituted; production public-IP policy has separate
// tests in public_relay_test.go. No production injection seam is introduced.
func serviceLookupHTTPSFixture(t *testing.T, handler http.Handler) *ServiceLookup {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	transport.TLSClientConfig.ServerName = server.Certificate().DNSNames[0]
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)
	lookup := NewServiceLookup(NewRelaySet(nil))
	lookup.client = &http.Client{Transport: transport, CheckRedirect: rejectDiscoveryRedirect}
	return lookup
}

func serveLookupDirectory(w http.ResponseWriter, r *http.Request) {
	utils.WriteAPIData(w, http.StatusOK, types.PublicStateResponse{Leases: []types.Lease{{
		Name: "blog", Address: serviceTestAddress, Hostname: "blog." + r.Host,
		ExpiresAt: time.Now().Add(time.Minute), Ready: 1,
	}}})
}

func TestServiceLookupColdCacheObservesEightHealthyRelays(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), serviceLookupTimeout)
	defer cancel()
	gate, release := context.WithCancel(ctx)
	defer release()
	entered := make(chan struct{}, serviceRelayLimit)
	var calls, active, peak atomic.Int32
	lookup := serviceLookupHTTPSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		current := active.Add(1)
		defer active.Add(-1)
		for previous := peak.Load(); current > previous; previous = peak.Load() {
			if peak.CompareAndSwap(previous, current) {
				break
			}
		}
		entered <- struct{}{}
		select {
		case <-gate.Done():
			serveLookupDirectory(w, r)
		case <-r.Context().Done():
		}
	}))
	now := time.Now().UTC()
	for i := range serviceRelayLimit {
		relay := fmt.Sprintf("https://relay-%02d.example", i)
		lookup.relays.relays[relay] = relayState{Descriptor: types.RelayDescriptor{APIHTTPSAddr: relay, ExpiresAt: now.Add(time.Minute)}, Trust: relayVerified, LastSeenAt: now}
	}
	result := make(chan types.ServiceDiscoveryResponse, 1)
	go func() {
		response, err := lookup.Lookup(ctx, "https://local.example", nil, serviceTestAddress, nil)
		if err != nil {
			t.Error(err)
		}
		result <- response
	}()
	for range serviceConcurrency {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("first wave did not reach the directories")
		}
	}
	release()
	select {
	case response := <-result:
		if response.Partial || response.RelaysChecked != 9 || len(response.Services) != 1 || len(response.Services[0].Locations) != 8 {
			t.Fatalf("healthy cold-cache relays were omitted: %+v", response)
		}
	case <-ctx.Done():
		t.Fatal("cold lookup did not finish")
	}
	if calls.Load() != 8 || peak.Load() > serviceConcurrency {
		t.Fatalf("directory requests=%d concurrent=%d", calls.Load(), peak.Load())
	}
}

func TestServiceLookupRotatesAndRetainsObservedLocations(t *testing.T) {
	lookup := serviceLookupHTTPSFixture(t, http.HandlerFunc(serveLookupDirectory))
	now := time.Now().UTC()
	for i := range serviceRelayLimit + 3 {
		relay := fmt.Sprintf("https://relay-%02d.example", i)
		lookup.relays.relays[relay] = relayState{Descriptor: types.RelayDescriptor{APIHTTPSAddr: relay, ExpiresAt: now.Add(time.Minute)}, Trust: relayVerified, LastSeenAt: now}
	}
	first, err := lookup.Lookup(t.Context(), "https://local.example", nil, serviceTestAddress, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Partial || first.RelaysChecked != 9 || first.RelaysSkipped != 3 {
		t.Fatalf("first refresh window: %+v", first)
	}
	second, err := lookup.Lookup(t.Context(), "https://local.example", nil, serviceTestAddress, nil)
	if err != nil {
		t.Fatal(err)
	}
	if second.Partial || second.RelaysChecked != 12 || second.RelaysSkipped != 0 || len(second.Services) != 1 || len(second.Services[0].Locations) != 11 {
		t.Fatalf("later relays or prior cached locations were lost: %+v", second)
	}
}

func TestServiceLookupWaitsForSameRelayInFlight(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), serviceLookupTimeout)
	defer cancel()
	gate, release := context.WithCancel(ctx)
	defer release()
	entered := make(chan struct{}, 2)
	var calls atomic.Int32
	lookup := serviceLookupHTTPSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		entered <- struct{}{}
		select {
		case <-gate.Done():
			serveLookupDirectory(w, r)
		case <-r.Context().Done():
		}
	}))
	first, second := make(chan serviceObservation, 1), make(chan serviceObservation, 1)
	go func() { first <- lookup.observe(ctx, "https://relay.example", lookup.slots) }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("directory request did not start")
	}
	go func() { second <- lookup.observe(ctx, "https://relay.example", lookup.slots) }()
	select {
	case <-second:
		t.Fatal("pending directory lookup was returned as a completed result")
	case <-time.After(100 * time.Millisecond):
	}
	release()
	for _, result := range []chan serviceObservation{first, second} {
		select {
		case observation := <-result:
			if observation.failed || len(observation.leases) != 1 {
				t.Fatalf("shared observation=%+v", observation)
			}
		case <-ctx.Done():
			t.Fatal("shared lookup did not finish")
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("same relay fetched %d times", calls.Load())
	}
}

func TestServiceLookupCanceledLeaderDoesNotNegativeCacheRelay(t *testing.T) {
	var calls atomic.Int32
	entered := make(chan struct{}, 1)
	lookup := serviceLookupHTTPSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			entered <- struct{}{}
			<-r.Context().Done()
			return
		}
		serveLookupDirectory(w, r)
	}))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan serviceObservation, 1)
	go func() { result <- lookup.observe(ctx, "https://relay.example", lookup.slots) }()
	select {
	case <-entered:
	case <-time.After(serviceRelayTimeout):
		t.Fatal("directory request did not start")
	}
	cancel()
	if observation := <-result; !observation.failed {
		t.Fatal("canceled lookup unexpectedly succeeded")
	}
	if observation := lookup.observe(t.Context(), "https://relay.example", lookup.slots); observation.failed || len(observation.leases) != 1 {
		t.Fatalf("caller cancellation poisoned the next lookup: %+v", observation)
	}
}

func TestServiceLookupSlotWaitHonorsCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lookup := NewServiceLookup(nil)
		for range serviceConcurrency {
			lookup.slots <- struct{}{}
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan serviceObservation, 1)
		go func() { result <- lookup.observe(ctx, "https://relay.example", lookup.slots) }()
		synctest.Wait()
		select {
		case <-result:
			t.Fatal("full slots failed instead of waiting")
		default:
		}
		cancel()
		synctest.Wait()
		if observation := <-result; !observation.failed {
			t.Fatal("canceled queue wait succeeded")
		}
	})
}

func TestServiceLookupGroupsIdentityAndRelayLocations(t *testing.T) {
	now := time.Now().UTC()
	set := NewRelaySet(nil)
	lookup := NewServiceLookup(set)
	self := "https://local.example:444"
	remote := "https://remote.example:445"
	set.relays[remote] = relayState{Descriptor: types.RelayDescriptor{APIHTTPSAddr: remote, ExpiresAt: now.Add(time.Minute)}, Trust: relayVerified, LastSeenAt: now}
	first := types.Lease{Name: "blog", Address: serviceTestAddress, Hostname: "blog.local.example", Ready: 1, ExpiresAt: now.Add(time.Minute)}
	otherOwner := first
	otherOwner.Address = "0x2222222222222222222222222222222222222222"
	otherOwner.Hostname = "blog.remote.example"
	remoteBlog := first
	remoteBlog.Hostname = "blog.remote.example"
	var err error
	remoteBlog.CanonicalHostname, err = namespace.LocalTLSHostname(remoteBlog.Name, remoteBlog.Address, "remote.example")
	if err != nil {
		t.Fatal(err)
	}
	// The other owner may repeat the alias claim, but cannot borrow the first
	// identity's tally by claiming its canonical hostname.
	otherOwner.CanonicalHostname = remoteBlog.CanonicalHostname
	unnamed := types.Lease{
		Address: serviceTestAddress, Ready: 1, ExpiresAt: first.ExpiresAt,
		CanonicalHostname: strings.TrimPrefix(serviceTestAddress, "0x") + ".remote.example",
	}
	legacyBlog := unnamed
	legacyBlog.Name, legacyBlog.CanonicalHostname = "Blog", "blog-"+unnamed.CanonicalHostname
	hidden := remoteBlog
	hidden.Name, hidden.Hostname, hidden.Metadata.Hide = "secret", "secret.remote.example", true
	api := unnamed
	api.Name, api.CanonicalHostname = "api", "api-"+unnamed.CanonicalHostname
	spoofed := remoteBlog
	spoofed.Name, spoofed.Hostname = "spoofed", "spoofed.evil.example"
	expired := remoteBlog
	expired.Name, expired.Hostname, expired.ExpiresAt = "expired", "expired.remote.example", now.Add(-time.Second)
	lookup.cache[remote] = serviceObservation{
		leases:     []types.Lease{legacyBlog, remoteBlog, otherOwner, api, unnamed, hidden, spoofed, expired},
		reputation: parseObservedReputation(fmt.Appendf(nil, `[{"hostname":%q,"up":4,"down":1,"total":5}]`, remoteBlog.CanonicalHostname)),
		at:         now, until: now.Add(serviceCacheTTL),
	}
	result, err := lookup.Lookup(t.Context(), self, []types.Lease{first}, serviceTestAddress, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.Partial || result.RelaysChecked != 2 || len(result.Services) != 3 {
		t.Fatalf("unexpected lookup: %+v", result)
	}
	if result.Services[0].Name != "" || result.Services[1].Name != "api" || result.Services[2].Name != "blog" {
		t.Fatalf("identity grouping lost services or duplicated locations: %+v", result.Services)
	}
	for _, service := range result.Services[:2] {
		if service.Address != serviceTestAddress || len(service.Locations) != 1 {
			t.Fatalf("legacy service identity or location missing: %+v", service)
		}
		location := service.Locations[0]
		if location.RelayURL != remote || location.CurrentRelay || !location.ReportedReady || location.URL != "" || location.AliasURL != "" || location.CanonicalURL != "" {
			t.Fatalf("expected a remote observation without HTTP links: %+v", location)
		}
	}
	blog := result.Services[2]
	if len(blog.Locations) != 2 || blog.Locations[0].URL != "https://blog.local.example:444/" || !blog.Locations[0].CurrentRelay || blog.Locations[1].URL != "https://blog.remote.example:445/" {
		t.Fatalf("relay URLs lost their independent origins: %+v", blog.Locations)
	}
	for _, service := range result.Services {
		for _, location := range service.Locations {
			if location.Verification != "relay-reported" || location.ObservedAt.IsZero() || location.ExpiresAt.After(location.ObservedAt.Add(serviceCacheTTL)) {
				t.Fatalf("observation promoted to verified or unbounded: %+v", location)
			}
		}
	}
	network, err := lookup.Lookup(t.Context(), self, []types.Lease{first}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if network.Partial || len(network.Services) != 4 {
		t.Fatalf("unfiltered lookup omitted remote owners or exposed invalid entries: %+v", network)
	}
	if network.Services[0].Name != "" || network.Services[1].Name != "api" || network.Services[1].Locations[0].CurrentRelay ||
		network.Services[2].Name != "blog" || network.Services[2].Address != serviceTestAddress || len(network.Services[2].Locations) != 2 ||
		network.Services[3].Name != "blog" || network.Services[3].Address != otherOwner.Address || len(network.Services[3].Locations) != 1 {
		t.Fatalf("network directory lost remote-only services or merged distinct owners: %+v", network.Services)
	}
	localTally := network.Services[2].Locations[0].Reputation
	remoteTally := network.Services[2].Locations[1].Reputation
	otherOwnerTally := network.Services[3].Locations[0].Reputation
	if localTally != nil || remoteTally == nil || remoteTally.Up != 4 || remoteTally.Down != 1 || otherOwnerTally != nil {
		t.Fatalf("reputation was lost or attributed to the wrong source/identity: %+v", network.Services)
	}

	name := "blog"
	filtered, err := lookup.Lookup(t.Context(), self, []types.Lease{first}, serviceTestAddress, &name)
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered.Services) != 1 || filtered.Services[0].Name != name || len(filtered.Services[0].Locations) != 2 {
		t.Fatalf("name lookup differs from address lookup: %+v", filtered)
	}
}

func TestServiceLookupExcludesIneligibleCachedRelays(t *testing.T) {
	for _, condition := range []string{"banned", "suppressed", "dead", "expired", "unverified", "private"} {
		t.Run(condition, func(t *testing.T) {
			now := time.Now().UTC()
			relay := "https://remote.example"
			state := relayState{Descriptor: types.RelayDescriptor{APIHTTPSAddr: relay, ExpiresAt: now.Add(time.Minute)}, Trust: relayVerified, LastSeenAt: now}
			switch condition {
			case "banned":
				state.Banned = true
			case "suppressed":
				state.suppressActiveUntil = now.Add(time.Minute)
			case "dead":
				state.Dead = true
			case "expired":
				state.Descriptor.ExpiresAt = now.Add(-time.Second)
			case "unverified":
				state.Trust = relayCandidate
			case "private":
				relay = "https://127.0.0.1"
				state.Descriptor.APIHTTPSAddr = relay
			}
			set := NewRelaySet(nil)
			set.relays[relay] = state
			lookup := NewServiceLookup(set)
			lookup.cache[relay] = serviceObservation{leases: []types.Lease{{Name: "blog", Address: serviceTestAddress, Hostname: "blog.remote.example", ExpiresAt: now.Add(time.Minute)}}, at: now, until: now.Add(time.Minute)}
			result, err := lookup.Lookup(t.Context(), "https://local.example", nil, serviceTestAddress, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Services) != 0 || result.RelaysChecked != 1 {
				t.Fatalf("ineligible cache entry exposed: %+v", result)
			}
		})
	}
}

func TestServiceLookupDoesNotServeStaleDataOnFailure(t *testing.T) {
	for _, negative := range []bool{false, true} {
		t.Run(map[bool]string{false: "expired", true: "negative"}[negative], func(t *testing.T) {
			now := time.Now().UTC()
			remote := "https://remote.example"
			set := NewRelaySet(nil)
			set.relays[remote] = relayState{Descriptor: types.RelayDescriptor{APIHTTPSAddr: remote, ExpiresAt: now.Add(time.Minute)}, Trust: relayVerified, LastSeenAt: now}
			lookup := NewServiceLookup(set)
			until := now.Add(-time.Second)
			if negative {
				until = now.Add(serviceNegativeTTL)
			}
			lookup.cache[remote] = serviceObservation{leases: []types.Lease{{Name: "stale", Address: serviceTestAddress, Hostname: "stale.remote.example", ExpiresAt: now.Add(time.Minute)}}, at: now.Add(-time.Minute), until: until, failed: negative}
			ctx, cancel := context.WithCancel(t.Context())
			cancel() // An expired observation cannot be refreshed; no network is needed.
			local := types.Lease{Name: "blog", Address: serviceTestAddress, Hostname: "blog.local.example", ExpiresAt: now.Add(time.Minute)}
			result, err := lookup.Lookup(ctx, "https://local.example", []types.Lease{local}, serviceTestAddress, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !result.Partial || result.RelaysSkipped != 1 || len(result.Services) != 1 || result.Services[0].Name != "blog" {
				t.Fatalf("remote failure damaged local directory or revived stale data: %+v", result)
			}
		})
	}
}

func TestServiceLocationValidatesNamespaceAndDoesNotPromoteLegacyURLs(t *testing.T) {
	now := time.Now().UTC()
	id := types.Identity{Name: "blog", Address: serviceTestAddress}
	legacyCanonical := "blog-" + strings.TrimPrefix(id.Address, "0x") + ".relay.example"
	canonical, err := namespace.LocalTLSHostname(id.Name, id.Address, "relay.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name  string
		lease types.Lease
		valid bool
		want  string
	}{
		{"legacy alias", types.Lease{Hostname: "blog.relay.example", CanonicalHostname: legacyCanonical}, true, "https://blog.relay.example:444/"},
		{"legacy canonical only", types.Lease{CanonicalHostname: legacyCanonical, CanonicalReady: true}, true, ""},
		{"legacy canonical claimed as alias", types.Lease{Hostname: legacyCanonical}, false, ""},
		{"no advertised hostname", types.Lease{}, true, ""},
		{"canonical", types.Lease{Namespace: types.LocalTLSNamespaceV1, CanonicalHostname: canonical, CanonicalReady: true}, true, "https://" + canonical + ":444/"},
		{"pending canonical", types.Lease{Namespace: types.LocalTLSNamespaceV1, CanonicalHostname: canonical}, true, ""},
		{"spoofed alias", types.Lease{Hostname: "blog.evil.example"}, false, ""},
		{"spoofed canonical", types.Lease{Namespace: types.LocalTLSNamespaceV1, CanonicalHostname: "blog." + strings.Repeat("2", 40) + ".relay.example", CanonicalReady: true}, false, ""},
		{"port in alias", types.Lease{Hostname: "blog.relay.example:443"}, false, ""},
		{"unknown namespace", types.Lease{Namespace: "unknown", Hostname: "blog.relay.example"}, false, ""},
		{"transport endpoints", types.Lease{TCPAddr: "relay.example:40000", UDPAddr: "relay.example:40001"}, true, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			location, valid := serviceLocation("https://relay.example:444", test.lease, id, now, now.Add(serviceCacheTTL))
			if valid != test.valid || location.URL != test.want || location.TCPAddr != test.lease.TCPAddr || location.UDPAddr != test.lease.UDPAddr {
				t.Fatalf("location=%+v valid=%v", location, valid)
			}
		})
	}
}

func TestObservedReputationKeepsUnknownDistinctFromZero(t *testing.T) {
	tallies := parseObservedReputation([]byte(`[
		{"hostname":"zero.example","up":0,"down":0,"total":0},
		{"hostname":"missing.example","up":1,"total":1},
		{"hostname":"negative.example","up":-1,"down":2,"total":1},
		{"hostname":"incorrect.example","up":1,"down":1,"total":100},
		{"hostname":"overflow.example","up":4294967295,"down":2,"total":1},
		{"hostname":"duplicate.example","up":3,"down":1,"total":4},
		{"hostname":"DUPLICATE.example","up":1,"down":0,"total":1},
		{"hostname":"good.example","up":2,"down":1,"total":3}
	]`))
	if zero, good := tallies["zero.example"], tallies["good.example"]; zero == nil || zero.Up != 0 || zero.Down != 0 || good == nil || good.Up != 2 {
		t.Fatalf("valid reports were lost: %+v", tallies)
	}
	for _, name := range []string{"missing", "negative", "incorrect", "overflow", "duplicate"} {
		if tallies[name+".example"] != nil {
			t.Fatalf("invalid or ambiguous %s report was treated as observed", name)
		}
	}
	if unknown := parseObservedReputation([]byte(`{}`)); unknown != nil {
		t.Fatalf("malformed optional reputation must be unknown: %+v", unknown)
	}
}

func TestServiceLocationDropsTransportAddrsOffReportingRelay(t *testing.T) {
	id := types.Identity{Name: "blog", Address: "0x" + strings.Repeat("1", 40)}
	now := time.Now().UTC()
	for _, test := range []struct {
		name, addr, want string
	}{
		{"relay host", "relay.example:40000", "relay.example:40000"},
		{"relay host case", "RELAY.example:40000", "RELAY.example:40000"},
		{"other host", "evil.example:22", ""},
		{"relay subdomain", "x.relay.example:40000", ""},
		{"ip literal", "203.0.113.7:40000", ""},
		{"missing port", "relay.example", ""},
		{"zero port", "relay.example:0", ""},
		{"port out of range", "relay.example:65536", ""},
		{"named port", "relay.example:ssh", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			location, valid := serviceLocation("https://relay.example:444", types.Lease{TCPAddr: test.addr, UDPAddr: test.addr}, id, now, now.Add(serviceCacheTTL))
			if !valid || location.TCPAddr != test.want || location.UDPAddr != test.want {
				t.Fatalf("location=%+v valid=%v, want tcp/udp %q", location, valid, test.want)
			}
		})
	}
}

func TestServiceLookupVerifiesDirectStatementAndPrefersNewest(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	appID, err := identity.Generate("blog")
	if err != nil {
		t.Fatal(err)
	}
	attackerID, err := identity.Generate("blog")
	if err != nil {
		t.Fatal(err)
	}
	const (
		destEvil = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p"
		destOld  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbba.b32.i2p"
		destNew  = "ccccccccccccccccccccccccccccccccccccccccccccccccccca.b32.i2p"
	)
	sign := func(id types.Identity, dest string, issuedAt time.Time) string {
		t.Helper()
		stmt, err := directstatement.Sign(directstatement.Statement{
			Version:         directstatement.Version,
			Address:         id.Address,
			Name:            id.Name,
			IVNPDestination: dest,
			StreamPort:      types.DirectConnectStreamPort,
			IssuedAt:        issuedAt,
			ExpiresAt:       now.Add(time.Hour),
		}, identity.NewLocalAuthority(id))
		if err != nil {
			t.Fatal(err)
		}
		tok, err := directstatement.Encode(stmt)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	forgedToken := sign(attackerID, destEvil, now.Add(-time.Second))
	olderToken := sign(appID, destOld, now.Add(-10*time.Minute))
	newerToken := sign(appID, destNew, now.Add(-time.Minute))

	set := NewRelaySet(nil)
	lookup := NewServiceLookup(set)
	relays := []string{"https://a-evil.example", "https://b-old.example", "https://c-new.example"}
	tokens := []string{forgedToken, olderToken, newerToken}
	for i, relay := range relays {
		set.relays[relay] = relayState{
			Descriptor: types.RelayDescriptor{APIHTTPSAddr: relay, ExpiresAt: now.Add(time.Minute)},
			Trust:      relayVerified,
			LastSeenAt: now,
		}
		host := strings.TrimPrefix(relay, "https://")
		lookup.cache[relay] = serviceObservation{
			leases: []types.Lease{{
				Name:      appID.Name,
				Address:   appID.Address,
				Hostname:  "blog." + host,
				Ready:     1,
				ExpiresAt: now.Add(time.Minute),
				Metadata:  types.LeaseMetadata{DirectStatement: tokens[i]},
			}},
			at:    now,
			until: now.Add(serviceCacheTTL),
		}
	}

	result, err := lookup.Lookup(t.Context(), "https://local.example", nil, appID.Address, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Services) != 1 {
		t.Fatalf("expected 1 merged service, got %+v", result.Services)
	}
	if got := result.Services[0].Metadata.DirectStatement; got != newerToken {
		t.Fatalf("DirectStatement = %q, want newest verified token (forged token must not poison or shadow)", got)
	}
}
