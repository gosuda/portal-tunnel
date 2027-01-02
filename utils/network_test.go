package utils

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestUDPReadBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		err := errors.New("packet read failed")
		for n := 1; ; n++ {
			if !RetryUDPRead(err, n, t.Context().Done()) {
				break
			}
			if time.Since(start) > time.Second {
				t.Fatal("persistent errors kept the reader alive")
			}
		}
		if time.Since(start) == 0 {
			t.Fatal("no delay before retrying a packet error")
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if RetryUDPRead(err, 1, ctx.Done()) {
			t.Fatal("retried a canceled read")
		}
	})
}

func TestSourcePrefix(t *testing.T) {
	for _, test := range []struct{ source, prefix string }{
		{"192.0.2.1", "192.0.2.1/32"},
		{"::ffff:192.0.2.1", "192.0.2.1/32"},
		{"2001:db8:1::1", "2001:db8:1::/64"},
		{"2001:db8:1::ffff", "2001:db8:1::/64"},
		{"fe80::1%eth0", "fe80::/64"},
	} {
		if got := SourcePrefix(netip.MustParseAddr(test.source)); got != netip.MustParsePrefix(test.prefix) {
			t.Errorf("SourcePrefix(%q) = %v, want %s", test.source, got, test.prefix)
		}
	}
	if SourcePrefix(netip.Addr{}).IsValid() {
		t.Fatal("unknown source became a valid network")
	}
}

var errServiceUnavailable = errors.New("service unavailable")

func TestSanitizeReportedIP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "empty", raw: "", want: ""},
		{name: "whitespace", raw: "   ", want: ""},
		{name: "ipv4", raw: " 203.0.113.10 ", want: "203.0.113.10"},
		{name: "ipv6", raw: " 2001:db8::1 ", want: "2001:db8::1"},
		{name: "canonical ipv6", raw: "2001:0DB8::0001", want: "2001:db8::1"},
		{name: "mapped ipv4", raw: "::ffff:203.0.113.10", want: "203.0.113.10"},
		{name: "scoped ipv6", raw: "fe80::1%eth0", want: ""},
		{name: "invalid", raw: "not-an-ip", want: ""},
		{name: "host port", raw: "203.0.113.10:443", want: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := SanitizeReportedIP(tc.raw); got != tc.want {
				t.Fatalf("SanitizeReportedIP(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestResolvePublicIPs(t *testing.T) {
	unavailable := [2]error{errors.New("ipv4 unavailable"), errors.New("ipv6 unavailable")}
	for _, tc := range []struct {
		name string
		ipv4 string
		ipv6 string
		want []string
	}{
		{name: "dual stack", ipv4: "203.0.113.10", ipv6: "2001:0DB8::0010", want: []string{"203.0.113.10", "2001:db8::10"}},
		{name: "ipv4 only", ipv4: "203.0.113.10", want: []string{"203.0.113.10"}},
		{name: "ipv6 only", ipv6: "2001:db8::10", want: []string{"2001:db8::10"}},
		{name: "neither family"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := DefaultHTTPClient
			DefaultHTTPClient = &http.Client{Transport: fakePublicIPTransport(tc.ipv4, tc.ipv6, unavailable)}
			t.Cleanup(func() { DefaultHTTPClient = original })

			got, err := ResolvePublicIPs(context.Background())
			checkPublicIPsResult(t, got, tc.want, err, unavailable)
		})
	}
}

func fakePublicIPTransport(ipv4, ipv6 string, unavailable [2]error) publicIPTransport {
	return publicIPTransport(func(req *http.Request) (*http.Response, error) {
		body, failed := ipv4, unavailable[0]
		if slices.Contains(publicIPv6Endpoints, req.URL.String()) {
			body, failed = ipv6, unavailable[1]
		}
		if body == "" {
			return nil, failed
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
}

func checkPublicIPsResult(t *testing.T, got, want []string, err error, unavailable [2]error) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("ResolvePublicIPs() = %v, want %v", got, want)
	}
	if len(want) == 0 {
		if !errors.Is(err, unavailable[0]) || !errors.Is(err, unavailable[1]) {
			t.Fatalf("ResolvePublicIPs() error = %v, want both family failures", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("ResolvePublicIPs() error = %v", err)
	}
}

func TestResolvePublicIPsFamiliesProgressIndependently(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	ipv6Started := make(chan struct{})
	original := DefaultHTTPClient
	DefaultHTTPClient = &http.Client{Transport: publicIPTransport(func(req *http.Request) (*http.Response, error) {
		body := "203.0.113.10"
		if slices.Contains(publicIPv6Endpoints, req.URL.String()) {
			close(ipv6Started)
			body = "2001:db8::10"
		} else {
			select {
			case <-ipv6Started:
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	t.Cleanup(func() { DefaultHTTPClient = original })

	got, err := ResolvePublicIPs(ctx)
	if err != nil || !slices.Equal(got, []string{"203.0.113.10", "2001:db8::10"}) {
		t.Fatalf("ResolvePublicIPs() = %v, %v, want both families", got, err)
	}
}

func TestResolvePublicIPsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ipv4Responded := make(chan struct{})
	original := DefaultHTTPClient
	DefaultHTTPClient = &http.Client{Transport: publicIPTransport(func(req *http.Request) (*http.Response, error) {
		if slices.Contains(publicIPv6Endpoints, req.URL.String()) {
			<-ipv4Responded
			cancel()
			return nil, req.Context().Err()
		}
		close(ipv4Responded)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("203.0.113.10"))}, nil
	})}
	t.Cleanup(func() { DefaultHTTPClient = original })

	got, err := ResolvePublicIPs(ctx)
	if got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("ResolvePublicIPs() = %v, %v, want cancellation without partial results", got, err)
	}
}

func TestResolvePublicIPResponseValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		family int
		want   string
	}{
		{name: "ipv6", body: " 2001:0DB8::0001\n", family: 6, want: "2001:db8::1"},
		{name: "mapped ipv4", body: "::ffff:203.0.113.10", family: 4, want: "203.0.113.10"},
		{name: "ipv4 on ipv6 service", body: "203.0.113.10", family: 6},
		{name: "ipv6 on ipv4 service", body: "2001:db8::1", family: 4},
		{name: "malformed", body: "not-an-ip", family: 6},
		{name: "scoped", body: "fe80::1%eth0", family: 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := DefaultHTTPClient
			DefaultHTTPClient = &http.Client{Transport: publicIPTransport(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: contextIPBody{ctx: req.Context(), Reader: strings.NewReader(tc.body)}}, nil
			})}
			t.Cleanup(func() { DefaultHTTPClient = original })

			got, err := resolvePublicIP(context.Background(), time.Second, tc.family, "https://ip.example")
			if got != tc.want || (tc.want == "") != (err != nil) {
				t.Fatalf("resolvePublicIP() = %q, %v, want %q", got, err, tc.want)
			}
		})
	}
}

func TestResolvePublicIPFallbackDoesNotWaitForUnavailableFamily(t *testing.T) {
	for _, tc := range []struct {
		name      string
		endpoints []string
		want      string
	}{
		{name: "ipv4", endpoints: publicIPv4Endpoints, want: "203.0.113.10"},
		{name: "ipv6", endpoints: publicIPv6Endpoints, want: "2001:db8::10"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var pending atomic.Int32
				original := DefaultHTTPClient
				DefaultHTTPClient = &http.Client{Transport: publicIPTransport(func(req *http.Request) (*http.Response, error) {
					return serveFallbackReadyIP(req, tc.endpoints, tc.want, &pending)
				})}
				t.Cleanup(func() { DefaultHTTPClient = original })

				started := time.Now()
				got := ResolvePublicIP(context.Background())
				checkFallbackIPResult(t, got, tc.want, started, &pending)
			})
		})
	}
}

func serveFallbackReadyIP(req *http.Request, endpoints []string, want string, pending *atomic.Int32) (*http.Response, error) {
	if slices.Contains(publicIPEndpoints, req.URL.String()) {
		return nil, errServiceUnavailable
	}
	if slices.Contains(endpoints, req.URL.String()) {
		synctest.Sleep(100 * time.Millisecond)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(want))}, nil
	}
	pending.Add(1)
	defer pending.Add(-1)
	<-req.Context().Done()
	return nil, req.Context().Err()
}

func checkFallbackIPResult(t *testing.T, got, want string, started time.Time, pending *atomic.Int32) {
	t.Helper()
	if got != want {
		t.Fatalf("ResolvePublicIP() = %q, want %q", got, want)
	}
	if elapsed := time.Since(started); elapsed >= time.Second {
		t.Fatalf("ready fallback was delayed by unavailable family: %v", elapsed)
	}
	if pending.Load() != 0 {
		t.Fatal("public IP discovery returned with pending requests")
	}
}

func TestResolvePublicIPsDoesNotWaitForUnavailableFamily(t *testing.T) {
	for _, tc := range []struct {
		name      string
		endpoints []string
		want      string
	}{
		{name: "ipv4", endpoints: publicIPv4Endpoints, want: "203.0.113.10"},
		{name: "ipv6", endpoints: publicIPv6Endpoints, want: "2001:db8::10"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var pending atomic.Int32
				original := DefaultHTTPClient
				DefaultHTTPClient = &http.Client{Transport: publicIPTransport(func(req *http.Request) (*http.Response, error) {
					return serveFamiliesReadyIP(req, tc.endpoints, tc.want, &pending)
				})}
				t.Cleanup(func() { DefaultHTTPClient = original })

				started := time.Now()
				got, err := ResolvePublicIPs(context.Background())
				checkFamiliesIPResult(t, got, tc.want, err, &pending)
				if elapsed := time.Since(started); elapsed >= 5*time.Second {
					t.Fatalf("available family waited for unavailable family to exhaust its endpoints: %v", elapsed)
				}
			})
		})
	}
}

func serveFamiliesReadyIP(req *http.Request, endpoints []string, want string, pending *atomic.Int32) (*http.Response, error) {
	if slices.Contains(endpoints, req.URL.String()) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(want))}, nil
	}
	pending.Add(1)
	defer pending.Add(-1)
	<-req.Context().Done()
	return nil, req.Context().Err()
}

func checkFamiliesIPResult(t *testing.T, got []string, want string, err error, pending *atomic.Int32) {
	t.Helper()
	if err != nil || !slices.Equal(got, []string{want}) {
		t.Fatalf("ResolvePublicIPs() = %v, %v, want [%s]", got, err, want)
	}
	if pending.Load() != 0 {
		t.Fatal("public IP discovery returned with pending requests")
	}
}

func TestResolvePublicIPsKeepsDelayedWorkingFamily(t *testing.T) {
	for _, tc := range []struct {
		name      string
		endpoints []string
	}{
		{name: "delayed ipv4", endpoints: publicIPv4Endpoints},
		{name: "delayed ipv6", endpoints: publicIPv6Endpoints},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				original := DefaultHTTPClient
				DefaultHTTPClient = &http.Client{Transport: publicIPTransport(func(req *http.Request) (*http.Response, error) {
					return serveDelayedWorkingIP(req, tc.endpoints)
				})}
				t.Cleanup(func() { DefaultHTTPClient = original })

				got, err := ResolvePublicIPs(context.Background())
				checkKeptDelayedFamily(t, got, err)
			})
		})
	}
}

func serveDelayedWorkingIP(req *http.Request, endpoints []string) (*http.Response, error) {
	if slices.Contains(endpoints, req.URL.String()) {
		synctest.Sleep(2 * time.Second)
	}
	body := "203.0.113.10"
	if slices.Contains(publicIPv6Endpoints, req.URL.String()) {
		body = "2001:db8::10"
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func checkKeptDelayedFamily(t *testing.T, got []string, err error) {
	t.Helper()
	if err != nil || !slices.Equal(got, []string{"203.0.113.10", "2001:db8::10"}) {
		t.Fatalf("ResolvePublicIPs() = %v, %v, want both families", got, err)
	}
}

type publicIPTransport func(*http.Request) (*http.Response, error)

func (f publicIPTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type contextIPBody struct {
	ctx context.Context
	*strings.Reader
}

func (b contextIPBody) Read(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	return b.Reader.Read(p)
}

func (contextIPBody) Close() error { return nil }

func TestPublicIPPolicy(t *testing.T) {
	tests := []struct {
		ip     string
		public bool
	}{
		{"8.8.8.8", true},
		{"1.1.1.1", true},
		{"2606:4700:4700::1111", true},
		{"2001:4860:4860::8888", true},
		{"127.0.0.1", false},
		{"10.0.0.1", false},
		{"172.16.0.1", false},
		{"192.168.1.1", false},
		{"169.254.169.254", false},
		{"100.64.0.1", false},
		{"192.0.2.1", false},
		{"198.18.0.1", false},
		{"198.51.100.1", false},
		{"203.0.113.1", false},
		{"0.0.0.1", false},
		{"224.0.0.1", false},
		{"::1", false},
		{"::ffff:127.0.0.1", false},
		{"fc00::1", false},
		{"fe80::1", false},
		{"2001:db8::1", false},
		{"2001::1", false},
		{"fec0::1", false},
		{"4000::1", false},
		{"3ffe::1", false},
		{"3fff::1", false},
		{"64:ff9b::a00:1", false},
		{"2001:4860::1%eth0", false},
		{"2002:c0a8:101::1", false},
	}
	for _, tt := range tests {
		t.Run(tt.ip, func(t *testing.T) {
			if got := IsPublicIP(netip.MustParseAddr(tt.ip)); got != tt.public {
				t.Fatalf("IsPublicIP(%q) = %t, want %t", tt.ip, got, tt.public)
			}
		})
	}
}

func TestNormalizeRelayURLPreservesParseErrors(t *testing.T) {
	_, err := NormalizeRelayURL("https://relay.example/%zz")
	var parseErr *url.Error
	if !errors.As(err, &parseErr) {
		t.Fatalf("NormalizeRelayURL() error = %v, want wrapped URL error", err)
	}
	var escapeErr url.EscapeError
	if !errors.As(err, &escapeErr) {
		t.Fatalf("NormalizeRelayURL() error = %v, want wrapped escape error", err)
	}

	_, err = NormalizeRelayURL("https://relay.example:" + strings.Repeat("9", 30))
	var numErr *strconv.NumError
	if !errors.As(err, &numErr) || !errors.Is(err, strconv.ErrRange) {
		t.Fatalf("NormalizeRelayURL() error = %v, want wrapped port overflow", err)
	}
}

func TestNormalizeRelayURLs(t *testing.T) {
	t.Parallel()

	got, err := NormalizeRelayURLs("https://a.example.com, https://b.example.com", "https://a.example.com", "https://c.example.com/relay")
	if err != nil {
		t.Fatalf("NormalizeRelayURLs() unexpected error: %v", err)
	}
	want := []string{"https://a.example.com", "https://b.example.com", "https://c.example.com"}
	if len(got) != len(want) {
		t.Fatalf("NormalizeRelayURLs() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("NormalizeRelayURLs()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestHostnameMatchesPattern(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		pattern string
		host    string
		want    bool
	}{
		{name: "exact match", pattern: "foo.example.com", host: "foo.example.com", want: true},
		{name: "wildcard matches one level", pattern: "*.example.com", host: "foo.example.com", want: true},
		{name: "wildcard rejects multi-level", pattern: "*.example.com", host: "a.b.example.com", want: false},
		{name: "wildcard rejects apex", pattern: "*.example.com", host: "example.com", want: false},
		{name: "wildcard requires dotted suffix", pattern: "*.com", host: "foo.com", want: false},
		{name: "bare star matches nothing", pattern: "*", host: "foo.example.com", want: false},
		{name: "mismatch", pattern: "bar.example.com", host: "foo.example.com", want: false},
		{name: "empty pattern", pattern: "", host: "foo.example.com", want: false},
		{name: "empty hostname", pattern: "*.example.com", host: "", want: false},
		{name: "normalizes case and trailing dot", pattern: "*.Example.COM.", host: "FOO.example.com", want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := HostnameMatchesPattern(tt.pattern, tt.host); got != tt.want {
				t.Fatalf("HostnameMatchesPattern(%q, %q) = %v, want %v", tt.pattern, tt.host, got, tt.want)
			}
		})
	}
}

func TestRelayHostTrustBoundaries(t *testing.T) {
	for _, tc := range []struct {
		host      string
		localTLS  bool
		localOnly bool
	}{
		{"", true, true},
		{"localhost", true, true},
		{"LOCALHOST", true, true},
		{"sub.localhost", true, true},
		{"my.app.localhost.", true, true},
		{"relay.local", false, true},
		{"app.relay.LOCAL.", false, true},
		{"fe80::1%eth0", false, true},
		{"2001:4860:4860::8888%eth0", false, true},
		{"127.0.0.1", true, true},
		{"127.0.0.2", true, true},
		{"::1", true, true},
		{"relay.example.com", false, false},
		{"192.0.2.1", false, false},
		{"203.0.113.1", false, false},
	} {
		t.Run(tc.host, func(t *testing.T) {
			if got := IsLocalRelayHost(tc.host); got != tc.localTLS {
				t.Fatalf("IsLocalRelayHost(%q) = %v, want %v", tc.host, got, tc.localTLS)
			}
			if got := IsLocalOnlyRelayHost(tc.host); got != tc.localOnly {
				t.Fatalf("IsLocalOnlyRelayHost(%q) = %v, want %v", tc.host, got, tc.localOnly)
			}
		})
	}
}

func TestNormalizeHostWithoutPort(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ in, want string }{
		{"app.example", "app.example"},
		{"  App.Example. ", "app.example"},
		{"app.example:443", "app.example"},
		{"App.Example.:443", "app.example"},
		{"[::1]:8443", "::1"},
		{"", ""},
	} {
		if got := NormalizeHostWithoutPort(tc.in); got != tc.want {
			t.Errorf("NormalizeHostWithoutPort(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeHTTPSAuthority(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "App.Example.com", want: "app.example.com"},
		{in: "  app.example.com.:443 ", want: "app.example.com"},
		{in: "app.example.com:8443", want: "app.example.com:8443"},
		{in: "[::1]:8443", want: "[::1]:8443"},
		{in: "https://App.Example.com/", want: "app.example.com"},
		{in: "https://app.example.com:443/", want: "app.example.com"},
		{in: "", wantErr: true},
		{in: "http://app.example.com", wantErr: true},
		{in: "https://user@app.example.com", wantErr: true},
		{in: "app.example.com/evil", wantErr: true},
		{in: "https://app.example.com/sub", wantErr: true},
		{in: "app.example.com?x=1", wantErr: true},
		{in: "app.example.com#frag", wantErr: true},
	} {
		got, err := NormalizeHTTPSAuthority(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("NormalizeHTTPSAuthority(%q) = %q, nil; want error", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("NormalizeHTTPSAuthority(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
}
