package main

import (
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const repoRoot = "../../.."

// A feature, an e2e test, or a benchmark added to one list and not the others
// must not merge: the scoreboard would silently leave it out.
func TestCatalogMatchesRepository(t *testing.T) {
	c, err := loadCatalog(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	board, err := os.ReadFile(filepath.Join(repoRoot, boardPath))
	if err != nil {
		t.Fatal(err)
	}
	rows := parseBoard(string(board))
	for _, f := range c.Features {
		if _, ok := rows[f.ID]; !ok {
			t.Errorf("%s has no row in %s; run make scoreboard", f.ID, boardPath)
		}
		delete(rows, f.ID)
	}
	for id := range rows {
		t.Errorf("%s has a row for %s, which is no feature; run make scoreboard", boardPath, id)
	}
}

func TestSkippedPartsProveNothing(t *testing.T) {
	results, err := readResults([]byte(`{"Action":"output","Test":"TestBrowser/named","Output":"    browser_test.go:72: no browser\n"}
{"Action":"skip","Test":"TestBrowser/named"}
{"Action":"pass","Test":"TestBrowser"}
{"Action":"pass","Test":"TestTCP/v4"}
{"Action":"skip","Test":"TestTCP/v6"}
{"Action":"fail","Test":"TestTCP"}
{"Action":"pass","Test":"TestUDP"}
`))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]testResult{"TestBrowser": {"skip", "no browser"}, "TestTCP": {status: "fail"}, "TestTCP/v4": {status: "pass"}, "TestUDP": {status: "pass"}}
	for name, result := range want {
		if results[name] != result {
			t.Errorf("%s = %+v, want %+v", name, results[name], result)
		}
	}
}

func TestScoreCountsOnlyProvenInterfaces(t *testing.T) {
	f := &feature{ID: "f", interfaces: []string{"CLI", "Agent", "SDK", "Relay"}, Proof: []string{"TestSDK", "TestCLI"}, Guard: []string{"TestLimit"}}
	entry := map[string]string{"TestSDK": "sdk", "TestCLI": "cli", "TestLimit": "agent"}
	for _, tc := range []struct {
		name            string
		sdk, cli, guard string
		works           int
		proven          []string
	}{
		{"an entry also proves what it runs on", "pass", "pass", "pass", 75, []string{"CLI", "SDK", "Relay"}},
		{"a skipped proof proves nothing", "pass", "skip", "pass", 50, []string{"SDK", "Relay"}},
		{"a failing proof withdraws every interface it went through", "pass", "fail", "pass", 0, nil},
		{"a passing guard proves nothing", "skip", "skip", "pass", 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := board{entry: entry, tests: map[string]testResult{"TestSDK": {status: tc.sdk}, "TestCLI": {status: tc.cli}, "TestLimit": {status: tc.guard}}}
			if got := b.score(f); got.works != tc.works || !slices.Equal(got.proven, tc.proven) {
				t.Fatalf("works = %d, proven = %v; want %d, %v", got.works, got.proven, tc.works, tc.proven)
			}
		})
	}
}

func TestFailureInAnotherPartCounts(t *testing.T) {
	f := &feature{ID: "ipv6", interfaces: []string{"SDK"}, Proof: []string{"TestTCP/v6"}}
	b := board{entry: map[string]string{"TestTCP": "sdk"}, tests: map[string]testResult{"TestTCP": {status: "fail"}, "TestTCP/v4": {status: "fail"}, "TestTCP/v6": {status: "pass"}}}
	if got := b.score(f); len(got.failed) == 0 || got.works != 0 {
		t.Fatalf("failed = %v, works = %d; want the failed test to count", got.failed, got.works)
	}
}

func TestSpeedIsTheShareKept(t *testing.T) {
	b := board{speeds: map[string]measurement{
		"f/small/direct": {ns: 100}, "f/small/with": {ns: 400}, // keeps 25
		"f/large/direct": {ns: 100}, "f/large/with": {ns: 100}, // keeps 100
		"f/ready/with":       {ns: 5e9}, // nothing to compare
		"other/small/direct": {ns: 1}, "other/small/with": {ns: 1e9},
	}}
	if got := b.score(&feature{ID: "f", interfaces: []string{"CLI"}}).speed; got < 49.9 || got > 50.1 {
		t.Fatalf("speed = %v, want the geometric mean 50", got)
	}
	b.speeds["f/small/with"] = measurement{ns: 25}
	if got := b.score(&feature{ID: "f", interfaces: []string{"CLI"}}).speed; got < 199.9 || got > 200.1 {
		t.Fatalf("speed = %v, want 200 for a feature that is faster", got)
	}
}

func TestTailscaleIsNoBaseline(t *testing.T) {
	b := board{speeds: map[string]measurement{
		"f/small/direct": {ns: 100}, "f/small/with": {ns: 200}, "f/small/tailscale": {ns: 800}, // four times as fast
		"f/large/direct": {ns: 100}, "f/large/with": {ns: 200}, "f/large/tailscale": {ns: 200},
		"f/ready/with": {ns: 5e9},
	}}
	if got := b.score(&feature{ID: "f", interfaces: []string{"CLI"}}); math.Round(got.speed) != 50 || math.Round(got.versus) != 200 {
		t.Fatalf("speed = %v, versus = %v; want 50 against direct and 200 against Tailscale", got.speed, got.versus)
	}
}

func TestChangesReachLinkedFeatures(t *testing.T) {
	c := &catalog{Features: []*feature{ // a feature can come before what it needs
		{ID: "agent", Needs: []string{"tcp"}, Code: []string{"cmd/agent"}},
		{ID: "tcp", Needs: []string{"identity"}, Code: []string{"sdk/proxy.go"}},
		{ID: "identity", Code: []string{"portal/identity"}},
		{ID: "dashboard", Code: []string{"cmd/agent/dashboard"}},
	}}
	for _, tc := range []struct {
		file string
		want []string
		all  bool
	}{
		{"sdk/proxy.go", []string{"agent", "tcp"}, false},
		{"portal/identity/key.go", []string{"agent", "tcp", "identity"}, false},
		{"cmd/agent/dashboard/view.go", []string{"agent", "dashboard"}, false},
		{"portal/identity_other.go", nil, true},
		{"go.mod", nil, true},
		{"config.toml", nil, true},
		{"e2e/harness_test.go", nil, true},
		{"e2e/benchmark_test.go", nil, true},
		{"cmd/internal/scoreboard/main.go", nil, false},
		{"docs/readme.md", nil, false},
	} {
		ids, all, err := c.changedBy(repoRoot, []string{tc.file})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range c.dependents(ids) {
			got = append(got, f.ID)
		}
		if all != tc.all || !slices.Equal(got, tc.want) {
			t.Errorf("%s reaches %v (all %v), want %v (all %v)", tc.file, got, all, tc.want, tc.all)
		}
	}
}

func TestRedefinedFeaturesAreChecked(t *testing.T) {
	const inventory = "| **Transport** | Raw TCP | SDK, Relay | - | - |\n| **Transport** | UDP | SDK, Relay | - | - |\n"
	const features = `
tests.sdk = ["TestTCP", "TestUDP"]
feature = [{id = "tcp", name = "Raw TCP", proof = ["TestTCP"]}, {id = "udp", name = "UDP", proof = ["TestUDP"]}]
`
	parse := func(features, inventory string) *catalog {
		c, err := parseCatalog([]byte(features), []byte(inventory))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	base := parse(features, inventory)
	for _, tc := range []struct {
		name                string
		features, inventory string
		want                []string
	}{
		{"nothing changed", features, inventory, nil},
		{"a proof became a guard", strings.Replace(features, `proof = ["TestUDP"]`, `guard = ["TestUDP"]`, 1), inventory, []string{"udp"}},
		{"the inventory promises another interface", features, strings.Replace(inventory, "Raw TCP | SDK", "Raw TCP | CLI, SDK", 1), []string{"tcp"}},
		{"a test enters elsewhere", strings.Replace(features, `tests.sdk = ["TestTCP", "TestUDP"]`, "tests.sdk = [\"TestTCP\"]\ntests.cli = [\"TestUDP\"]", 1), inventory, []string{"udp"}},
	} {
		if got := parse(tc.features, tc.inventory).redefined(base); !slices.Equal(got, tc.want) {
			t.Errorf("%s: re-check %v, want %v", tc.name, got, tc.want)
		}
	}
	if got := base.redefined(parse("", "")); !slices.Equal(got, []string{"tcp", "udp"}) {
		t.Errorf("without an earlier list: re-check %v, want every feature", got)
	}
}

func TestUnfinishedBenchmarksMakeNoBoard(t *testing.T) {
	const tcp = "BenchmarkFeature/tcp/connect/with-16 \t 100\t 3000 ns/op\n"
	const udp = "BenchmarkFeature/udp/connect/with-16 \t 100\t 3000 ns/op\n"
	const failure = "--- FAIL: BenchmarkFeature/udp/connect/with-16\n--- FAIL: BenchmarkFeature/udp\n"
	failed := errors.New("exit status 1")
	for _, tc := range []struct {
		name string
		out  string
		err  error
		ok   bool
	}{
		{"everything measured", tcp + udp, nil, true},
		{"one failed", tcp + failure, failed, true},
		{"timed out after one failed", tcp + failure + "panic: test timed out after 10m0s\n", failed, false},
		{"stopped before the last one", tcp, failed, false},
		{"one reported nothing", tcp, nil, false},
	} {
		b := &board{
			features:    []*feature{{ID: "tcp"}, {ID: "udp"}, {ID: "docs"}},
			benchmarked: map[string]bool{"tcp": true, "udp": true}, speeds: map[string]measurement{},
		}
		b.broken = []string{"udp/connect/with"} // in an earlier pass
		if err := b.readBenchmarks(tc.out, tc.err); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want accepted %v", tc.name, err, tc.ok)
		}
	}
}

func TestFastestPassCounts(t *testing.T) {
	b := &board{speeds: map[string]measurement{}}
	for _, ns := range []string{"3000", "2000", "4000"} {
		if err := b.readBenchmarks("BenchmarkFeature/tcp/connect/with-16 \t 100\t "+ns+" ns/op\n", nil); err != nil {
			t.Fatal(err)
		}
	}
	if got := b.speeds["tcp/connect/with"].ns; got != 2000 {
		t.Fatalf("connect = %v ns, want the fastest pass", got)
	}
}

func TestCompareRefusesRegressions(t *testing.T) {
	run := func(id, status string, speeds map[string]measurement) *board {
		f := &feature{ID: id, Name: "Raw TCP", area: "Transport", interfaces: []string{"SDK", "Relay"}, Proof: []string{"TestTCP"}}
		return &board{features: []*feature{f}, entry: map[string]string{"TestTCP": "sdk"}, tests: map[string]testResult{"TestTCP": {status: status}}, speeds: speeds}
	}
	speeds := func(connect, cached, rate, outage float64) map[string]measurement {
		return map[string]measurement{
			"tcp/connect/direct": {ns: 64e3}, "tcp/connect/with": {ns: connect},
			"tcp/cached/plain-tunnel": {ns: 64e3}, "tcp/cached/with": {ns: cached},
			"tcp/transfer/direct": {ns: 2e6, mbps: 4000}, "tcp/transfer/with": {ns: 8e9 / rate, mbps: rate},
			"tcp/outage/with": {ns: outage},
		}
	}
	good := run("tcp", "pass", speeds(3e6, 32e3, 100, 1.5e9))
	// A board has Tailscale beside Portal. A check does not measure it again.
	full := run("tcp", "pass", speeds(3e6, 32e3, 100, 1.5e9))
	full.speeds["tcp/connect/tailscale"], full.tailscale = measurement{ns: 1e6}, "v1"
	earlier := full.render(&catalog{Features: full.features})
	broken := run("tcp", "pass", speeds(3e6, 32e3, 100, 1.5e9))
	delete(broken.speeds, "tcp/connect/with")
	broken.broken = []string{"tcp/connect/with"}
	fasterTunnel := run("tcp", "pass", speeds(3e6, 32e3, 100, 1.5e9))
	fasterTunnel.speeds["tcp/cached/plain-tunnel"] = measurement{ns: 32e3}
	slowerTunnels := run("tcp", "pass", speeds(3e6, 96e3, 100, 1.5e9))
	slowerTunnels.speeds["tcp/cached/plain-tunnel"] = measurement{ns: 192e3}
	rebased := run("tcp", "pass", speeds(3e6, 32e3, 100, 1.5e9))
	delete(rebased.speeds, "tcp/cached/plain-tunnel")
	rebased.speeds["tcp/cached/direct"] = measurement{ns: 64e3}
	unmeasured := speeds(3e6, 32e3, 100, 1.5e9)
	delete(unmeasured, "tcp/outage/with")
	for _, tc := range []struct {
		name string
		now  *board
		want string // part of the refusal; empty when there is none
	}{
		{"unchanged", good, ""},
		{"a quarter slower is noise", run("tcp", "pass", speeds(3.9e6, 40e3, 80, 1.9e9)), ""},
		{"a failing proof", run("tcp", "fail", speeds(3e6, 32e3, 100, 1.5e9)), "failing TestTCP"},
		{"a skipped proof", run("tcp", "skip", speeds(3e6, 32e3, 100, 1.5e9)), `skipped ["TestTCP"]`},
		{"slower although the score was near 0 before", run("tcp", "pass", speeds(6e6, 32e3, 100, 1.5e9)), "slower: connect"},
		{"a lower rate", run("tcp", "pass", speeds(3e6, 32e3, 50, 1.5e9)), "slower: transfer"},
		{"a gain that is lost", run("tcp", "pass", speeds(3e6, 64e3, 100, 1.5e9)), "slower: cached"},
		{"only the tunnel it is compared with got faster", fasterTunnel, ""},
		{"every tunnel got slower", slowerTunnels, "slower: cached"},
		{"a longer outage", run("tcp", "pass", speeds(3e6, 32e3, 100, 30e9)), "slower: outage"},
		{"compared with something else", rebased, "cached is compared with"},
		{"a benchmark that failed", broken, "BenchmarkFeature/tcp/connect/with"},
		{"a benchmark that is gone", run("tcp", "pass", unmeasured), "outage is no longer measured"},
		{"a new feature that nothing proves", run("quic", "skip", nil), "no end-to-end test proves"},
		{"a new feature without a speed", run("quic", "pass", nil), "without a benchmark"},
	} {
		err := tc.now.compare(io.Discard, earlier, nil)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
	elsewhere := run("tcp", "pass", speeds(6e6, 32e3, 100, 1.5e9))
	elsewhere.machine = "another CPU"
	if err := elsewhere.compare(io.Discard, earlier, nil); err != nil {
		t.Errorf("speed was judged on another machine: %v", err)
	}
	moved := run("tcp", "pass", speeds(3e6, 32e3, 100, 1.5e9))
	moved.features[0].interfaces, moved.entry["TestTCP"] = []string{"Agent", "SDK", "Browser", "Relay"}, "browser"
	if err := moved.compare(io.Discard, earlier, nil); err == nil || !strings.Contains(err.Error(), `lost ["SDK"]`) {
		t.Errorf("err = %v, want the interface that is no longer proven", err)
	}
	if err := run("quic", "skip", nil).compare(io.Discard, "", nil); err != nil {
		t.Errorf("refused without an earlier board: %v", err)
	}
	if err := good.compare(io.Discard, "| Feature | in another format |\n", nil); err == nil {
		t.Error("a board that cannot be read counted as no board")
	}
}
