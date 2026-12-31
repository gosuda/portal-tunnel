// Command scoreboard scores every capability in the Feature Inventory on two
// measured numbers, how much of it is proven to work and how much speed it
// keeps, and shows which features to re-check together.
//
//	go run ./cmd/internal/scoreboard                    measure everything and rewrite the board
//	go run ./cmd/internal/scoreboard raw-tcp udp        measure these features and the ones that need them
//	go run ./cmd/internal/scoreboard -since origin/main measure what the changes since then can affect
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	boardPath    = "docs/maintainer/scoreboard.md"
	tailscaleDir = "cmd/internal/scoreboard/tailscale"
)

// Other work on the machine only ever slows a benchmark down, so the fastest
// of several passes is kept. Starting them apart spreads the samples over more
// than one busy moment. It also lets the system take back local ports, which it
// holds for 30 seconds after a connection closes; a few short passes in a row
// use them all up.
const (
	benchPasses   = 3
	benchTime     = "300ms"
	benchInterval = 45 * time.Second
)

func main() {
	since := flag.String("since", "", "measure only what the changes since this git revision can affect")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, *since, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "scoreboard:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, since string, ids []string) error {
	c, err := loadCatalog(".")
	if err != nil {
		return err
	}
	// Compare with the board as it was before the change, so that a refreshed
	// one cannot hide what got worse. Without -since that is the last commit.
	base := "HEAD"
	selected := c.Features
	if since != "" {
		if base, err = git(ctx, "merge-base", since, "HEAD"); err != nil {
			return err
		}
		base = strings.TrimSpace(base)
		files, err := changedFiles(ctx, base)
		if err != nil {
			return err
		}
		changed, all, err := c.changedBy(".", files)
		if err != nil {
			return err
		}
		old, err := parseCatalog(fileAt(ctx, base, featuresPath), fileAt(ctx, base, inventoryPath))
		if err != nil {
			return err
		}
		for _, f := range old.Features {
			if !slices.ContainsFunc(c.Features, func(kept *feature) bool { return kept.ID == f.ID }) {
				fmt.Printf("Removed feature: %s `%s`\n", f.Name, f.ID)
			}
		}
		ids = append(ids, changed...)
		ids = append(ids, c.redefined(old)...)
		if len(ids) == 0 && !all {
			fmt.Println("No feature is affected by these changes.")
			return nil
		}
		if all {
			ids = nil
			fmt.Println("Shared code changed: every feature is affected.")
		}
	}
	if len(ids) > 0 {
		for _, id := range ids {
			if !slices.ContainsFunc(c.Features, func(f *feature) bool { return f.ID == id }) {
				return fmt.Errorf("no feature has the id %q; see %s", id, featuresPath)
			}
		}
		selected = c.dependents(ids)
	}
	b := &board{features: selected, entry: c.entry, benchmarked: c.benchmarked}
	check := since != "" || len(ids) > 0
	tailscale := "" // a check compares with the earlier board, not with Tailscale
	if !check {
		dir, err := os.MkdirTemp("", "scoreboard-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		tailscale = filepath.Join(dir, "tailscale.exe")
		if b.tailscale, err = buildTailscale(ctx, tailscale); err != nil {
			return err
		}
	}
	if b.tests, err = runTests(ctx, selected); err != nil {
		return err
	}
	if err := b.runBenchmarks(ctx, tailscale); err != nil {
		return err
	}
	if check {
		return b.compare(os.Stdout, string(fileAt(ctx, base, boardPath)), ids)
	}
	b.commit = describeCommit(ctx)
	if err := os.WriteFile(boardPath, []byte(b.render(c)), 0o644); err != nil {
		return err
	}
	fmt.Println("Wrote", boardPath)
	return nil
}

// buildTailscale builds the program that does the work of a tunnel through
// Tailscale and returns the version of Tailscale in it.
func buildTailscale(ctx context.Context, program string) (string, error) {
	fmt.Fprintln(os.Stderr, "Building Tailscale to compare with...")
	if out, err := exec.CommandContext(ctx, "go", "build", "-C", tailscaleDir, "-o", program, ".").CombinedOutput(); err != nil {
		return "", fmt.Errorf("build %s: %w\n%s", tailscaleDir, err, tail(out))
	}
	version, err := exec.CommandContext(ctx, "go", "list", "-C", tailscaleDir, "-m", "-f", "{{.Version}}", "tailscale.com").Output()
	if err != nil {
		return "", fmt.Errorf("version of Tailscale: %w", err)
	}
	return strings.TrimSpace(string(version)), nil
}

func changedFiles(ctx context.Context, base string) ([]string, error) {
	tracked, err := git(ctx, "diff", "-z", "--name-only", "--no-renames", base)
	if err != nil {
		return nil, err
	}
	untracked, err := git(ctx, "ls-files", "-z", "--others", "--exclude-standard")
	if err != nil {
		return nil, err
	}
	return strings.FieldsFunc(tracked+untracked, func(r rune) bool { return r == 0 }), nil
}

// fileAt returns a file as of a revision, or nothing when it had none.
func fileAt(ctx context.Context, revision, path string) []byte {
	content, _ := git(ctx, "show", revision+":"+path)
	return []byte(content)
}

func git(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "git", args...).Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return string(out), nil
}

func describeCommit(ctx context.Context) string {
	commit, err := git(ctx, "describe", "--always", "--dirty", "--exclude=*")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(commit)
}

type testResult struct {
	status string // pass, fail, or skip
	reason string // why it was skipped
}

var skipReason = regexp.MustCompile(`^\s+\w+\.go:\d+: (.+?)\r?\n`)

// runTests runs the e2e tests of the features in one process, because the
// harness hands out relay ports per process.
func runTests(ctx context.Context, features []*feature) (map[string]testResult, error) {
	names := map[string]bool{}
	for _, f := range features {
		for _, test := range slices.Concat(f.Proof, f.Guard) {
			name, _, _ := strings.Cut(test, "/")
			names[name] = true
		}
	}
	if len(names) == 0 {
		return map[string]testResult{}, nil
	}
	fmt.Fprintf(os.Stderr, "Running %d end-to-end tests...\n", len(names))
	pattern := "^(" + strings.Join(slices.Sorted(maps.Keys(names)), "|") + ")$"
	out, runErr := exec.CommandContext(ctx, "go", "test", "-json", "-count=1", "-run", pattern, "./"+testsDir).Output()
	results, err := readResults(out)
	if err != nil {
		return nil, err
	}
	failed := false
	for name := range names {
		if results[name].status == "" {
			return nil, fmt.Errorf("%s did not finish: %w\n%s", name, runErr, tail(out))
		}
		failed = failed || results[name].status == "fail"
	}
	if runErr != nil && !failed {
		return nil, fmt.Errorf("end-to-end tests: %w\n%s", runErr, tail(out))
	}
	return results, nil
}

// readResults reads the output of go test -json. Go passes a test whose parts
// were skipped; here a skipped part makes the whole test count as skipped.
func readResults(out []byte) (map[string]testResult, error) {
	results := map[string]testResult{}
	output := map[string][]string{}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(nil, 16<<20)
	for scanner.Scan() {
		var event struct{ Action, Test, Output string }
		if json.Unmarshal(scanner.Bytes(), &event) != nil || event.Test == "" {
			continue
		}
		switch event.Action {
		case "output":
			output[event.Test] = append(output[event.Test], event.Output)
		case "pass", "fail", "skip":
			result := testResult{status: event.Action}
			for _, line := range output[event.Test] {
				if m := skipReason.FindStringSubmatch(line); m != nil && event.Action == "skip" {
					result.reason = m[1]
				}
			}
			if event.Action == "fail" {
				fmt.Fprint(os.Stderr, strings.Join(output[event.Test], ""))
			}
			results[event.Test] = result
		}
	}
	for name, result := range results {
		if result.status != "skip" {
			continue
		}
		for i, r := range name {
			if r == '/' && results[name[:i]].status == "pass" {
				results[name[:i]] = result
			}
		}
	}
	return results, scanner.Err()
}

type measurement struct {
	ns, mbps float64
}

// Go names no CPU on some systems, such as Linux on arm64.
const unknownCPU = "unknown CPU"

// Benchmarks are named BenchmarkFeature/<feature>/<scenario>/<variant>-<cpus>.
var (
	benchLine    = regexp.MustCompile(`(?m)^BenchmarkFeature/([\w/-]+?)(?:-\d+)?\s+\d+\s+([\d.]+) ns/op(?:\s+([\d.]+) MB/s)?`)
	benchFailure = regexp.MustCompile(`--- FAIL: BenchmarkFeature/([\w/-]+?)(?:-\d+)?\n`)

	// Not a failure of the Portal feature that is measured beside it.
	tailscaleFailure = regexp.MustCompile(`Tailscale did not start|--- FAIL: BenchmarkFeature/\S+/tailscale`)
)

func (b *board) runBenchmarks(ctx context.Context, tailscale string) error {
	var ids []string
	for _, f := range b.features {
		if b.benchmarked[f.ID] {
			ids = append(ids, f.ID)
		}
	}
	b.speeds, b.machine = map[string]measurement{}, unknownCPU
	if len(ids) == 0 {
		return nil
	}
	pattern := "^BenchmarkFeature$/^(" + strings.Join(ids, "|") + ")$"
	var next <-chan time.Time
	for pass := range benchPasses {
		if pass > 0 {
			select {
			case <-next:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		next = time.After(benchInterval)
		fmt.Fprintf(os.Stderr, "Measuring speed, pass %d of %d...\n", pass+1, benchPasses)
		command := exec.CommandContext(ctx, "go", "test", "-run", "^$", "-bench", pattern, "-benchtime", benchTime, "-timeout", "10m", "./"+testsDir)
		command.Env = append(os.Environ(), "PORTAL_SCOREBOARD_TAILSCALE="+tailscale)
		out, err := command.CombinedOutput()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := b.readBenchmarks(string(out), err); err != nil {
			return err
		}
		if _, cpu, ok := strings.Cut(string(out), "\ncpu: "); ok {
			b.machine, _, _ = strings.Cut(cpu, "\n")
		}
	}
	return nil
}

// readBenchmarks adds the results of one pass. A pass that did not run to its
// end is an error, or what it left out would look as if nobody measured it.
func (b *board) readBenchmarks(out string, runErr error) error {
	out = strings.ReplaceAll(out, "\r\n", "\n")
	reported := map[string]bool{}
	if runErr != nil {
		if at := tailscaleFailure.FindStringIndex(out); at != nil {
			// The reason follows the match, often far above the end.
			lines := strings.Split(out[at[0]:], "\n")
			return fmt.Errorf("the comparison with Tailscale failed, so there is no new board:\n%s", strings.Join(lines[:min(3, len(lines))], "\n"))
		}
		failures := benchFailure.FindAllStringSubmatch(out, -1)
		if len(failures) == 0 || strings.Contains(out, "\npanic: ") {
			return fmt.Errorf("benchmarks: %w\n%s", runErr, tail([]byte(out)))
		}
		fmt.Fprintln(os.Stderr, tail([]byte(out)))
		for _, m := range failures {
			// A failure is repeated for every parent, after the benchmark itself.
			if !slices.ContainsFunc(b.broken, func(name string) bool { return strings.HasPrefix(name+"/", m[1]+"/") }) {
				b.broken = append(b.broken, m[1])
			}
			id, _, _ := strings.Cut(m[1], "/")
			reported[id] = true
		}
	}
	for _, m := range benchLine.FindAllStringSubmatch(out, -1) {
		ns, err := strconv.ParseFloat(m[2], 64)
		if err != nil {
			return err
		}
		mbps, _ := strconv.ParseFloat(m[3], 64)
		if seen, ok := b.speeds[m[1]]; !ok || ns < seen.ns {
			b.speeds[m[1]] = measurement{ns: ns, mbps: mbps}
		}
		id, _, _ := strings.Cut(m[1], "/")
		reported[id] = true
	}
	for _, f := range b.features {
		if b.benchmarked[f.ID] && !reported[f.ID] {
			return fmt.Errorf("BenchmarkFeature/%s reported no result:\n%s", f.ID, tail([]byte(out)))
		}
	}
	return nil
}

func tail(out []byte) string {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	return strings.Join(lines[max(0, len(lines)-30):], "\n")
}
