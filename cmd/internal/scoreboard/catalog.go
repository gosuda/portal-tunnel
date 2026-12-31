package main

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

const (
	inventoryPath = "docs/src/routes/features/+page.md"
	featuresPath  = "cmd/internal/scoreboard/features.toml"
	testsDir      = "e2e"
)

type feature struct {
	ID    string   `toml:"id"`
	Name  string   `toml:"name"`
	Needs []string `toml:"needs"`
	Code  []string `toml:"code"`
	Proof []string `toml:"proof"`
	Guard []string `toml:"guard"`
	Speed string   `toml:"speed"`

	// The inventory owns these.
	area       string
	interfaces []string
}

type catalog struct {
	Tests    map[string][]string `toml:"tests"`
	Features []*feature          `toml:"feature"`

	entry       map[string]string // test name to its key in Tests
	benchmarked map[string]bool   // ids of the features that BenchmarkFeature runs
	inventory   map[string]inventoryRow
}

// entryProves lists the interfaces that a test entering through each layer
// exercises.
var entryProves = map[string][]string{
	"cli":     {"CLI", "SDK", "Relay"},
	"agent":   {"Agent", "SDK", "Relay"},
	"sdk":     {"SDK", "Relay"},
	"browser": {"Browser", "Relay"},
	"relay":   {"Relay"},
}

func parseCatalog(features, inventory []byte) (*catalog, error) {
	c := &catalog{entry: map[string]string{}, benchmarked: map[string]bool{}, inventory: parseInventory(string(inventory))}
	if err := toml.Unmarshal(features, c); err != nil {
		return nil, fmt.Errorf("%s: %w", featuresPath, err)
	}
	for entry, tests := range c.Tests {
		for _, test := range tests {
			c.entry[test] = entry
		}
	}
	for _, f := range c.Features {
		row := c.inventory[f.Name]
		f.area, f.interfaces = row.area, row.interfaces
	}
	return c, nil
}

// loadCatalog reads the feature list and reports every place where it, the
// inventory, and the e2e tests disagree.
func loadCatalog(root string) (*catalog, error) {
	features, err := os.ReadFile(filepath.Join(root, featuresPath))
	if err != nil {
		return nil, err
	}
	inventory, err := os.ReadFile(filepath.Join(root, inventoryPath))
	if err != nil {
		return nil, err
	}
	c, err := parseCatalog(features, inventory)
	if err != nil {
		return nil, err
	}
	existing, err := listTests(root)
	if err != nil {
		return nil, err
	}
	benchmarks, err := os.ReadFile(filepath.Join(root, testsDir, "benchmark_test.go"))
	if err != nil {
		return nil, err
	}
	var problems []error
	problem := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }

	listed := map[string]bool{}
	for entry, tests := range c.Tests {
		if entryProves[entry] == nil {
			problem("[tests] has an unknown entry %q", entry)
		}
		for _, test := range tests {
			if listed[test] {
				problem("%s is listed twice in [tests]", test)
			}
			listed[test] = true
			if !slices.Contains(existing, test) {
				problem("%s is in [tests] but not in %s", test, testsDir)
			}
		}
	}
	used := map[string]bool{}
	byID := map[string]*feature{}
	for _, f := range c.Features {
		if len(f.interfaces) == 0 {
			problem("%s: %q is not a capability in %s", f.ID, f.Name, inventoryPath)
		}
		if byID[f.ID] != nil {
			problem("feature id %q is used twice", f.ID)
		}
		byID[f.ID] = f
		for _, test := range slices.Concat(f.Proof, f.Guard) {
			name, _, _ := strings.Cut(test, "/")
			if c.entry[name] == "" {
				problem("%s: %s is not in [tests]", f.ID, name)
			}
			used[name] = true
		}
		for _, path := range f.Code {
			if _, err := os.Stat(filepath.Join(root, path)); err != nil {
				problem("%s: code path %s does not exist", f.ID, path)
			}
		}
	}
	for name := range c.inventory {
		if !slices.ContainsFunc(c.Features, func(f *feature) bool { return f.Name == name }) {
			problem("capability %q has no [[feature]] in %s", name, featuresPath)
		}
	}
	for _, f := range c.Features {
		for _, need := range f.Needs {
			if byID[need] == nil || need == f.ID {
				problem("%s needs %q, which is not another feature", f.ID, need)
			}
		}
	}
	for _, m := range benchmarkedFeature.FindAllSubmatch(benchmarks, -1) {
		if f := byID[string(m[1])]; f == nil || f.Speed != "" {
			problem("BenchmarkFeature/%s measures no feature, or one whose speed says it has none", m[1])
		}
		c.benchmarked[string(m[1])] = true
	}
	for _, test := range existing {
		if c.entry[test] == "" {
			problem("%s is in %s but not in [tests]", test, testsDir)
		} else if !used[test] {
			problem("%s belongs to no feature", test)
		}
	}
	return c, errors.Join(problems...)
}

type inventoryRow struct {
	area       string
	interfaces []string
}

var inventoryLine = regexp.MustCompile(`(?m)^\| \*\*(.+?)\*\* \| (.+?) \| (.+?) \|`)

func parseInventory(page string) map[string]inventoryRow {
	rows := map[string]inventoryRow{}
	for _, m := range inventoryLine.FindAllStringSubmatch(page, -1) {
		row := inventoryRow{area: m[1]}
		for name := range strings.SplitSeq(m[3], ",") {
			name = strings.TrimSpace(name)
			if strings.Contains(name, "SDK") {
				name = "SDK"
			}
			row.interfaces = append(row.interfaces, name)
		}
		rows[m[2]] = row
	}
	return rows
}

// The features BenchmarkFeature runs; helpers name scenarios with a slash.
var benchmarkedFeature = regexp.MustCompile(`(?m)^\tb\.Run\("([\w-]+)"`)

var testFunc = regexp.MustCompile(`(?m)^func (Test\w+)\(\w+ \*testing\.T\)`)

func listTests(root string) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(root, testsDir, "*_test.go"))
	if err != nil {
		return nil, err
	}
	var tests []string
	for _, file := range files {
		source, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		for _, m := range testFunc.FindAllStringSubmatch(string(source), -1) {
			tests = append(tests, m[1])
		}
	}
	return tests, nil
}

// side groups features by who has to run something for them to work.
func (f *feature) side() string {
	relay := slices.Contains(f.interfaces, "Relay")
	switch {
	case relay && len(f.interfaces) == 1:
		return "Relay"
	case relay:
		return "Tunnel and relay"
	default:
		return "Tunnel"
	}
}

// dependents returns the features that stop working when one of ids does,
// including ids themselves, in catalog order.
func (c *catalog) dependents(ids []string) []*feature {
	affected := map[string]bool{}
	for _, id := range ids {
		affected[id] = true
	}
	for grown := true; grown; {
		grown = false
		for _, f := range c.Features {
			if !affected[f.ID] && slices.ContainsFunc(f.Needs, func(need string) bool { return affected[need] }) {
				affected[f.ID], grown = true, true
			}
		}
	}
	return slices.DeleteFunc(slices.Clone(c.Features), func(f *feature) bool { return !affected[f.ID] })
}

// redefined returns the ids of the features that base lists with other
// interfaces, links or evidence, or does not list.
func (c *catalog) redefined(base *catalog) []string {
	describe := func(c *catalog, f *feature) string {
		var entries []string
		for _, test := range slices.Concat(f.Proof, f.Guard) {
			name, _, _ := strings.Cut(test, "/")
			entries = append(entries, c.entry[name])
		}
		return fmt.Sprintf("%q %q", *f, entries)
	}
	before := map[string]string{}
	for _, f := range base.Features {
		before[f.ID] = describe(base, f)
	}
	var ids []string
	for _, f := range c.Features {
		if before[f.ID] != describe(c, f) {
			ids = append(ids, f.ID)
		}
	}
	return ids
}

// changedBy returns the ids of the features that the files implement or test.
// all is true when a file is shared by every feature.
func (c *catalog) changedBy(root string, files []string) (ids []string, all bool, err error) {
	for _, file := range files {
		if strings.HasPrefix(file, testsDir+"/") {
			owners, err := c.testedIn(filepath.Join(root, file))
			if err != nil {
				return nil, false, err
			}
			// A file without tests helps all of them, or holds the benchmarks.
			if len(owners) == 0 {
				return nil, true, nil
			}
			ids = append(ids, owners...)
			continue
		}
		owners := c.implementedBy(file)
		ids = append(ids, owners...)
		shared := file == "go.mod" || file == "config.toml" || strings.HasSuffix(file, ".go") && !strings.HasSuffix(file, "_test.go")
		if len(owners) == 0 && shared && !strings.HasPrefix(file, path.Dir(featuresPath)+"/") {
			return nil, true, nil
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids), false, nil
}

func (c *catalog) implementedBy(file string) []string {
	var owners []string
	for _, f := range c.Features {
		if slices.ContainsFunc(f.Code, func(path string) bool { return file == path || strings.HasPrefix(file, path+"/") }) {
			owners = append(owners, f.ID)
		}
	}
	return owners
}

func (c *catalog) testedIn(file string) ([]string, error) {
	source, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var owners []string
	for _, m := range testFunc.FindAllStringSubmatch(string(source), -1) {
		for _, f := range c.Features {
			if slices.ContainsFunc(slices.Concat(f.Proof, f.Guard), func(test string) bool {
				name, _, _ := strings.Cut(test, "/")
				return name == m[1]
			}) {
				owners = append(owners, f.ID)
			}
		}
	}
	return owners, nil
}
