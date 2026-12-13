package server

// Package structure guards. The line register and the layer exceptions live in
// docs/ARCHITECTURE.md ("Package structure register" and "Layer rules") and are
// read from there; the layer lists themselves are lowLevel and highLevel below.
// The guards look at production imports. Packages in neither layer list, and
// external test packages (package x_test), are not constrained.

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const archDoc = "../docs/ARCHITECTURE.md"

const internalPrefix = "github.com/Autumn-27/artex"

// rootSkipDirs hold no Go packages of this module (frontend, build output,
// runtime data). They are skipped at the module root only; node_modules,
// testdata and hidden directories are skipped at any depth.
var rootSkipDirs = map[string]bool{"web": true, "dist": true, "data": true, "vendor": true}

type pkgInfo struct {
	dir         string // module-relative, e.g. "server" or "traffic/hookvm"
	prodLines   int
	testLines   int
	imports     map[string]bool // internal imports of the production files
	testImports map[string]bool // internal imports of the in-package test files
}

// walkPackages parses every .go file of the module once (whatever its build
// tags, so a tag cannot hide a dependency) and returns the line census and the
// internal import graph, keyed by module-relative directory. External test
// packages (package x_test) count as test lines but are not part of package x,
// so their imports stay out of the graph.
func walkPackages(t *testing.T) map[string]*pkgInfo {
	t.Helper()
	root := ".."
	out := map[string]*pkgInfo{}
	fset := token.NewFileSet()
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			name := info.Name()
			if path != root && (strings.HasPrefix(name, ".") || name == "node_modules" || name == "testdata" ||
				(rootSkipDirs[name] && filepath.Dir(path) == root)) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		file, perr := parser.ParseFile(fset, path, body, parser.ImportsOnly|parser.SkipObjectResolution)
		if perr != nil {
			t.Errorf("parse %s: %v", path, perr)
			return nil
		}
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		dir := filepath.ToSlash(rel)
		p := out[dir]
		if p == nil {
			p = &pkgInfo{dir: dir, imports: map[string]bool{}, testImports: map[string]bool{}}
			out[dir] = p
		}
		n := 0
		for _, line := range strings.Split(string(body), "\n") {
			if strings.TrimSpace(line) != "" {
				n++
			}
		}
		isTest := strings.HasSuffix(path, "_test.go")
		if isTest {
			p.testLines += n
		} else {
			p.prodLines += n
		}
		if strings.HasSuffix(file.Name.Name, "_test") {
			return nil
		}
		into := p.imports
		if isTest {
			into = p.testImports
		}
		for _, imp := range file.Imports {
			q := strings.Trim(imp.Path.Value, `"`)
			if strings.HasPrefix(q, internalPrefix+"/") {
				into[strings.TrimPrefix(q, internalPrefix+"/")] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	return out
}

// docSection returns the part of docs/ARCHITECTURE.md from the given heading up
// to the next heading of the same or a higher level.
func docSection(t *testing.T, heading string) string {
	t.Helper()
	raw, err := os.ReadFile(archDoc)
	if err != nil {
		t.Fatalf("read %s: %v", archDoc, err)
	}
	doc := strings.ReplaceAll(string(raw), "\r\n", "\n")
	start := strings.Index(doc, "\n"+heading+"\n")
	if start < 0 {
		t.Fatalf("%s has no %q section", archDoc, heading)
	}
	section := doc[start+1:]
	next := regexp.MustCompile(`\n#{2,3} `).FindStringIndex(section[len(heading):])
	if next != nil {
		section = section[:len(heading)+next[0]]
	}
	return section
}

// TestPackageLineBudget keeps the register honest: the recorded line count must
// stay within driftTolerance of the real one, and no listed package may grow
// past its budget. Growing past it means splitting the package or recording a
// new budget, with the reason, in the same commit.
func TestPackageLineBudget(t *testing.T) {
	pkgs := walkPackages(t)
	section := docSection(t, "### Package structure register")
	rowRe := regexp.MustCompile("(?m)^\\|\\s*`([^`]+)`\\s*\\|\\s*(\\d+)\\s*\\|\\s*(\\d+)\\s*\\|\\s*$")
	rows := rowRe.FindAllStringSubmatch(section, -1)
	tableLines := regexp.MustCompile("(?m)^\\|\\s*`").FindAllStringIndex(section, -1)
	if len(rows) != len(tableLines) || len(rows) == 0 {
		t.Fatalf("parsed %d of %d register rows; every row must read | `package` | count | budget |", len(rows), len(tableLines))
	}
	const driftTolerance = 500
	for _, r := range rows {
		name := r[1]
		recorded, _ := strconv.Atoi(r[2])
		budget, _ := strconv.Atoi(r[3])
		p, ok := pkgs[name]
		if !ok {
			t.Errorf("register lists %q, which is not a package of this module", name)
			continue
		}
		if d := p.prodLines - recorded; d > driftTolerance || -d > driftTolerance {
			t.Errorf("%s: register records %d production lines, the code has %d (%+d, tolerance %d); update the register",
				name, recorded, p.prodLines, d, driftTolerance)
		}
		if p.prodLines > budget {
			t.Errorf("%s: %d production lines, over its budget of %d; split the package or record a new budget with the reason",
				name, p.prodLines, budget)
		}
	}
}

// TestOnlyCmdImportsServer: server is the composition root. A domain package
// that imports it would turn the dependency arrow around.
func TestOnlyCmdImportsServer(t *testing.T) {
	for dir, p := range walkPackages(t) {
		if p.imports["server"] && !strings.HasPrefix(dir, "cmd/") {
			t.Errorf("%s imports server; only cmd/* may import the composition root", dir)
		}
	}
}

// lowLevel packages never import highLevel ones, except for the exceptions
// listed under "Layer rules" in docs/ARCHITECTURE.md.
var lowLevel = []string{
	"archivestore", "config", "db", "egress", "guard", "intercept", "knowledge",
	"llmrec", "notify", "report", "sharedbrowser", "traffic/hookvm", "traffic/rewrite",
}

var highLevel = []string{
	"agent", "chatbridge", "llmpool", "mcphttp", "sandbox", "server", "sidequestion", "traffic",
}

func TestLayerDirection(t *testing.T) {
	pkgs := walkPackages(t)
	exceptions := map[string]bool{}
	exRe := regexp.MustCompile("(?m)^-\\s*`([^`]+)`\\s*(?:→|->)\\s*`([^`]+)`")
	for _, m := range exRe.FindAllStringSubmatch(docSection(t, "### Layer rules"), -1) {
		exceptions[m[1]+" -> "+m[2]] = true
	}
	high := map[string]bool{}
	for _, h := range highLevel {
		high[h] = true
		if pkgs[h] == nil || pkgs[h].prodLines == 0 {
			t.Errorf("highLevel lists %q, which has no production code in this module", h)
		}
	}
	for _, low := range lowLevel {
		p := pkgs[low]
		if p == nil || p.prodLines == 0 {
			t.Errorf("lowLevel lists %q, which has no production code in this module", low)
			continue
		}
		for dep := range p.imports {
			if high[dep] && !exceptions[low+" -> "+dep] {
				t.Errorf("%s imports %s: a low-level package imports a high-level one without a registered exception", low, dep)
			}
		}
	}
}

// TestNoImportCycles reports every cycle between production imports, and every
// in-package test import that reaches back to the package under test (Go's
// "import cycle not allowed in test"). Unlike the compiler, it also sees files
// behind build tags the current platform does not build.
func TestNoImportCycles(t *testing.T) {
	pkgs := walkPackages(t)
	deps := func(node string) []string {
		var ds []string
		if p := pkgs[node]; p != nil {
			for d := range p.imports {
				ds = append(ds, d)
			}
		}
		sort.Strings(ds)
		return ds
	}
	const (
		white = iota
		grey
		black
	)
	color := map[string]int{}
	var path []string
	var visit func(string)
	visit = func(node string) {
		color[node] = grey
		path = append(path, node)
		for _, dep := range deps(node) {
			switch color[dep] {
			case grey:
				i := len(path) - 1
				for i > 0 && path[i] != dep {
					i--
				}
				t.Errorf("import cycle: %s", strings.Join(append(append([]string{}, path[i:]...), dep), " -> "))
			case white:
				visit(dep)
			}
		}
		path = path[:len(path)-1]
		color[node] = black
	}
	var nodes []string
	for node := range pkgs {
		nodes = append(nodes, node)
	}
	sort.Strings(nodes)
	for _, node := range nodes {
		if color[node] == white {
			visit(node)
		}
	}

	reaches := func(from, to string) bool {
		seen := map[string]bool{}
		stack := []string{from}
		for len(stack) > 0 {
			n := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if n == to {
				return true
			}
			if seen[n] {
				continue
			}
			seen[n] = true
			stack = append(stack, deps(n)...)
		}
		return false
	}
	for _, node := range nodes {
		var timps []string
		for d := range pkgs[node].testImports {
			timps = append(timps, d)
		}
		sort.Strings(timps)
		for _, d := range timps {
			if reaches(d, node) {
				t.Errorf("import cycle in tests: %s's tests import %s, which imports %s", node, d, node)
			}
		}
	}
}
