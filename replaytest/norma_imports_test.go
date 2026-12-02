package replaytest

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// normaImportAllow lists the replay test files that import the Norma SDK directly. Every other
// file of this package and every server scenario file talks to the SDK only through ARTEX code.
// An entry that no longer imports the SDK fails the test, so the list cannot go stale.
var normaImportAllow = map[string]string{
	"scenario_many_tools_test.go":                "the tool-augment hook is typed with the SDK tool",
	"../server/scenario_provider_faults_test.go": "the fault scenarios build SDK llm requests and read the SDK transcript",
}

const normaImportPrefix = "github.com/mkilijanek/Norma"

func TestNormaImportsAreLimitedToTheAllowList(t *testing.T) {
	var files []string
	for _, pattern := range []string{"*.go", "../server/scenario_*_test.go"} {
		m, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatalf("glob %s: %v", pattern, err)
		}
		files = append(files, m...)
	}
	if len(files) == 0 {
		t.Fatal("no files found to check")
	}
	sort.Strings(files)

	fset := token.NewFileSet()
	importing := map[string]bool{}
	for _, f := range files {
		af, err := parser.ParseFile(fset, f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse imports of %s: %v", f, err)
		}
		for _, imp := range af.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("%s: import path %s: %v", f, imp.Path.Value, err)
			}
			if path == normaImportPrefix || strings.HasPrefix(path, normaImportPrefix+"/") {
				importing[f] = true
				if _, ok := normaImportAllow[f]; !ok {
					t.Errorf("%s imports %s; replay test files must not import the SDK directly", f, path)
				}
			}
		}
	}
	for f, reason := range normaImportAllow {
		if !importing[f] {
			t.Errorf("%s is on the allow-list (%s) but no longer imports the SDK; remove the entry", f, reason)
		}
	}
}
