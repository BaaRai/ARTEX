package agent

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// auditDocExternalTests are tests the audit report cites that live outside this
// repository (in the Norma module), so the scan below cannot find them.
var auditDocExternalTests = map[string]bool{
	"TestSearchClientRefusesCredentialRedirect": true,
}

// TestAgenticAuditDocTestsExist keeps the evidence column of
// docs/agentic-attack-audit.md honest: every `TestName` it cites must still be
// declared in a _test.go file of this repository.
func TestAgenticAuditDocTestsExist(t *testing.T) {
	root := filepath.Join("..")
	doc, err := os.ReadFile(filepath.Join(root, "docs", "agentic-attack-audit.md"))
	if err != nil {
		t.Skipf("audit report not present: %v", err)
	}
	cited := map[string]bool{}
	for _, m := range regexp.MustCompile("`(Test[A-Za-z0-9_]+)`").FindAllStringSubmatch(string(doc), -1) {
		cited[m[1]] = true
	}
	if len(cited) < 10 {
		t.Fatalf("expected the report to cite many tests, found %d", len(cited))
	}
	declared := map[string]bool{}
	decl := regexp.MustCompile(`(?m)^func (Test[A-Za-z0-9_]+)\(`)
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules") {
			return fs.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		for _, m := range decl.FindAllStringSubmatch(string(b), -1) {
			declared[m[1]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for name := range cited {
		if !declared[name] && !auditDocExternalTests[name] {
			t.Errorf("docs/agentic-attack-audit.md cites %s, which is not declared in any _test.go file", name)
		}
	}
}
