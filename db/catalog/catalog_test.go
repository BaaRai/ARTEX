package catalog

import (
	"os/exec"
	"strings"
	"testing"
)

// AC1: the package is a leaf shared by the server and the tests: neither it nor the server binary depends
// on "testing", and it does not import package db or dbtest.
func TestLeafPackageAndServerBinaryDoNotDependOnTesting(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("the go tool is not on PATH")
	}
	deps := func(pkg string) []string {
		out, err := exec.Command("go", "list", "-deps", pkg).Output()
		if err != nil {
			t.Skipf("go list -deps %s failed: %v", pkg, err)
		}
		return strings.Fields(string(out))
	}
	has := func(list []string, name string) bool {
		for _, d := range list {
			if d == name {
				return true
			}
		}
		return false
	}
	for _, pkg := range []string{".", "../../cmd/artex"} {
		list := deps(pkg)
		if has(list, "testing") {
			t.Errorf("go list -deps %s contains testing", pkg)
		}
	}
	for _, d := range deps(".") {
		if strings.HasSuffix(d, "/artex/db") || strings.HasSuffix(d, "/artex/db/dbtest") {
			t.Errorf("package catalog depends on %s", d)
		}
	}
	if !has(deps("../../cmd/artex"), "github.com/mkilijanek/artex/db/catalog") {
		t.Error("the server binary does not use package catalog")
	}
}

func TestFormatDifference(t *testing.T) {
	notes := map[string]string{"index idx_a": "not valid"}
	for in, want := range map[string]string{
		"missing table t1":                "missing table t1",
		"unexpected index idx_b":          "extra index idx_b",
		"changed index idx_a":             "changed index idx_a (not valid)",
		"changed index idx_b":             "changed index idx_b",
		"unexpected index evil\nname\x1b": "extra index evil?name?",
	} {
		if got := formatDifference(in, notes); got != want {
			t.Errorf("formatDifference(%q) = %q, want %q", in, got, want)
		}
	}
}
