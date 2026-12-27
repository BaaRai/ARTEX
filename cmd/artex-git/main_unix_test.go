//go:build unix

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/gitpolicy"
)

func TestNeutralizeGitDirsStderrIsFixedDiagnostic(t *testing.T) {
	gitDir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(gitDir, "config")
	if err := os.WriteFile(config, []byte("[credential \"private-subsection\"]\n\thelper =\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_PRIVATE_ENV", "private-value")
	var stderr bytes.Buffer
	if err := neutralizeGitDirs([]string{gitDir}, &stderr); err != nil {
		t.Fatal(err)
	}
	if got := stderr.String(); got != gitpolicy.IncidentDiagnostic+"\n" {
		t.Fatalf("stderr = %q, want only the fixed diagnostic", got)
	}
	stderr.Reset()
	if err := neutralizeGitDirs([]string{gitDir}, &stderr); err != nil {
		t.Fatal(err)
	}
	if stderr.Len() != 0 {
		t.Fatalf("clean repository emitted an incident: %q", stderr.String())
	}
}
