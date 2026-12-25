package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLISelfCheck(t *testing.T) {
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "out.json")
	mdPath := filepath.Join(dir, "out.md")

	var out, errOut bytes.Buffer
	code := run([]string{"--self-check", "--out-json", jsonPath, "--out-md", mdPath}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%s)", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Self-check OK: empty-run verdict verified as INSUFFICIENT") {
		t.Fatalf("unexpected stdout:\n%s", out.String())
	}
	if _, err := os.Stat(jsonPath); err != nil {
		t.Fatalf("json report missing: %v", err)
	}
	if _, err := os.Stat(mdPath); err != nil {
		t.Fatalf("md report missing: %v", err)
	}
}

func TestCLIEmptyJSONLReturnsInsufficientExitCode3(t *testing.T) {
	dir := t.TempDir()
	emptyPath := filepath.Join(dir, "empty.jsonl")
	if err := os.WriteFile(emptyPath, []byte("# no runs yet\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	code := run([]string{"--mode", "jsonl", "--input", emptyPath}, &out, &errOut)
	if code != 3 {
		t.Fatalf("exit code = %d, want 3 (INSUFFICIENT); stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "INSUFFICIENT") {
		t.Fatalf("stdout missing INSUFFICIENT:\n%s", out.String())
	}
}
