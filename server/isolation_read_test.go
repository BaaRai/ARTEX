package server

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsolationSecretReadableChecksContents(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret.key")
	if err := os.WriteFile(secret, []byte("synthetic-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !isolationSecretReadable(secret) {
		t.Fatal("a readable secret must fail isolation")
	}
	if isolationSecretReadable(filepath.Join(dir, "missing.key")) {
		t.Fatal("a missing secret is not readable")
	}
	if isolationSecretReadable(dir) {
		t.Fatal("opening a directory must not count as reading a secret")
	}
	empty := filepath.Join(dir, "empty.key")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !isolationSecretReadable(empty) {
		t.Fatal("an accessible empty secret is still readable")
	}
}
