//go:build unix

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProcScanNeedsReadableStatus(t *testing.T) {
	dir := t.TempDir()
	if _, err := findProcessesByUID(filepath.Join(dir, "missing"), 10001, 42); err == nil {
		t.Fatal("missing process table accepted")
	}
	pid := filepath.Join(dir, "123")
	if err := os.Mkdir(pid, 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, status string
		count        int
		wantErr      bool
	}{
		{name: "owned", status: "State: S (sleeping)\nUid: 10001 10001 10001 10001\n", count: 1},
		{name: "zombie", status: "State: Z (zombie)\nUid: 10001 10001 10001 10001\n"},
		{name: "missing uid", status: "State: R (running)\n", wantErr: true},
		{name: "malformed uid", status: "State: R (running)\nUid: ? 1 1 1\n", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(pid, "status"), []byte(tc.status), 0600); err != nil {
				t.Fatal(err)
			}
			pids, err := findProcessesByUID(dir, 10001, 42)
			if (err != nil) != tc.wantErr || len(pids) != tc.count {
				t.Fatalf("pids=%v, err=%v", pids, err)
			}
		})
	}
}
