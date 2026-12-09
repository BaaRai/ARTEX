package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWorkerLocalWorkdir(t *testing.T) {
	root := filepath.Join(string(os.PathSeparator)+"app", "data", "tasks", "t1")
	cases := []struct {
		name    string
		workdir string
		want    string
		wantErr bool
	}{
		{"root maps to empty (always exists)", "/workspace", "", false},
		{"per-intent subdir is created under the task root", "/workspace/i4083", filepath.Join(root, "i4083"), false},
		{"nested subdir", "/workspace/i4083/sub", filepath.Join(root, "i4083", "sub"), false},
		{"traversal is rejected", "/workspace/../etc", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := workerLocalWorkdir(root, tc.workdir)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got %q", tc.workdir, got)
				}
				if !errors.Is(err, ErrBadRequest) {
					t.Fatalf("expected ErrBadRequest, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.workdir, err)
			}
			if got != tc.want {
				t.Fatalf("workerLocalWorkdir(%q) = %q, want %q", tc.workdir, got, tc.want)
			}
		})
	}
}

// Regression: the per-intent workdir the agent requests (agent.containerWorkdir
// returns /workspace/i<intentID>) must map to a creatable path under the task root,
// so the runner can mkdir it before Docker chdir's in. Without it, every worker
// exec died at container start with `chdir to cwd "...": no such file or directory`.
func TestWorkerLocalWorkdirIsCreatable(t *testing.T) {
	root := t.TempDir()
	localWD, err := workerLocalWorkdir(root, "/workspace/i4083")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(localWD, 0o775); err != nil {
		t.Fatalf("mkdir %s: %v", localWD, err)
	}
	if fi, err := os.Stat(localWD); err != nil || !fi.IsDir() {
		t.Fatalf("expected %s to be a directory: %v", localWD, err)
	}
}
