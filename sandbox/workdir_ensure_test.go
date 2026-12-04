package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

// TestEnsureWorkdirCreatesRunSubdir is the regression guard for the exec
// "chdir to cwd (\"/workspace/main\") ... no such file or directory" (exit 127)
// failure: the runner pre-creates only the task root, so a per-run working
// directory such as /workspace/main (planner) or /workspace/iNN (worker) must be
// created under localTaskDir before an exec chdirs into it.
func TestEnsureWorkdirCreatesRunSubdir(t *testing.T) {
	wsRoot := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: wsRoot, HostWorkspaceRoot: wsRoot})
	const taskID = "1"

	for _, workdir := range []string{"/workspace/main", "/workspace/i42"} {
		if err := b.ensureWorkdir(taskID, workdir); err != nil {
			t.Fatalf("ensureWorkdir(%q) returned error: %v", workdir, err)
		}
		rel := workdir[len("/workspace/"):]
		dir := filepath.Join(wsRoot, taskID, rel)
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("expected %s to exist after ensureWorkdir(%q): %v", dir, workdir, err)
		}
		if !info.IsDir() {
			t.Fatalf("%s exists but is not a directory", dir)
		}
	}
}

// TestEnsureWorkdirMountRootIsNoop verifies the bind-mount root /workspace (which
// always exists) needs no subdirectory and is never turned into a stray path.
func TestEnsureWorkdirMountRootIsNoop(t *testing.T) {
	wsRoot := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: wsRoot, HostWorkspaceRoot: wsRoot})

	for _, workdir := range []string{"/workspace", "/workspace/", ""} {
		if err := b.ensureWorkdir("1", workdir); err != nil {
			t.Fatalf("ensureWorkdir(%q) returned error: %v", workdir, err)
		}
	}
	// Only the task root (created on demand) may appear; no bare "workspace"
	// child or similar stray entry.
	if entries, err := os.ReadDir(filepath.Join(wsRoot, "1")); err == nil {
		if len(entries) != 0 {
			t.Fatalf("expected no subdirectories for mount-root workdir, got %v", entries)
		}
	}
}

// TestEnsureWorkdirRejectsTraversal verifies a workdir that is not a genuine
// subpath of /workspace never creates anything outside the task tree.
func TestEnsureWorkdirRejectsTraversal(t *testing.T) {
	wsRoot := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: wsRoot, HostWorkspaceRoot: wsRoot})

	for _, workdir := range []string{"/workspace/../escape", "/etc", "/workspace/.."} {
		if err := b.ensureWorkdir("1", workdir); err != nil {
			t.Fatalf("ensureWorkdir(%q) returned error: %v", workdir, err)
		}
	}
	if _, err := os.Stat(filepath.Join(wsRoot, "escape")); !os.IsNotExist(err) {
		t.Fatalf("traversal workdir created a directory outside the task tree: err=%v", err)
	}
}
