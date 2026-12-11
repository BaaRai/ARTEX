package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

// linkTargetBackend is a backend whose runner allows kbRoot as an extra bind
// root, with the worker binds of the last worker it created.
func linkTargetBackend(t *testing.T, binds string) (b *DockerBackend, wsRoot, kbRoot, realKB string, workerBinds *[]string) {
	t.Helper()
	wsRoot, auditRoot, kbRoot, kb, realKB := extraBindsTestDirs(t)
	t.Setenv(EnvWorkerExtraBindRoots, kbRoot)
	t.Setenv(EnvWorkerExtraBinds, kb+binds)
	workerBinds = new([]string)
	b = newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot: wsRoot,
		AuditRoot:     auditRoot,
	}, ensureTaskBindsHandler([]mountPair{
		{Type: "bind", Source: kbRoot, Destination: kbRoot},
	}, workerBinds))
	return b, wsRoot, kbRoot, realKB, workerBinds
}

// The task workspace is writable by the task and outlives its workers. A
// symlink the task leaves on an extra bind's target path would make the daemon
// mount the bind where the link points inside the next worker (over the exec
// wrap, for instance) instead of under /workspace. When a worker is created
// again, such a bind is left out.
func TestEnsureTaskDropsExtraBindWhoseTargetIsALinkOnWorkerRecreation(t *testing.T) {
	b, wsRoot, _, realKB, workerBinds := linkTargetBackend(t, ":/workspace/kb")
	ctx := context.Background()
	workspace := filepath.Join(wsRoot, "t1") + ":/workspace:rw"

	if _, err := b.ensureTask(ctx, "t1", nil, nil); err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	if want := []string{workspace, realKB + ":/workspace/kb:ro"}; !reflect.DeepEqual(*workerBinds, want) {
		t.Fatalf("first worker Binds = %#v, want %#v", *workerBinds, want)
	}

	// The task replaces the target by a link to a system path of the worker,
	// then its worker goes away and is created again.
	if err := os.Symlink("/usr/local/bin", filepath.Join(wsRoot, "t1", "kb")); err != nil {
		t.Fatal(err)
	}
	b.tasks["t1"].workerID = ""
	*workerBinds = nil
	if _, err := b.ensureTask(ctx, "t1", nil, nil); err != nil {
		t.Fatalf("ensureTask (recreation): %v", err)
	}
	if want := []string{workspace}; !reflect.DeepEqual(*workerBinds, want) {
		t.Fatalf("recreated worker Binds = %#v, want only the workspace: the bind target is a symlink", *workerBinds)
	}

	// With the link gone and a real directory in its place, the bind is back.
	if err := os.Remove(filepath.Join(wsRoot, "t1", "kb")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(wsRoot, "t1", "kb"), 0o755); err != nil {
		t.Fatal(err)
	}
	b.tasks["t1"].workerID = ""
	if _, err := b.ensureTask(ctx, "t1", nil, nil); err != nil {
		t.Fatalf("ensureTask (second recreation): %v", err)
	}
	if want := []string{workspace, realKB + ":/workspace/kb:ro"}; !reflect.DeepEqual(*workerBinds, want) {
		t.Fatalf("worker Binds with a real target directory = %#v, want %#v", *workerBinds, want)
	}
}

// The same holds for a link on a parent of the target, also when the link
// dangles or points back into the workspace: the daemon would follow it.
func TestEnsureTaskDropsExtraBindBelowALinkedDirectory(t *testing.T) {
	for name, link := range map[string]string{
		"system path":      "/usr/local",
		"dangling":         "/nonexistent/anywhere",
		"inside workspace": "elsewhere",
	} {
		t.Run(name, func(t *testing.T) {
			b, wsRoot, _, _, workerBinds := linkTargetBackend(t, ":/workspace/refs/kb")
			taskDir := filepath.Join(wsRoot, "t1")
			if err := os.MkdirAll(filepath.Join(taskDir, "elsewhere"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(link, filepath.Join(taskDir, "refs")); err != nil {
				t.Fatal(err)
			}
			if _, err := b.ensureTask(context.Background(), "t1", nil, nil); err != nil {
				t.Fatalf("ensureTask: %v", err)
			}
			if want := []string{taskDir + ":/workspace:rw"}; !reflect.DeepEqual(*workerBinds, want) {
				t.Fatalf("worker Binds = %#v, want only the workspace: /workspace/refs is a symlink", *workerBinds)
			}
		})
	}
}

// Tasks are set up concurrently, and each setup resolves the host roots the
// extra bind policy refuses. Run under the race detector.
func TestBuildExtraBindPolicyConcurrentTasks(t *testing.T) {
	b := newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot: "/app/data/tasks",
		AuditRoot:     "/app/data/egress-audit",
		KeysRoot:      "/app/keys",
	}, selfMountsHandlerFunc([]mountPair{
		{Type: "bind", Source: "/opt/artex/data/tasks", Destination: "/app/data/tasks"},
		{Type: "bind", Source: "/opt/artex/data/egress-audit", Destination: "/app/data/egress-audit"},
		{Type: "bind", Source: "/opt/artex/keys", Destination: "/app/keys"},
	}))
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := b.buildExtraBindPolicy(context.Background())
			for _, want := range []string{"/opt/artex/data/tasks", "/opt/artex/data/egress-audit", "/opt/artex/keys"} {
				if !pathInSlice(p.refusedHostRoots, want) {
					t.Errorf("refused host roots %v miss %s", p.refusedHostRoots, want)
				}
			}
		}()
	}
	wg.Wait()
	if got := b.resolveHostKeysRoot(context.Background()); got != "/opt/artex/keys" {
		t.Fatalf("host keys root = %q, want /opt/artex/keys", got)
	}
}
