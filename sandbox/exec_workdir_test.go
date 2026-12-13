package sandbox

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func execCmd(create map[string]any) []string {
	raw, _ := create["Cmd"].([]any)
	cmd := make([]string, 0, len(raw))
	for _, v := range raw {
		s, _ := v.(string)
		cmd = append(cmd, s)
	}
	return cmd
}

// Per-intent /workspace/iN directories do not exist until something creates
// them, and Docker fails the exec create with an OCI chdir error when the
// requested working directory is missing. The runner must create the
// directory inside the worker before the real command runs.
func TestExecCreatesPerIntentWorkdirBeforeCommand(t *testing.T) {
	f := &fakeDocker{}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	res, err := b.Exec(context.Background(), "t1", ExecRequest{
		Argv:      []string{"true"},
		Workdir:   "/workspace/i8",
		TimeoutMS: 1000,
	})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit code = %d", res.ExitCode)
	}
	if len(f.execCreates) != 2 {
		t.Fatalf("expected a mkdir exec plus the real exec, got %d exec creates", len(f.execCreates))
	}
	mkdir := f.execCreates[0]
	if got := strings.Join(execCmd(mkdir), " "); got != "mkdir -p /workspace/i8" {
		t.Fatalf("first exec Cmd = %q, want mkdir -p /workspace/i8", got)
	}
	if mkdir["WorkingDir"] != "/workspace" {
		t.Fatalf("mkdir WorkingDir = %v, want /workspace", mkdir["WorkingDir"])
	}
	if mkdir["User"] != fmt.Sprintf("%d:%d", WorkerUID, WorkerGID) {
		t.Fatalf("mkdir User = %v, want %d:%d", mkdir["User"], WorkerUID, WorkerGID)
	}
	real := f.execCreates[1]
	if real["WorkingDir"] != "/workspace/i8" {
		t.Fatalf("real exec WorkingDir = %v, want /workspace/i8", real["WorkingDir"])
	}
	if cmd := execCmd(real); len(cmd) == 0 || cmd[len(cmd)-1] != "true" {
		t.Fatalf("real exec Cmd = %v, want it to end with the requested argv", cmd)
	}
}

// The shared /workspace root always exists, so no mkdir exec should run for
// it (and the MCP bridge path keeps its single exec).
func TestExecSkipsMkdirForWorkspaceRoot(t *testing.T) {
	for _, workdir := range []string{"", "/workspace"} {
		f := &fakeDocker{}
		b := newFakeDockerBackend(t, f)
		tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
		tc.scopeHash = scopeFingerprint(nil, nil, nil)

		if _, err := b.Exec(context.Background(), "t1", ExecRequest{
			Argv:      []string{"true"},
			Workdir:   workdir,
			TimeoutMS: 1000,
		}); err != nil {
			t.Fatalf("workdir %q: Exec: %v", workdir, err)
		}
		if len(f.execCreates) != 1 {
			t.Fatalf("workdir %q: expected exactly 1 exec create, got %d", workdir, len(f.execCreates))
		}
	}
}

// A mkdir that Docker refuses must fail the exec closed: the real command
// never runs, and the worker is left alone (no cleanup delete).
func TestExecFailsClosedWhenMkdirFails(t *testing.T) {
	f := &fakeDocker{failExecCreateAt: 1}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	_, err := b.Exec(context.Background(), "t1", ExecRequest{
		Argv:      []string{"true"},
		Workdir:   "/workspace/i8",
		TimeoutMS: 1000,
	})
	if err == nil {
		t.Fatal("Exec reported success although the workdir mkdir failed")
	}
	if !strings.Contains(err.Error(), "/workspace/i8") {
		t.Fatalf("error does not name the missing workdir: %v", err)
	}
	if len(f.execCreates) != 1 {
		t.Fatalf("real command ran after a failed mkdir: %d exec creates", len(f.execCreates))
	}
	if tc.workerID != "worker-1" || f.seen("DELETE /containers/worker-1") {
		t.Fatal("failed mkdir removed or lost the worker")
	}
}
