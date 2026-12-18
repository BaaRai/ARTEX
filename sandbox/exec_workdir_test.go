package sandbox

import (
	"bytes"
	"context"
	"encoding/binary"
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
	if got := strings.Join(execCmd(mkdir), " "); got != "/usr/local/bin/artex-exec-wrap --landlock=enforce 8000 -- mkdir -p -- /workspace/i8" {
		t.Fatalf("first exec Cmd = %q, want the mkdir wrapped under the default enforce policy", got)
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

// A workdir that only looks like it is under /workspace must never get a
// directory created outside it, and the real command must not run either:
// the exec fails closed before any exec create reaches Docker.
func TestExecRejectsWorkdirOutsideWorkspace(t *testing.T) {
	for _, workdir := range []string{"/workspace/../tmp/foo", "/workspace/i8/../../tmp/foo", "/tmp/foo"} {
		f := &fakeDocker{}
		b := newFakeDockerBackend(t, f)
		tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
		tc.scopeHash = scopeFingerprint(nil, nil, nil)

		_, err := b.Exec(context.Background(), "t1", ExecRequest{
			Argv:      []string{"true"},
			Workdir:   workdir,
			TimeoutMS: 1000,
		})
		if err == nil {
			t.Fatalf("workdir %q: Exec reported success for a path outside /workspace", workdir)
		}
		if !strings.Contains(err.Error(), "outside /workspace") {
			t.Fatalf("workdir %q: error does not say the path is outside /workspace: %v", workdir, err)
		}
		if len(f.execCreates) != 0 {
			t.Fatalf("workdir %q: %d exec creates reached Docker, want none", workdir, len(f.execCreates))
		}
	}
}

// The mkdir argv carries the cleaned path, so redundant separators and dot
// segments in the requested workdir do not reach the worker as-is.
func TestExecMkdirUsesCleanedWorkdir(t *testing.T) {
	f := &fakeDocker{}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	if _, err := b.Exec(context.Background(), "t1", ExecRequest{
		Argv:      []string{"true"},
		Workdir:   "/workspace//i8/./sub/../sub2",
		TimeoutMS: 1000,
	}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if len(f.execCreates) != 2 {
		t.Fatalf("expected a mkdir exec plus the real exec, got %d exec creates", len(f.execCreates))
	}
	if got := strings.Join(execCmd(f.execCreates[0]), " "); got != "/usr/local/bin/artex-exec-wrap --landlock=enforce 8000 -- mkdir -p -- /workspace/i8/sub2" {
		t.Fatalf("first exec Cmd = %q, want the wrapped mkdir of the cleaned path", got)
	}
}

// An error response from the mkdir exec inspect must surface as the HTTP
// status, not as a made-up exit code, and the real command must not run.
func TestExecMkdirInspectErrorReportsHTTPStatus(t *testing.T) {
	f := &fakeDocker{inspectCode: 500, inspectBody: `{"message":"inspect boom"}`}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	_, err := b.Exec(context.Background(), "t1", ExecRequest{
		Argv:      []string{"true"},
		Workdir:   "/workspace/i8",
		TimeoutMS: 1000,
	})
	if err == nil {
		t.Fatal("Exec reported success although the mkdir inspect failed")
	}
	if !strings.Contains(err.Error(), "HTTP 500") || !strings.Contains(err.Error(), "inspect boom") {
		t.Fatalf("error does not report the inspect HTTP status and body: %v", err)
	}
	if strings.Contains(err.Error(), "exited -1") {
		t.Fatalf("error masks the HTTP failure as an exit code: %v", err)
	}
	if len(f.execCreates) != 1 {
		t.Fatalf("real command ran after a failed mkdir inspect: %d exec creates", len(f.execCreates))
	}
}

// The mkdir that prepares the workdir is a write performed on the task's
// behalf, so it must run under the same filesystem policy as the command
// itself: a bare mkdir would follow a task-writable symlink out of
// /workspace and create the directory in worker-local storage the policy
// protects (for example /dev/shm). The setup exec therefore goes through
// artex-exec-wrap with the same mode and path grants as the real exec.
func TestExecWorkdirMkdirRunsUnderLandlockPolicy(t *testing.T) {
	for _, mode := range []string{LandlockEnforce, LandlockRequired, LandlockOff} {
		f := &fakeDocker{}
		b := newFakeDockerBackendWithConfig(t, DockerConfig{Landlock: mode}, f)
		tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
		tc.scopeHash = scopeFingerprint(nil, nil, nil)

		if _, err := b.Exec(context.Background(), "t1", ExecRequest{
			Argv:       []string{"true"},
			Workdir:    "/workspace/i8",
			TimeoutMS:  1000,
			PathGrants: []PathGrant{{Path: "/srv/data", Access: PathGrantWrite}},
		}); err != nil {
			t.Fatalf("mode %s: Exec: %v", mode, err)
		}
		if len(f.execCreates) != 2 {
			t.Fatalf("mode %s: expected a mkdir exec plus the real exec, got %d exec creates", mode, len(f.execCreates))
		}
		want := "/usr/local/bin/artex-exec-wrap --landlock=" + mode + " --allow-write=/srv/data 8000 -- mkdir -p -- /workspace/i8"
		if got := strings.Join(execCmd(f.execCreates[0]), " "); got != want {
			t.Fatalf("mode %s: mkdir exec Cmd = %q, want %q", mode, got, want)
		}
		if got := strings.Join(execCmd(f.execCreates[1]), " "); !strings.Contains(got, "--landlock="+mode+" --allow-write=/srv/data") {
			t.Fatalf("mode %s: real exec Cmd = %q, want the same policy flags as the mkdir", mode, got)
		}
	}
}

// With ARTEX_LANDLOCK=required and no enforceable policy, artex-exec-wrap
// refuses before running its argv. Because the mkdir itself goes through
// the wrapper, that refusal happens before any directory is created: the
// setup write is never committed and the real command never runs. The
// wrapper's refusal must reach the caller, not a bare exit code.
func TestExecWorkdirMkdirRequiredRefusalFailsBeforeCommand(t *testing.T) {
	refusal := "artex-exec-wrap: refusing to run the command: cannot enforce the filesystem policy (landlock: not supported by this kernel)\n"
	var stream bytes.Buffer
	stream.Write([]byte{2, 0, 0, 0})
	_ = binary.Write(&stream, binary.BigEndian, uint32(len(refusal)))
	stream.WriteString(refusal)
	f := &fakeDocker{execExitCode: 126, execStream: stream.Bytes()}
	b := newFakeDockerBackendWithConfig(t, DockerConfig{Landlock: LandlockRequired}, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.scopeHash = scopeFingerprint(nil, nil, nil)

	_, err := b.Exec(context.Background(), "t1", ExecRequest{
		Argv:      []string{"true"},
		Workdir:   "/workspace/i8",
		TimeoutMS: 1000,
	})
	if err == nil {
		t.Fatal("Exec reported success although the required policy refused the mkdir")
	}
	if !strings.Contains(err.Error(), "refusing to run the command") {
		t.Fatalf("error does not carry the wrapper refusal: %v", err)
	}
	if len(f.execCreates) != 1 {
		t.Fatalf("real command ran after the policy refused the mkdir: %d exec creates", len(f.execCreates))
	}
	if got := strings.Join(execCmd(f.execCreates[0]), " "); !strings.Contains(got, "--landlock=required") {
		t.Fatalf("mkdir exec Cmd = %q, want it wrapped with --landlock=required", got)
	}
}
