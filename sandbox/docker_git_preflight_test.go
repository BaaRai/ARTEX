package sandbox

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/gitpolicy"
)

func TestDockerGitPreflightUsesSupervisorResponse(t *testing.T) {
	const workdir = "/workspace/i42"
	want := gitpolicy.NewIncident(gitpolicy.IncidentSourceSandbox, []string{"credential.private.example.helper"}, true)
	var workdirReady atomic.Bool
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /containers/proxy/start", "POST /containers/worker/start":
			w.WriteHeader(http.StatusNotModified)
		case "POST /containers/worker/exec":
			var spec struct {
				Cmd        []string
				WorkingDir string
			}
			if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
				t.Errorf("decode exec request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if slices.Contains(spec.Cmd, "mkdir") {
				if spec.WorkingDir != "/workspace" || spec.Cmd[len(spec.Cmd)-1] != workdir {
					t.Errorf("working directory setup = %q in %q", spec.Cmd, spec.WorkingDir)
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "workdir-1"})
				return
			}
			if !workdirReady.Load() {
				t.Error("Git preflight started before the working directory was prepared")
			}
			wantCmd := []string{"/usr/local/bin/artex-exec-wrap", "--git-preflight", "--", "git", "status"}
			if spec.WorkingDir != workdir || !slices.Contains(spec.Cmd, "--landlock=enforce") ||
				len(spec.Cmd) < len(wantCmd) || !slices.Equal(spec.Cmd[len(spec.Cmd)-len(wantCmd):], wantCmd) {
				t.Errorf("preflight command = %q in %q", spec.Cmd, spec.WorkingDir)
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "preflight-1"})
		case "POST /exec/workdir-1/start":
			w.WriteHeader(http.StatusOK)
		case "GET /exec/workdir-1/json":
			workdirReady.Store(true)
			_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
		case "POST /exec/preflight-1/start":
			// Simulate an older supervisor that still includes identifying fields.
			payload := []byte(`[{"reason":"git_config_neutralized","host":"private-host","user":"private-user","cwd":"/private/path","env_names":["PRIVATE_ENV"],"parents":["private-process"],"keys":["credential.private.example.helper"],"hooks_disabled":true}]`)
			frame := make([]byte, 8+len(payload))
			frame[0] = 1
			binary.BigEndian.PutUint32(frame[4:8], uint32(len(payload)))
			copy(frame[8:], payload)
			_, _ = w.Write(frame)
		case "GET /exec/preflight-1/json":
			_, _ = w.Write([]byte(`{"ExitCode":1,"Running":false}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer fake.Close()

	b := NewDockerBackend(DockerConfig{})
	b.tasks["t1"] = &taskContainers{
		taskID: "t1", workerID: "worker", proxyID: "proxy", proxyAddr: "192.0.2.1",
		scopeHash: scopeFingerprint(nil, nil, nil),
	}
	transport := b.http.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", fake.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)

	got, err := b.Exec(context.Background(), "t1", ExecRequest{Workdir: workdir, Argv: []string{"git", "status"}})
	if err != nil || got.ExitCode != 1 || got.Stderr != "" {
		t.Fatalf("Exec = (%+v, %v)", got, err)
	}
	if len(got.GitIncidents) != 1 {
		t.Fatalf("Git preflight incidents = %+v, want one incident", got.GitIncidents)
	}
	incident := got.GitIncidents[0]
	if incident.Reason != want.Reason || incident.Source != want.Source || incident.Hooks != want.Hooks ||
		!slices.Equal(incident.Keys, want.Keys) {
		t.Fatalf("Git preflight incident = %+v, want %+v", incident, want)
	}
	payload, err := json.Marshal(incident)
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != `{"reason":"git_config_neutralized","source":"sandbox","keys":["credential"],"hooks_disabled":true}` {
		t.Fatalf("Git preflight incident retained identifying fields: %s", payload)
	}
}

func TestGitPreflightSeparatesCommandOutput(t *testing.T) {
	req := ExecRequest{Argv: []string{"git", "status"}, TimeoutMS: 5000, ExecID: "1234"}
	line := gitpolicy.IncidentDiagnostic + "\n" + gitpolicy.Sentinel + `{"reason":"git_config_neutralized","keys":["core.fsmonitor"]}`
	calls := 0
	resp, err := runWithGitPreflight(req, func(r ExecRequest) (ExecResponse, error) {
		calls++
		if r.ExecID != req.ExecID || r.TimeoutMS != req.TimeoutMS {
			t.Fatalf("lost cancellation or timeout: %+v", r)
		}
		if calls == 1 {
			if !slices.Contains(r.Argv, "--git-preflight") {
				t.Fatalf("first exec was not the supervisor: %q", r.Argv)
			}
			return ExecResponse{Stdout: "[]"}, nil
		}
		if !slices.Equal(r.Argv, req.Argv) {
			t.Fatalf("command changed: %q", r.Argv)
		}
		return ExecResponse{Stderr: line}, nil
	})
	if err != nil || calls != 2 || len(resp.GitIncidents) != 0 || resp.Stderr != line || resp.Stdout != "" {
		t.Fatalf("calls=%d response=%+v err=%v", calls, resp, err)
	}
}

func TestGitPreflightRejectsIncompleteResult(t *testing.T) {
	for _, pre := range []ExecResponse{{Stdout: "["}, {Stdout: "[]", Truncated: true}} {
		calls := 0
		_, err := runWithGitPreflight(ExecRequest{Argv: []string{"git", "status"}}, func(ExecRequest) (ExecResponse, error) {
			calls++
			return pre, nil
		})
		if err == nil || calls != 1 {
			t.Fatalf("preflight %+v: calls=%d err=%v", pre, calls, err)
		}
	}
}
