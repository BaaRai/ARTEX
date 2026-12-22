package sandbox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

type stubTaskIDBackend struct {
	ids []string
}

func (s *stubTaskIDBackend) Ping(context.Context) error           { return nil }
func (s *stubTaskIDBackend) Recover(context.Context) (int, error) { return len(s.ids), nil }
func (s *stubTaskIDBackend) WorkerCount() int                     { return len(s.ids) }
func (s *stubTaskIDBackend) TaskIDs() []string                    { return append([]string(nil), s.ids...) }
func (s *stubTaskIDBackend) Exec(context.Context, string, ExecRequest) (ExecResponse, error) {
	return ExecResponse{}, nil
}
func (s *stubTaskIDBackend) CancelExec(context.Context, string, string) error { return nil }
func (s *stubTaskIDBackend) Kill(context.Context, string) error               { return nil }
func (s *stubTaskIDBackend) Delete(context.Context, string) error             { return nil }

func TestRunnerHealthReportsTrackedTaskIDs(t *testing.T) {
	b := &stubTaskIDBackend{ids: []string{"12", "42", "retest-9"}}
	rs, err := NewRunnerServer("tok-health-test", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	req.Header.Set("Authorization", "Bearer tok-health-test")
	rec := httptest.NewRecorder()
	rs.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.OK || !got.Docker || got.CaptureReturnProxy || got.Workers != 3 {
		t.Fatalf("unexpected health: %+v", got)
	}
	want := []string{"12", "42", "retest-9"}
	if !reflect.DeepEqual(got.TaskIDs, want) {
		t.Fatalf("TaskIDs=%v want %v", got.TaskIDs, want)
	}
}

func TestRunnerHealthRequiresVerifiedCaptureReturnProxyImage(t *testing.T) {
	t.Run("daemon unavailable", func(t *testing.T) {
		backend := NewDockerBackend(DockerConfig{SocketPath: t.TempDir() + "/missing.sock"})
		rs := &RunnerServer{backend: backend}
		rec := httptest.NewRecorder()
		rs.handleHealth(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
		var got HealthResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusConflict || got.CaptureReturnProxy {
			t.Fatalf("status=%d capture_return_proxy=%t; an unreachable image cannot prove routing support", rec.Code, got.CaptureReturnProxy)
		}
	})
	t.Run("no capture upstream", func(t *testing.T) {
		backend, _ := newCaptureBackend(t, &captureDocker{}, "")
		rs := &RunnerServer{backend: backend}
		rec := httptest.NewRecorder()
		rs.handleHealth(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
		var got HealthResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusOK || got.CaptureReturnProxy {
			t.Fatalf("status=%d capture_return_proxy=%t; routing requires a configured capture upstream", rec.Code, got.CaptureReturnProxy)
		}
	})
	for _, tc := range []struct {
		name   string
		legacy bool
		want   bool
	}{{"current proxy image", false, true}, {"legacy proxy image", true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			backend, _ := newCaptureBackend(t, &captureDocker{legacyProxyImage: tc.legacy}, "artex:8788")
			rs := &RunnerServer{backend: backend}
			rec := httptest.NewRecorder()
			rs.handleHealth(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
			var got HealthResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if rec.Code != http.StatusOK || got.CaptureReturnProxy != tc.want {
				t.Fatalf("status=%d capture_return_proxy=%t, want %t", rec.Code, got.CaptureReturnProxy, tc.want)
			}
		})
	}
}

func TestDockerAndKubeBackendTaskIDsSorted(t *testing.T) {
	db := &DockerBackend{
		tasks: map[string]*taskContainers{
			"99":       {},
			"12":       {},
			"retest-1": {},
		},
	}
	want := []string{"12", "99", "retest-1"}
	if got := db.TaskIDs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("DockerBackend.TaskIDs()=%v want %v", got, want)
	}

	kb := &KubernetesBackend{
		tasks: map[string]*kubeTask{
			"99":       {},
			"12":       {},
			"retest-1": {},
		},
	}
	if got := kb.TaskIDs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("KubernetesBackend.TaskIDs()=%v want %v", got, want)
	}
}
