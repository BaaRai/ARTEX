package sandbox

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

type landlockModeBackend struct {
	stubTaskIDBackend
	mode string
}

func (s *landlockModeBackend) LandlockMode() string { return s.mode }

func TestRunnerHealthLandlockMode(t *testing.T) {
	for _, tc := range []struct {
		name    string
		backend Backend
		want    string
	}{
		{"no mode reporter", &stubTaskIDBackend{}, `""`},
		{"off", &landlockModeBackend{mode: "off"}, `"off"`},
		{"enforce", &landlockModeBackend{mode: "enforce"}, `"enforce"`},
		{"required", &landlockModeBackend{mode: "required"}, `"required"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs := &RunnerServer{backend: tc.backend}
			rec := httptest.NewRecorder()
			rs.handleHealth(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("health status = %d", rec.Code)
			}
			var raw map[string]json.RawMessage
			if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
				t.Fatal(err)
			}
			if got := string(raw["landlock_mode"]); got != tc.want {
				t.Errorf("mode = %s, want %s", got, tc.want)
			}
			if v, ok := raw["landlock_enforcement"]; ok {
				t.Errorf("unexpected worker enforcement claim %s", v)
			}
		})
	}
}

func TestRunnerHealthExecDir(t *testing.T) {
	for dir, want := range map[string]string{"": "", "/nix/store": `"/nix/store"`} {
		rs := &RunnerServer{backend: &execDirBackend{dir: dir}}
		rec := httptest.NewRecorder()
		rs.handleHealth(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		if got := string(raw["landlock_exec_dir"]); got != want {
			t.Errorf("landlock_exec_dir = %s, want %s", got, want)
		}
	}
}

type execDirBackend struct {
	stubTaskIDBackend
	dir string
}

func (s *execDirBackend) LandlockExecDir() string { return s.dir }
