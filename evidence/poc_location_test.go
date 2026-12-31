package evidence

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func locationBundle(t *testing.T, loc string) *PoCBundle {
	t.Helper()
	dir := t.TempDir()
	f := &db.DBFinding{ID: 1, Name: "Open redirect", VulnClass: "open_redirect", Severity: "medium", TrafficBindings: []db.FindingTrafficBinding{
		makePoCBinding(t, dir, 1, 1, "proof", "GET", "https://app.example/authorize?next=x",
			"GET /authorize?next=x HTTP/1.1\r\nHost: app.example\r\n\r\n",
			"HTTP/1.1 302 Found\r\nLocation: "+loc+"\r\n\r\n", 302, "", nil, nil),
	}}
	b, err := BuildPoCBundle(f, New(nil, nil, dir), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPoCLocationWithTokenVerdict(t *testing.T) {
	for _, tc := range []struct{ loc, prefix string }{
		{"https://evil.example/cb?token=4f9a1c", "https://evil.example/cb"},
		{"HTTPS://evil.example/cb?token=4f9a1c", "HTTPS://evil.example/cb"},
		{"https://evil.example/café?token=4f9a1c", "https://evil.example/café"},
		{"//evil.example/cb?token=4f9a1c", "//evil.example/cb"},
		{`/\evil.example/cb?token=4f9a1c`, `/\evil.example/cb`},
		{"https://evil.example/cb#access_token=4f9a1c", "https://evil.example/cb"},
		// Credentials are never stored, so only the status is left to compare.
		{"https://app.example@evil.example/cb?token=4f9a1c", ""},
		{`/\user:pw@evil.example/cb?token=4f9a1c`, ""},
		{"https:/user:pw@evil.example/cb?token=4f9a1c", ""},
		{"https://evil.example/@user?token=4f9a1c", "https://evil.example/@user"},
	} {
		t.Run(tc.loc, func(t *testing.T) {
			b := locationBundle(t, tc.loc)
			step := b.Steps[0]
			if step.Expected.LocationPrefix != tc.prefix {
				t.Errorf("prefix = %q, want %q", step.Expected.LocationPrefix, tc.prefix)
			}
			verdict := func(loc string) string {
				res := EvaluatePoCStep(step, ObservedHTTPResponse{StatusCode: 302, Location: loc})
				v, _ := EvaluatePoCVerdict(b, []StepEvalResult{res})
				return string(v)
			}
			if v := verdict(tc.loc); v != string(PoCVerdictReproduced) {
				t.Errorf("unchanged target: verdict = %q", v)
			}
			if v := verdict("/login"); tc.prefix != "" && v != string(PoCVerdictNotReproduced) {
				t.Errorf("fixed target: verdict = %q", v)
			}
		})
	}
}

func TestReproPythonLocationOutsideASCII(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	const recorded = "https://evil.example/café?token=4f9a1c"
	script := filepath.Join(t.TempDir(), "repro.py")
	if err := os.WriteFile(script, []byte(RenderReproPython(locationBundle(t, recorded))), 0o700); err != nil {
		t.Fatal(err)
	}
	for loc, want := range map[string]int{recorded: 0, "/login": 1} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", loc)
			w.WriteHeader(http.StatusFound)
		}))
		cmd := exec.Command(python, script, "--base-url", ts.URL)
		out, _ := cmd.CombinedOutput()
		ts.Close()
		if got := cmd.ProcessState.ExitCode(); got != want {
			t.Errorf("Location %q: exit code %d, want %d\n%s", loc, got, want, out)
		}
	}
}
