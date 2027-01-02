package evidence

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func locationBundle(t *testing.T, origin, loc string) *PoCBundle {
	t.Helper()
	dir := t.TempDir()
	f := &db.DBFinding{ID: 1, Name: "Open redirect", VulnClass: "open_redirect", Severity: "medium", TrafficBindings: []db.FindingTrafficBinding{
		makePoCBinding(t, dir, 1, 1, "proof", "GET", origin+"/authorize?next=x",
			"GET /authorize?next=x HTTP/1.1\r\nHost: "+strings.SplitN(origin, "//", 2)[1]+"\r\n\r\n",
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
		// Credentials are not stored, so only the status is left to compare.
		{"https://app.example@evil.example/cb?token=4f9a1c", ""},
		{`/\user:pw@evil.example/cb?token=4f9a1c`, ""},
		{"https:/user:pw@evil.example/cb?token=4f9a1c", ""},
		{`/\user:pw@evil.example/cb`, ""},
		{"ftp:/user:pw@evil.example/cb?token=4f9a1c", ""},
		{"/reset/%67hp_aaaaaaaaaaaaaaaaaaaa?token=4f9a1c", ""},
		{"/alice@evil.example?token=4f9a1c", "/alice@evil.example"},
		{"/reset/%67hp_aaaaaaaaaaaaaaaaaaaa", ""},
		{"/reset/%67hp_aaaaaaaaaaaaaaaaaaaa/%zz", ""},
		{"https://evil.example/cb?next=%67hp_aaaaaaaaaaaaaaaaaaaa", "https://evil.example/cb"},
		{"https://evil.example/a%20b?next=%2Fhome", "https://evil.example/a%20b?next=%2Fhome"},
		// The prefix ends before a byte that JSON cannot hold, and before U+FFFD,
		// which the database stores in place of such a byte.
		{"https://evil.example/caf\xe9/x", "https://evil.example/caf"},
		{"https://evil.example/caf\uFFFD/x", "https://evil.example/caf"},
		{"https://evil.example/@user?token=4f9a1c", "https://evil.example/@user"},
	} {
		t.Run(tc.loc, func(t *testing.T) {
			b := locationBundle(t, "https://app.example", tc.loc)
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
			// What was recorded as U+FFFD may have been another byte.
			if v := verdict(strings.ReplaceAll(tc.loc, "\uFFFD", "\xe9")); v != string(PoCVerdictReproduced) {
				t.Errorf("unchanged target that sends the original byte: verdict = %q", v)
			}
			if v := verdict("/login"); tc.prefix != "" && v != string(PoCVerdictNotReproduced) {
				t.Errorf("fixed target: verdict = %q", v)
			}
		})
	}
}

func TestReproPythonComparesLocationAsSent(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	var location atomic.Value
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", location.Load().(string))
		w.WriteHeader(http.StatusFound)
	}))
	defer ts.Close()
	upper := strings.Replace(ts.URL, "http:", "HTTP:", 1)
	for _, tc := range []struct{ origin, recorded, unchanged string }{
		{"https://app.example", "https://evil.example/café?token=4f9a1c", "https://evil.example/café?token=4f9a1c"},
		// A redirect to the target itself follows --base-url.
		{"https://app.example", "HTTPS://App.example/cb?token=4f9a1c", ts.URL + "/cb?token=4f9a1c"},
		{"https://app.example", "https://app.example?next=home", ts.URL + "?next=home"},
		{"https://app.example", "https://app.example#home", ts.URL + "#home"},
		// With the original origin as --base-url nothing is replaced.
		{ts.URL, upper + "/cb?token=4f9a1c", upper + "/cb?token=4f9a1c"},
	} {
		script := filepath.Join(t.TempDir(), "repro.py")
		if err := os.WriteFile(script, []byte(RenderReproPython(locationBundle(t, tc.origin, tc.recorded))), 0o700); err != nil {
			t.Fatal(err)
		}
		for loc, want := range map[string]int{tc.unchanged: 0, "/login": 1} {
			location.Store(loc)
			cmd := exec.Command(python, script, "--base-url", ts.URL)
			out, _ := cmd.CombinedOutput()
			if got := cmd.ProcessState.ExitCode(); got != want {
				t.Errorf("recorded %q, now %q: exit code %d, want %d\n%s", tc.recorded, loc, got, want, out)
			}
		}
	}
}
