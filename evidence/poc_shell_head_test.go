package evidence

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A server announces the length of the body that a GET would return.
func TestReproShellHeadStepDoesNotWaitForBody(t *testing.T) {
	for _, bin := range []string{"sh", "curl"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s is not installed", bin)
		}
	}
	var mu sync.Mutex
	var seen []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Length", "4")
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte("page"))
		}
	}))
	defer ts.Close()

	dir := t.TempDir()
	respHead := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 4\r\n\r\n"
	f := &db.DBFinding{ID: 1, Name: "Admin page without login", VulnClass: "broken_access_control", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{
		makePoCBinding(t, dir, 1, 1, "proof", "HEAD", "https://app.example/admin", "HEAD /admin HTTP/1.1\r\nHost: app.example\r\n\r\n", respHead, 200, "text/html", nil, nil),
		makePoCBinding(t, dir, 1, 2, "proof", "GET", "https://app.example/admin/users", "GET /admin/users HTTP/1.1\r\nHost: app.example\r\n\r\n", respHead, 200, "text/html", nil, []byte("page")),
	}}
	b, err := BuildPoCBundle(f, New(nil, nil, dir), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "repro.sh")
	if err := os.WriteFile(script, []byte(RenderReproShell(b)), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", script, ts.URL)
	cmd.Env = append(os.Environ(), "ARTEX_TIMEOUT=2", "NO_PROXY=*")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("repro.sh: %v\n%s", err, out)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"HEAD /admin", "GET /admin/users"}; !slices.Equal(seen, want) {
		t.Errorf("requests = %q, want %q", seen, want)
	}
}

// curl cannot send a body with HEAD and stop reading after the headers, so repro.sh refuses before it sends anything. repro.py replays it.
func TestReproShellRefusesHeadStepWithBody(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path+" "+string(body))
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Length", "4")
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte("page"))
		}
	}))
	defer ts.Close()

	dir := t.TempDir()
	respHead := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 4\r\n\r\n"
	f := &db.DBFinding{ID: 1, Name: "Admin page without login", VulnClass: "broken_access_control", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{
		makePoCBinding(t, dir, 1, 1, "proof", "HEAD", "https://app.example/admin", "HEAD /admin HTTP/1.1\r\nHost: app.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 4\r\n\r\n", respHead, 200, "text/html", []byte("id=7"), nil),
		makePoCBinding(t, dir, 1, 2, "proof", "GET", "https://app.example/admin/users", "GET /admin/users HTTP/1.1\r\nHost: app.example\r\n\r\n", respHead, 200, "text/html", nil, []byte("page")),
	}}
	b, err := BuildPoCBundle(f, New(nil, nil, dir), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	run := func(bin, name, text string, args ...string) (string, int) {
		t.Helper()
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s is not installed", bin)
		}
		script := filepath.Join(dir, name)
		if err := os.WriteFile(script, []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, append([]string{script}, args...)...)
		cmd.Env = append(os.Environ(), "ARTEX_TIMEOUT=2", "NO_PROXY=*")
		out, _ := cmd.CombinedOutput()
		return string(out), cmd.ProcessState.ExitCode()
	}

	out, code := run("sh", "repro.sh", RenderReproShell(b), ts.URL)
	if code != 2 || !strings.Contains(out, "HEAD request with a body") || !strings.Contains(out, "repro.py") {
		t.Errorf("repro.sh: exit %d\n%s", code, out)
	}
	mu.Lock()
	if len(seen) != 0 {
		t.Errorf("repro.sh sent %q before it refused", seen)
	}
	mu.Unlock()

	out, code = run("python3", "repro.py", RenderReproPython(b), "--base-url", ts.URL, "--timeout", "2")
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"HEAD /admin id=7", "GET /admin/users "}; code != 0 || !slices.Equal(seen, want) {
		t.Errorf("repro.py: exit %d, requests = %q, want %q\n%s", code, seen, want, out)
	}
}
