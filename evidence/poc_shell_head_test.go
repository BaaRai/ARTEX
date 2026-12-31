package evidence

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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
