package sandbox

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/accessaudit"
)

// This uses an owned HTTP/TLS origin. The derived proxy image trusts only the
// fixture CA in addition to its normal system roots; verification stays enabled.
func TestDockerTaskURLAuditE2E(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_DOCKER_TEST") != "1" {
		t.Skip("requires Docker and built worker/proxy images")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	id := fmt.Sprintf("%d", time.Now().UnixNano())
	network := "artex-audit-test-" + id
	workerImage, proxyImage := os.Getenv("ARTEX_TEST_WORKER_IMAGE"), os.Getenv("ARTEX_TEST_PROXY_IMAGE")
	if workerImage == "" {
		workerImage = DefaultWorkerImage
	}
	if proxyImage == "" {
		proxyImage = DefaultProxyImage
	}
	ws, audit := t.TempDir(), t.TempDir()
	_ = os.Chmod(ws, 0755)
	_ = os.Chmod(audit, 0755)
	backend := NewDockerBackend(DockerConfig{WorkerImage: workerImage, ProxyImage: proxyImage, WorkspaceRoot: ws, AuditRoot: audit, EgressNet: network, TaskNetPrefix: "artex-audit-task-" + id + "-"})
	if err := backend.ensureNetwork(ctx, network, false, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { backend.removeNetwork(context.Background(), network) })
	response, err := backend.dockerDo(ctx, "GET", "/networks/"+network, nil)
	if err != nil {
		t.Fatal(err)
	}
	var info struct {
		IPAM struct {
			Config []struct {
				Gateway string
				Subnet  string
			}
		}
	}
	err = json.NewDecoder(response.Body).Decode(&info)
	response.Body.Close()
	if err != nil || len(info.IPAM.Config) == 0 {
		t.Fatal(info, err)
	}
	gateway := info.IPAM.Config[0].Gateway
	caDir := t.TempDir()
	ca, err := OpenTaskAuditCA(caDir)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.certificate(gateway)
	if err != nil {
		t.Fatal(err)
	}
	image := "artex-audit-fixture:" + id
	dockerfile := "FROM " + proxyImage + "\nUSER root\nCOPY access-ca.pem /usr/local/share/ca-certificates/artex-test.crt\nRUN update-ca-certificates\nUSER 10001:10001\n"
	if err := os.WriteFile(filepath.Join(caDir, "Dockerfile"), []byte(dockerfile), 0600); err != nil {
		t.Fatal(err)
	}
	output, err := exec.CommandContext(ctx, "docker", "build", "-q", "-t", image, caDir).CombinedOutput()
	if err != nil {
		t.Fatalf("fixture trust image: %v %s", err, output)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "image", "rm", image).Run() })
	backend.cfg.ProxyImage = image
	var hits atomic.Int32
	secure := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("X-Secret", "response-header-canary")
		fmt.Fprint(w, "response-body-canary")
	}))
	_ = secure.Listener.Close()
	secure.Listener, err = net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	secure.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
	secure.StartTLS()
	defer secure.Close()
	httpsURL := fmt.Sprintf("https://%s:%d", gateway, secure.Listener.Addr().(*net.TCPAddr).Port)
	plain := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpsURL+"/final?token=query-canary", 302)
	}))
	_ = plain.Listener.Close()
	plain.Listener, err = net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	plain.Start()
	defer plain.Close()
	httpURL := fmt.Sprintf("http://%s:%d/start", gateway, plain.Listener.Addr().(*net.TCPAddr).Port)
	a, b := "audit-a-"+id, "audit-b-"+id
	for _, task := range []string{a, b} {
		task := task
		for _, root := range []string{ws, audit} {
			dir := filepath.Join(root, task)
			if err := os.Mkdir(dir, 0777); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(dir, 0777)
		}
		t.Cleanup(func() {
			if err := backend.Delete(context.Background(), task); err != nil {
				t.Errorf("task cleanup: %v", err)
			}
		})
	}
	run := func(task string, argv ...string) ExecResponse {
		t.Helper()
		res, err := backend.Exec(ctx, task, ExecRequest{Argv: argv, ScopeCIDRs: []string{info.IPAM.Config[0].Subnet}, Workdir: "/workspace", TimeoutMS: 20000})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("worker %s: %+v %v", task, res, err)
		}
		return res
	}
	run(a, "curl", "--fail", "--silent", "--show-error", "--location", "--max-time", "10", "-H", "X-Secret: request-header-canary", httpURL)
	run(a, "python3", "-c", "import urllib.request; print(urllib.request.urlopen('"+httpsURL+"/python?secret=python-canary').status)")
	run(b, "curl", "--fail", "--silent", "--max-time", "10", httpsURL+"/task-b")
	// Even with a CIDR containing both proxies, task A cannot use task B's
	// HTTP proxy to manufacture observations attributed to B.
	inspect, err := backend.dockerDo(ctx, "GET", "/containers/"+backend.tasks[b].proxyID+"/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	var proxyInfo struct {
		NetworkSettings struct {
			Networks map[string]struct{ IPAddress string }
		}
	}
	err = json.NewDecoder(inspect.Body).Decode(&proxyInfo)
	inspect.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	peer := proxyInfo.NetworkSettings.Networks[network].IPAddress
	if net.ParseIP(peer) == nil {
		t.Fatal("missing proxy test-network address")
	}
	run(a, "bash", "-c", `code=$(curl --silent --max-time 5 --noproxy '' --preproxy "$ALL_PROXY" --proxy http://`+peer+`:3128 -o /dev/null -w '%{http_code}' `+httpURL+`); test "$code" = 407`)

	run(a, "bash", "-c", `test -r "$SSL_CERT_FILE" && test ! -e /audit/access-ca-key.pem && test ! -e /audit/access-health.json && ! (echo bad >> "$SSL_CERT_FILE") 2>/dev/null`)
	if hits.Load() != 3 {
		t.Fatalf("owned HTTPS origin hits=%d", hits.Load())
	}
	runner, err := NewRunnerServer("fixture-token", "test", backend)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(runner.Handler())
	defer srv.Close()
	client := NewClient(srv.URL, "fixture-token")
	store, err := accessaudit.Open(filepath.Join(t.TempDir(), "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, task := range []string{a, b} {
		cursor := ""
		count := 0
		expected := 6
		if task == b {
			expected = 2
		}
		deadline := time.Now().Add(5 * time.Second)
		for count < expected && time.Now().Before(deadline) {
			page, err := client.ReadTaskAudit(ctx, task, cursor)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Import(ctx, "docker:"+task, cursor, page.Cursor, page.Records, page.Gap); err != nil {
				t.Fatal(err)
			}
			count += len(page.Records)
			cursor = page.Cursor
			if count < expected {
				time.Sleep(20 * time.Millisecond)
			}
		}
		if count != expected {
			t.Fatalf("task %s expected %d events, got %d", task, expected, count)
		}
	}
	q := accessaudit.Query{From: time.Now().Add(-time.Minute), To: time.Now().Add(time.Minute), URL: "/final", TaskID: a, Limit: 100}
	page, err := store.Search(ctx, q)
	if err != nil || len(page.Events) != 2 {
		t.Fatal(page, err)
	}
	for _, event := range page.Events {
		if event.Source != "docker_egress" || event.URL != httpsURL+"/final" || event.Agent != "" || event.RunID != "" {
			t.Fatal(event)
		}
	}
	q.TaskID = b
	page, err = store.Search(ctx, q)
	if err != nil || len(page.Events) != 0 {
		t.Fatal("cross-task attribution", page, err)
	}
	// Inspect proxy-owned spool bytes as well as the final searchable index.
	err = filepath.WalkDir(audit, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && strings.HasSuffix(path, ".jsonl") {
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, secret := range []string{"query-canary", "python-canary", "request-header-canary", "response-header-canary", "response-body-canary"} {
				if strings.Contains(string(raw), secret) {
					return fmt.Errorf("secret persisted in %s", path)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Log("HTTP redirect, HTTPS curl/Python, task attribution, private CA isolation, redaction and authenticated import verified with full capture absent")
}
