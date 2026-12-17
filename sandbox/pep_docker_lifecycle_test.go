package sandbox

// PR3 lifecycle test: with ARTEX_PEP_IMAGE set, an exec provisions
// artex-pep-<task> FIRST (healthy on the strict 3-plane check), then the
// egress proxy with ARTEX_UPSTREAM_PROXY/ARTEX_UPSTREAM_CA_FILE and the
// public-CA bind, then the worker — and a scope update recreates pep + proxy
// together. Without ARTEX_PEP_IMAGE nothing changes (the default path is
// byte-identical to pre-PR3).

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// pepEnvValue extracts one environment entry from a create spec.
func pepEnvValue(env []string, key string) string {
	prefix := key + "="
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, prefix); ok {
			return v
		}
	}
	return ""
}

// TestDockerBackendPEPLifecycle walks the full PEP-mode lifecycle against a
// fake Docker daemon: provisioning order, mounts, env, fingerprint-driven
// recreation, and that non-PEP mode stays untouched.
func TestDockerBackendPEPLifecycle(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{
		WorkspaceRoot: root,
		AuditRoot:     root,
		PEPImage:      "rhodawk-pep:local",
	})

	labels := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "7"}

	var mu sync.Mutex
	createOrder := []string{}
	pepSpecs := []map[string]any{}
	proxySpecs := []map[string]any{}
	workerSpecs := []map[string]any{}
	var pepCreates, proxyCreates int

	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/networks/artex-task-7":
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": labels})
		case r.URL.Path == "/networks/egress-net":
			_, _ = w.Write([]byte("{}"))
		case r.URL.Path == "/networks" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}]`))
		case strings.HasPrefix(r.URL.Path, "/networks/") && strings.HasSuffix(r.URL.Path, "/connect"):
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/containers/create" && r.Method == http.MethodPost:
			name := r.URL.Query().Get("name")
			var spec map[string]any
			_ = json.NewDecoder(r.Body).Decode(&spec)
			mu.Lock()
			switch {
			case name == PEPName("7"):
				pepCreates++
				pepSpecs = append(pepSpecs, spec)
				createOrder = append(createOrder, "pep")
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": fmt.Sprintf("pep-%d", pepCreates)})
			case name == ProxyName("7"):
				proxyCreates++
				proxySpecs = append(proxySpecs, spec)
				createOrder = append(createOrder, "proxy")
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": fmt.Sprintf("proxy-%d", proxyCreates)})
			case name == "artex-worker-7":
				workerSpecs = append(workerSpecs, spec)
				createOrder = append(createOrder, "worker")
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-1"})
			default:
				mu.Unlock()
				http.NotFound(w, r)
				return
			}
			mu.Unlock()
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/containers/worker-1/exec"):
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/exec/exec-1/start"):
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/exec/exec-1/json":
			_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/json"):
			name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/json")
			switch {
			case strings.HasPrefix(name, "pep-") || name == PEPName("7"):
				_, _ = w.Write([]byte(`{"State":{"Status":"running","Health":{"Status":"healthy"}},"NetworkSettings":{"Networks":{"artex-task-7":{"IPAddress":"172.29.0.5"},"egress-net":{"IPAddress":"172.18.0.50"}}}}`))
			case strings.HasPrefix(name, "proxy-") || name == ProxyName("7"):
				_, _ = w.Write([]byte(`{"State":{"Status":"running"},"NetworkSettings":{"Networks":{"artex-task-7":{"IPAddress":"172.29.0.9"},"egress-net":{"IPAddress":"172.18.0.9"}}}}`))
			default:
				http.NotFound(w, r)
			}
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.Close)

	transport := b.http.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)

	// 1. First exec: pep -> proxy -> worker, in that order.
	if _, err := b.Exec(ctx, "7", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeDomains: []string{"xxx.com"}}); err != nil {
		t.Fatalf("PEP-mode Exec #1: %v", err)
	}
	mu.Lock()
	order := append([]string(nil), createOrder...)
	peps, proxies, workers := len(pepSpecs), len(proxySpecs), len(workerSpecs)
	pepSpec := pepSpecs[0]
	proxySpec := proxySpecs[0]
	mu.Unlock()
	if !slicesEqualStrings(order, []string{"pep", "proxy", "worker"}) {
		t.Fatalf("create order = %v, want pep -> proxy -> worker (PEP healthy before the proxy starts)", order)
	}
	if peps != 1 || proxies != 1 || workers != 1 {
		t.Fatalf("creates = pep:%d proxy:%d worker:%d, want 1/1/1", peps, proxies, workers)
	}

	// PEP container spec: compose-equivalent identity, dual-homed, mounts.
	if pepSpec["Image"] != "rhodawk-pep:local" || pepSpec["User"] != "10003:10003" {
		t.Fatalf("pep image/user = %v/%v, want rhodawk-pep:local / 10003:10003", pepSpec["Image"], pepSpec["User"])
	}
	pepHC := pepSpec["HostConfig"].(map[string]any)
	if pepHC["NetworkMode"] != "artex-task-7" {
		t.Fatalf("pep NetworkMode = %v, want the task network", pepHC["NetworkMode"])
	}
	if rp, ok := pepHC["RestartPolicy"].(map[string]any); !ok || rp["Name"] != "no" {
		t.Fatalf("pep RestartPolicy = %v, want no (a dead PEP is re-provisioned, never resurrected)", pepHC["RestartPolicy"])
	}
	pepBinds := pepBindsList(pepHC)
	for _, want := range []string{
		":/etc/rhodawk/compiled_scope.json:ro",
		":/etc/rhodawk/ca-priv:rw",
		":/etc/rhodawk/ca-pub:rw",
		":/var/log/rhodawk-proxy:rw",
	} {
		if !strings.Contains(pepBinds, want) {
			t.Fatalf("pep binds %q missing %q", pepBinds, want)
		}
	}
	if pepEnvValue(pepStringEnv(pepSpec), "RHODAWK_SCOPE_MANIFEST") != "/etc/rhodawk/compiled_scope.json" {
		t.Fatalf("pep env missing RHODAWK_SCOPE_MANIFEST: %v", pepStringEnv(pepSpec))
	}
	if _, ok := pepSpec["Healthcheck"]; !ok {
		t.Fatal("pep spec carries no Healthcheck (the strict 3-plane check)")
	}

	// Egress proxy spec: chained to the healthy PEP, public CA read-only.
	proxyEnv := pepStringEnv(proxySpec)
	if got := pepEnvValue(proxyEnv, "ARTEX_UPSTREAM_PROXY"); got != "http://172.29.0.5:8080" {
		t.Fatalf("ARTEX_UPSTREAM_PROXY = %q, want the healthy PEP's task-net IP", got)
	}
	if got := pepEnvValue(proxyEnv, "ARTEX_UPSTREAM_CA_FILE"); got != "/etc/rhodawk/ca-pub/mitmproxy-ca-cert.pem" {
		t.Fatalf("ARTEX_UPSTREAM_CA_FILE = %q", got)
	}
	proxyBinds := pepBindsList(proxySpec["HostConfig"].(map[string]any))
	if !strings.Contains(proxyBinds, ":/etc/rhodawk/ca-pub:ro") {
		t.Fatalf("proxy binds %q missing the public CA read-only mount", proxyBinds)
	}
	// Zero bypass guarantee in the spec itself: ca-priv and the PEP audit
	// ledger are NEVER mounted into the egress proxy.
	if strings.Contains(proxyBinds, "ca-priv") || strings.Contains(proxyBinds, "/_pep/7/audit") {
		t.Fatalf("proxy binds %q expose PEP-private state", proxyBinds)
	}

	// Staged manifest on the host: 0644, verifiable.
	manifestPath := filepath.Join(root, "_pep", "7", PEPManifestFile)
	if sha, err := VerifyManifestFile(manifestPath); err != nil || sha == "" {
		t.Fatalf("staged manifest %s does not verify: %v", manifestPath, err)
	}
	fi, err := os.Stat(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("staged manifest mode = %v, want 0644", fi.Mode().Perm())
	}

	// 2. Same scope: nothing is recreated (stable manifest hash).
	if _, err := b.Exec(ctx, "7", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeDomains: []string{"xxx.com"}}); err != nil {
		t.Fatalf("PEP-mode Exec #2: %v", err)
	}
	mu.Lock()
	p2, pr2 := pepCreates, proxyCreates
	mu.Unlock()
	if p2 != 1 || pr2 != 1 {
		t.Fatalf("unchanged scope recreated containers: pep:%d proxy:%d", p2, pr2)
	}

	// 3. Scope update: pep AND proxy are recreated together (atomically in
	// the fingerprint), the worker is not.
	if _, err := b.Exec(ctx, "7", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeDomains: []string{"yyy.com"}}); err != nil {
		t.Fatalf("PEP-mode Exec #3: %v", err)
	}
	mu.Lock()
	p3, pr3 := pepCreates, proxyCreates
	mu.Unlock()
	if p3 != 2 || pr3 != 2 {
		t.Fatalf("scope update recreated pep:%d proxy:%d, want 2/2", p3, pr3)
	}
}

// TestDockerBackendPEPDisabledKeepsLegacyBehavior: without ARTEX_PEP_IMAGE no
// PEP container is created, no upstream env is set, and the manifest is never
// staged — the pre-PR3 path byte-for-byte.
func TestDockerBackendPEPDisabledKeepsLegacyBehavior(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root})

	labels := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "8"}
	var mu sync.Mutex
	pepCreates, proxyCreates := 0, 0
	proxyEnvSeen := ""

	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/networks/artex-task-8":
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": labels})
		case r.URL.Path == "/networks/egress-net":
			_, _ = w.Write([]byte("{}"))
		case r.URL.Path == "/networks":
			_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}]`))
		case strings.HasSuffix(r.URL.Path, "/connect"):
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/containers/create":
			name := r.URL.Query().Get("name")
			var spec map[string]any
			_ = json.NewDecoder(r.Body).Decode(&spec)
			mu.Lock()
			switch {
			case name == PEPName("8"):
				pepCreates++
			case name == ProxyName("8"):
				proxyCreates++
				raw, _ := json.Marshal(spec["Env"])
				proxyEnvSeen = string(raw)
			default:
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "c-" + name})
		case strings.HasPrefix(r.URL.Path, "/containers/c-artex-worker-8/exec"):
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case r.URL.Path == "/exec/exec-1/start":
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/exec/exec-1/json":
			_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
		case strings.HasSuffix(r.URL.Path, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(r.URL.Path, "/json"):
			_, _ = w.Write([]byte(`{"State":{"Status":"running"},"NetworkSettings":{"Networks":{"artex-task-8":{"IPAddress":"172.29.0.9"}}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.Close)

	transport := b.http.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)

	if _, err := b.Exec(ctx, "8", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeDomains: []string{"xxx.com"}}); err != nil {
		t.Fatalf("legacy Exec: %v", err)
	}
	mu.Lock()
	p, pr, env := pepCreates, proxyCreates, proxyEnvSeen
	mu.Unlock()
	if p != 0 {
		t.Fatalf("PEP container created despite PEP mode being disabled")
	}
	if pr != 1 {
		t.Fatalf("proxy creates = %d, want 1", pr)
	}
	if strings.Contains(env, "ARTEX_UPSTREAM_PROXY") || strings.Contains(env, "ARTEX_UPSTREAM_CA_FILE") {
		t.Fatalf("legacy proxy env carries upstream chaining vars: %s", env)
	}
	if _, err := os.Stat(filepath.Join(root, "_pep", "8")); !os.IsNotExist(err) {
		t.Fatalf("PEP manifest staged despite PEP mode being disabled")
	}
}

func pepStringEnv(spec map[string]any) []string {
	raw, ok := spec["Env"].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func pepBindsList(hc map[string]any) string {
	raw, _ := json.Marshal(hc["Binds"])
	return string(raw)
}

func slicesEqualStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
