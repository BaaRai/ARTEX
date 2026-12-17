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
	// Every "/networks/<net>/connect" as "<net>:<container id>" — proves
	// which container got which route.
	connects := []string{}

	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/networks/artex-task-7":
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": labels})
		case r.URL.Path == "/networks/egress-net":
			_, _ = w.Write([]byte("{}"))
		case r.URL.Path == "/networks" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}]`))
		case strings.HasPrefix(r.URL.Path, "/networks/") && strings.HasSuffix(r.URL.Path, "/connect"):
			var body struct {
				Container string `json:"Container"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			connects = append(connects, strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/networks/"), "/connect")+":"+body.Container)
			mu.Unlock()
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
	connectsSeen := append([]string(nil), connects...)
	mu.Unlock()
	if !slicesEqualStrings(order, []string{"pep", "proxy", "worker"}) {
		t.Fatalf("create order = %v, want pep -> proxy -> worker (PEP healthy before the proxy starts)", order)
	}
	if peps != 1 || proxies != 1 || workers != 1 {
		t.Fatalf("creates = pep:%d proxy:%d worker:%d, want 1/1/1", peps, proxies, workers)
	}

	// PR3 review fix: with the PEP active, ONLY artex-pep-<task> joins
	// egress-net — the egress proxy must have zero direct route to the
	// internet (its allowed traffic leaves via ARTEX_UPSTREAM_PROXY).
	egressConnects := 0
	for _, c := range connectsSeen {
		if !strings.HasPrefix(c, "egress-net:") {
			continue
		}
		egressConnects++
		if !strings.HasPrefix(c, "egress-net:pep-") {
			t.Fatalf("a container other than the PEP connected to egress-net: %q (all: %v)", c, connectsSeen)
		}
	}
	if egressConnects != 1 {
		t.Fatalf("egress-net connects = %d (from %v), want exactly one, from the PEP", egressConnects, connectsSeen)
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
	// PR3 review fix: the proxy's own DNS rides Plane 2 — Dns pins exactly to
	// the PEP's task-network address (127.0.0.11 stays the in-container
	// resolver on runc, so capture-net names like artex:8788 still resolve).
	proxyHC := proxySpec["HostConfig"].(map[string]any)
	dnsSeen, _ := proxyHC["Dns"].([]any)
	if len(dnsSeen) != 1 || dnsSeen[0] != "172.29.0.5" {
		t.Fatalf("proxy HostConfig.Dns = %v, want [172.29.0.5] (Plane 2 scoped DNS)", dnsSeen)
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
	proxyHostConfigSeen := map[string]any{}
	connects := []string{}

	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/networks/artex-task-8":
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": labels})
		case r.URL.Path == "/networks/egress-net":
			_, _ = w.Write([]byte("{}"))
		case r.URL.Path == "/networks":
			_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}]`))
		case strings.HasSuffix(r.URL.Path, "/connect"):
			var body struct {
				Container string `json:"Container"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			connects = append(connects, strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/networks/"), "/connect")+":"+body.Container)
			mu.Unlock()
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
				proxyHostConfigSeen, _ = spec["HostConfig"].(map[string]any)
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
	_, dnsSet := proxyHostConfigSeen["Dns"]
	connectsSeen := append([]string(nil), connects...)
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
	// PR3 review fix, legacy side: the proxy still joins egress-net directly
	// and carries no Dns pin (pre-PR3 behavior byte-for-byte without
	// ARTEX_TASK_DNS).
	proxyConnected := false
	for _, c := range connectsSeen {
		proxyConnected = proxyConnected || c == "egress-net:c-"+ProxyName("8")
	}
	if !proxyConnected {
		t.Fatalf("legacy proxy did not connect to egress-net (connects: %v)", connectsSeen)
	}
	if dnsSet {
		t.Fatalf("legacy proxy carries HostConfig.Dns although ARTEX_TASK_DNS is unset: %v", proxyHostConfigSeen)
	}
	if _, err := os.Stat(filepath.Join(root, "_pep", "8")); !os.IsNotExist(err) {
		t.Fatalf("PEP manifest staged despite PEP mode being disabled")
	}
}

// TestDockerBackendPEPDirsLocalVsHostAudit (review fix 1): with distinct
// runner-local and Docker-host audit roots, ca-priv/ca-pub/audit are created,
// chmodded and chowned under localPEPDir — the same runner-local root the
// manifest is staged into and teardown cleans — while HostConfig.Binds
// reference hostPEPDir exclusively.
func TestDockerBackendPEPDirsLocalVsHostAudit(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	localAudit := filepath.Join(root, "local-audit")
	hostAudit := filepath.Join(root, "host-audit")
	b := NewDockerBackend(DockerConfig{
		WorkspaceRoot:     root,
		HostWorkspaceRoot: root,
		AuditRoot:         localAudit,
		HostAuditRoot:     hostAudit,
		PEPImage:          "rhodawk-pep:local",
	})

	labels := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "9"}
	var mu sync.Mutex
	var pepSpec map[string]any

	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/networks/artex-task-9":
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
			if name == PEPName("9") {
				mu.Lock()
				pepSpec = spec
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "pep-1"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "c-" + name})
		case strings.HasPrefix(r.URL.Path, "/containers/artex-pep-9/json") || strings.HasPrefix(r.URL.Path, "/containers/pep-1/json"):
			_, _ = w.Write([]byte(`{"State":{"Status":"running","Health":{"Status":"healthy"}},"NetworkSettings":{"Networks":{"artex-task-9":{"IPAddress":"172.29.0.7"},"egress-net":{"IPAddress":"172.18.0.70"}}}}`))
		case strings.HasPrefix(r.URL.Path, "/containers/c-artex-worker-9/exec"):
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case r.URL.Path == "/exec/exec-1/start":
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/exec/exec-1/json":
			_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
		case strings.HasSuffix(r.URL.Path, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(r.URL.Path, "/json") && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"State":{"Status":"running"},"NetworkSettings":{"Networks":{"artex-task-9":{"IPAddress":"172.29.0.8"}}}}`))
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

	if _, err := b.Exec(ctx, "9", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeDomains: []string{"xxx.com"}}); err != nil {
		t.Fatalf("PEP-mode Exec: %v", err)
	}

	// The runner-local tree holds everything, with the reviewed permissions.
	// PR5: audit is 0755 — readable (not writable) by the artex API server
	// over the shared egress-audit volume — while ca-priv stays strictly
	// 0700 so the private CA key can never leave the PEP.
	for name, wantMode := range map[string]os.FileMode{
		"ca-priv": 0o700,
		"ca-pub":  0o755,
		"audit":   0o755,
	} {
		dir := filepath.Join(localAudit, "_pep", "9", name)
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("runner-local pep dir %s missing: %v", dir, err)
		}
		if !fi.IsDir() {
			t.Fatalf("%s is not a directory", dir)
		}
		if fi.Mode().Perm() != wantMode {
			t.Fatalf("%s mode = %v, want %v", dir, fi.Mode().Perm(), wantMode)
		}
	}
	// PR5: the PEP env carries the ledger readability knobs (the writer
	// normalizes the ledger to 0644; its default would be 0600).
	pepEnvJSON, _ := json.Marshal(pepStringEnv(pepSpec))
	for _, want := range []string{
		"RHODAWK_PROXY_AUDIT_DIR_MODE=0755",
		"RHODAWK_PROXY_AUDIT_FILE_MODE=0644",
	} {
		if !strings.Contains(string(pepEnvJSON), want) {
			t.Fatalf("pep env %s missing %q", pepEnvJSON, want)
		}
	}
	// The manifest is staged locally too (stageTaskPEPManifest), 0644.
	manifest := filepath.Join(localAudit, "_pep", "9", PEPManifestFile)
	if sha, err := VerifyManifestFile(manifest); err != nil || sha == "" {
		t.Fatalf("staged manifest %s does not verify: %v", manifest, err)
	}
	// Nothing was created under the host path by the runner itself.
	if _, err := os.Stat(hostAudit); !os.IsNotExist(err) {
		t.Fatalf("runner created content under the host-only root %s (host paths are for binds, not for the runner's filesystem)", hostAudit)
	}

	// The binds reference the host view exclusively.
	mu.Lock()
	pepBindJSON := pepBindsList(pepSpec["HostConfig"].(map[string]any))
	mu.Unlock()
	if !strings.Contains(pepBindJSON, hostAudit) || strings.Contains(pepBindJSON, localAudit) {
		t.Fatalf("pep binds must reference hostPEPDir (%s), got %s", hostAudit, pepBindJSON)
	}
}

// TestDockerBackendPEPProxyDNSGVisor (review fix 2, gVisor leg): under gVisor
// the PEP-mode proxy gets the per-task PEP resolver file (NOT the shared
// non-PEP one), while the legacy path keeps the shared file unchanged.
func TestDockerBackendPEPProxyDNSGVisor(t *testing.T) {
	run := func(t *testing.T, pepEnabled bool) (root string, proxyHostConfig map[string]any) {
		t.Helper()
		ctx := context.Background()
		root = t.TempDir()
		cfg := DockerConfig{
			WorkspaceRoot: root,
			AuditRoot:     root,
			TaskDNS:       []string{"10.0.0.53"}, // set: exercises the TaskDNS/gVisor interplay
		}
		if pepEnabled {
			cfg.PEPImage = "rhodawk-pep:local"
		}
		b := NewDockerBackend(cfg)
		// Same-package shortcut: force the cached runtime verdict instead of
		// faking a full /info payload.
		b.runtimeChecked = true
		b.runtimeGVisor = true

		labels := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "10"}
		var mu sync.Mutex
		proxyHostConfig = nil
		fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/networks/artex-task-10":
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
				if name == ProxyName("10") {
					mu.Lock()
					proxyHostConfig, _ = spec["HostConfig"].(map[string]any)
					mu.Unlock()
					_ = json.NewEncoder(w).Encode(map[string]string{"Id": "proxy-1"})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "c-" + name})
			case strings.HasPrefix(r.URL.Path, "/containers/proxy-1/json") || strings.HasPrefix(r.URL.Path, "/containers/artex-pep-10/json") || strings.HasPrefix(r.URL.Path, "/containers/c-artex-pep-10/json"):
				_, _ = w.Write([]byte(`{"State":{"Status":"running","Health":{"Status":"healthy"}},"NetworkSettings":{"Networks":{"artex-task-10":{"IPAddress":"172.29.0.11"},"egress-net":{"IPAddress":"172.18.0.11"}}}}`))
			case strings.HasPrefix(r.URL.Path, "/containers/c-artex-worker-10/exec"):
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
			case r.URL.Path == "/exec/exec-1/start":
				w.WriteHeader(http.StatusOK)
			case r.URL.Path == "/exec/exec-1/json":
				_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
			case strings.HasSuffix(r.URL.Path, "/start"):
				w.WriteHeader(http.StatusNoContent)
			case strings.HasSuffix(r.URL.Path, "/json") && r.Method == http.MethodGet:
				_, _ = w.Write([]byte(`{"State":{"Status":"running"},"NetworkSettings":{"Networks":{"artex-task-10":{"IPAddress":"172.29.0.11"}}}}`))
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

		if _, err := b.Exec(ctx, "10", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeDomains: []string{"xxx.com"}}); err != nil {
			t.Fatalf("Exec (pep=%t): %v", pepEnabled, err)
		}
		mu.Lock()
		defer mu.Unlock()
		return root, proxyHostConfig
	}

	t.Run("pep mode uses the per-task pep resolver file", func(t *testing.T) {
		root, hc := run(t, true)
		dns, _ := hc["Dns"].([]any)
		if len(dns) != 1 || dns[0] != "172.29.0.11" {
			t.Fatalf("proxy Dns = %v, want [172.29.0.11] (the PEP)", dns)
		}
		binds := pepBindsList(hc)
		perTask := filepath.Join(root, "_resolver", "10", "resolv.conf")
		if !strings.Contains(binds, perTask+":/etc/resolv.conf:ro") {
			t.Fatalf("proxy binds %s missing the per-task PEP resolver file %s", binds, perTask)
		}
		if strings.Contains(binds, filepath.Join(root, "_resolver", "resolv.conf")) {
			t.Fatalf("proxy binds %s still carry the shared non-PEP resolver file", binds)
		}
		raw, err := os.ReadFile(perTask)
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != "nameserver 172.29.0.11\noptions edns0\n" {
			t.Fatalf("per-task resolver file = %q, want the PEP as the sole nameserver", raw)
		}
	})

	t.Run("legacy mode keeps the shared resolver file", func(t *testing.T) {
		root, hc := run(t, false)
		dns, _ := hc["Dns"].([]any)
		if len(dns) != 1 || dns[0] != "10.0.0.53" {
			t.Fatalf("legacy proxy Dns = %v, want [10.0.0.53] (ARTEX_TASK_DNS)", dns)
		}
		binds := pepBindsList(hc)
		if !strings.Contains(binds, filepath.Join(root, "_resolver", "resolv.conf")+":/etc/resolv.conf:ro") {
			t.Fatalf("legacy proxy binds %s missing the shared resolver file", binds)
		}
	})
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
