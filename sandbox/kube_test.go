package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// fakeKubeAPI is an in-memory stand-in for the parts of the Kubernetes API the
// backend uses: pods, services, networkpolicies (CRUD + label-selector list) and
// the pods/exec WebSocket.
type fakeKubeAPI struct {
	t     *testing.T
	ns    string
	token string

	mu    sync.Mutex
	objs  map[string]map[string]map[string]any // kind -> name -> object
	ops   []string                             // "create pods/artex-w-..." in order
	execs [][]string                           // argv of every exec
	// container of every exec, parallel to execs
	execContainers []string
	nextIP         int
	podMode        map[string]string // pod name -> "ready" (default) | "pull-error" | "pending"

	// execFn answers an exec; default echoes argv to stdout with exit 0.
	execFn func(pod string, argv []string) (stdout, stderr string, exit int)
	// failPing makes pod list return 403.
	failPing atomic.Bool
	// hook, when set, sees every non-exec request before it is served (without
	// the store lock held, so it may block) and fails it with the returned HTTP
	// status when that is not zero.
	hook atomic.Pointer[func(method, kind, name string) int]
	// podTerminate, when set, makes a pod DELETE behave like a real kubelet:
	// the pod gets a deletionTimestamp and is only removed after this long.
	podTerminate atomic.Int64
}

func newFakeKubeAPI(t *testing.T) (*fakeKubeAPI, *httptest.Server) {
	f := &fakeKubeAPI{
		t:       t,
		ns:      "artex",
		token:   "test-sa-token",
		objs:    map[string]map[string]map[string]any{"pods": {}, "services": {}, "networkpolicies": {}},
		podMode: map[string]string{},
		nextIP:  10,
	}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	return f, srv
}

var fakeKubePathRE = regexp.MustCompile(`^/(?:api/v1|apis/networking\.k8s\.io/v1)/namespaces/([^/]+)/(pods|services|networkpolicies)(?:/([^/]+))?(?:/(exec))?$`)

func (f *fakeKubeAPI) serve(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		http.Error(w, `{"reason":"Unauthorized"}`, http.StatusUnauthorized)
		return
	}
	m := fakeKubePathRE.FindStringSubmatch(r.URL.Path)
	if m == nil {
		http.Error(w, "no route "+r.URL.Path, http.StatusNotFound)
		return
	}
	ns, kind, name, sub := m[1], m[2], m[3], m[4]
	if ns != f.ns {
		http.Error(w, "forbidden namespace "+ns, http.StatusForbidden)
		return
	}
	if sub == "exec" {
		f.serveExec(w, r, name)
		return
	}
	if h := f.hook.Load(); h != nil {
		if code := (*h)(r.Method, kind, name); code != 0 {
			http.Error(w, `{"reason":"Injected"}`, code)
			return
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	store := f.objs[kind]
	switch {
	case r.Method == http.MethodGet && name == "":
		if kind == "pods" && f.failPing.Load() {
			http.Error(w, `{"reason":"Forbidden"}`, http.StatusForbidden)
			return
		}
		sel := r.URL.Query().Get("labelSelector")
		items := []any{}
		for _, o := range store {
			if matchSelector(o, sel) {
				items = append(items, o)
			}
		}
		writeJSON(w, map[string]any{"items": items})
	case r.Method == http.MethodGet:
		o, ok := store[name]
		if !ok {
			http.Error(w, `{"reason":"NotFound"}`, http.StatusNotFound)
			return
		}
		writeJSON(w, o)
	case r.Method == http.MethodPost:
		var o map[string]any
		if err := json.NewDecoder(r.Body).Decode(&o); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		meta := o["metadata"].(map[string]any)
		n := meta["name"].(string)
		if !dnsLabelRE.MatchString(n) {
			http.Error(w, "invalid name "+n, http.StatusUnprocessableEntity)
			return
		}
		if _, exists := store[n]; exists {
			http.Error(w, `{"reason":"AlreadyExists"}`, http.StatusConflict)
			return
		}
		f.finalize(kind, n, o)
		store[n] = o
		f.ops = append(f.ops, "create "+kind+"/"+n)
		writeJSON(w, o)
	case r.Method == http.MethodPut:
		var o map[string]any
		if err := json.NewDecoder(r.Body).Decode(&o); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if _, exists := store[name]; !exists {
			http.Error(w, `{"reason":"NotFound"}`, http.StatusNotFound)
			return
		}
		store[name] = o
		f.ops = append(f.ops, "update "+kind+"/"+name)
		writeJSON(w, o)
	case r.Method == http.MethodDelete:
		o, ok := store[name]
		if !ok {
			http.Error(w, `{"reason":"NotFound"}`, http.StatusNotFound)
			return
		}
		if d := time.Duration(f.podTerminate.Load()); kind == "pods" && d > 0 {
			meta := o["metadata"].(map[string]any)
			if _, terminating := meta["deletionTimestamp"]; !terminating {
				meta["deletionTimestamp"] = time.Now().UTC().Format(time.RFC3339)
				time.AfterFunc(d, func() {
					f.mu.Lock()
					defer f.mu.Unlock()
					if f.objs["pods"][name] != nil && f.objs["pods"][name]["metadata"].(map[string]any)["deletionTimestamp"] != nil {
						delete(f.objs["pods"], name)
					}
				})
				f.ops = append(f.ops, "delete "+kind+"/"+name)
			}
			writeJSON(w, map[string]any{"status": "Success"})
			return
		}
		delete(store, name)
		f.ops = append(f.ops, "delete "+kind+"/"+name)
		writeJSON(w, map[string]any{"status": "Success"})
	default:
		http.Error(w, "method", http.StatusMethodNotAllowed)
	}
}

// finalize fills in server-side fields (pod status, service ClusterIP).
func (f *fakeKubeAPI) finalize(kind, name string, o map[string]any) {
	switch kind {
	case "services":
		f.nextIP++
		o["spec"].(map[string]any)["clusterIP"] = fmt.Sprintf("10.43.0.%d", f.nextIP)
	case "pods":
		switch f.podMode[name] {
		case "pull-error":
			o["status"] = map[string]any{"phase": "Pending", "containerStatuses": []any{map[string]any{
				"ready": false, "state": map[string]any{"waiting": map[string]any{"reason": "ImagePullBackOff", "message": "pull access denied"}},
			}}}
		case "pending":
			o["status"] = map[string]any{"phase": "Pending"}
		case "unschedulable":
			o["status"] = map[string]any{"phase": "Pending", "conditions": []any{map[string]any{
				"type": "PodScheduled", "status": "False", "reason": "Unschedulable",
				"message": "0/2 nodes are available: 1 Insufficient cpu.",
			}}}
		default:
			o["status"] = map[string]any{"phase": "Running", "containerStatuses": []any{map[string]any{"ready": true, "state": map[string]any{}}}}
		}
	}
}

func (f *fakeKubeAPI) setPodPhase(name, phase string, ready bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p := f.objs["pods"][name]; p != nil {
		p["status"] = map[string]any{"phase": phase, "containerStatuses": []any{map[string]any{"ready": ready, "state": map[string]any{}}}}
	}
}

func (f *fakeKubeAPI) serveExec(w http.ResponseWriter, r *http.Request, pod string) {
	f.mu.Lock()
	_, ok := f.objs["pods"][pod]
	f.mu.Unlock()
	if !ok {
		http.Error(w, `{"reason":"NotFound"}`, http.StatusNotFound)
		return
	}
	q := r.URL.Query()
	if c := q.Get("container"); c != kubeWorkerName && c != kubeProxyName {
		http.Error(w, "unexpected container "+c, http.StatusBadRequest)
		return
	}
	if q.Get("stdout") != "true" || q.Get("stderr") != "true" || q.Has("stdin") || q.Has("tty") {
		http.Error(w, "unexpected exec query "+r.URL.RawQuery, http.StatusBadRequest)
		return
	}
	argv := q["command"]
	f.mu.Lock()
	f.execs = append(f.execs, argv)
	f.execContainers = append(f.execContainers, q.Get("container"))
	fn := f.execFn
	f.mu.Unlock()
	up := websocket.Upgrader{Subprotocols: []string{"v5.channel.k8s.io", "v4.channel.k8s.io"}}
	conn, err := up.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	if conn.Subprotocol() == "" {
		f.t.Errorf("exec negotiated no channel subprotocol")
		return
	}
	stdout, stderr, exit := strings.Join(argv, " "), "", 0
	if fn != nil {
		stdout, stderr, exit = fn(pod, argv)
	}
	send := func(ch byte, data string) {
		// Split large payloads into frames like the API server does.
		for len(data) > 0 {
			n := min(len(data), 32*1024)
			_ = conn.WriteMessage(websocket.BinaryMessage, append([]byte{ch}, data[:n]...))
			data = data[n:]
		}
	}
	send(1, stdout)
	send(2, stderr)
	var st map[string]any
	switch {
	case exit == 0:
		st = map[string]any{"status": "Success"}
	case exit < 0:
		st = map[string]any{"status": "Failure", "reason": "InternalError", "message": "container not found"}
	default:
		st = map[string]any{"status": "Failure", "reason": "NonZeroExitCode", "message": "command terminated with non-zero exit code",
			"details": map[string]any{"causes": []any{map[string]any{"reason": "ExitCode", "message": strconv.Itoa(exit)}}}}
	}
	raw, _ := json.Marshal(st)
	_ = conn.WriteMessage(websocket.BinaryMessage, append([]byte{3}, raw...))
	_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
}

var dnsLabelRE = regexp.MustCompile(`^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`)

func matchSelector(o map[string]any, sel string) bool {
	if sel == "" {
		return true
	}
	labels, _ := o["metadata"].(map[string]any)["labels"].(map[string]any)
	for _, term := range strings.Split(sel, ",") {
		k, v, _ := strings.Cut(term, "=")
		if labels[k] != v {
			return false
		}
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeKubeAPI) obj(kind, name string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.objs[kind][name]
}

func (f *fakeKubeAPI) count(kind string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.objs[kind])
}

func (f *fakeKubeAPI) opsSnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.ops...)
}

func (f *fakeKubeAPI) lastExec() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.execs) == 0 {
		return nil
	}
	return f.execs[len(f.execs)-1]
}

func newTestKubeBackend(t *testing.T, f *fakeKubeAPI, srv *httptest.Server) *KubernetesBackend {
	t.Helper()
	return newTestKubeBackendCfg(t, f, srv, nil)
}

// newTestKubeBackendCfg lets a test adjust the config before the backend is built.
func newTestKubeBackendCfg(t *testing.T, f *fakeKubeAPI, srv *httptest.Server, mod func(*KubeConfig)) *KubernetesBackend {
	t.Helper()
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte(f.token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := KubeConfig{
		APIServer:       srv.URL,
		TokenPath:       tok,
		Namespace:       f.ns,
		DataClaim:       "artex-data",
		WorkerImage:     "artex-worker:test",
		ProxyImage:      "artex-egress-proxy:test",
		WorkspaceRoot:   filepath.Join(dir, "tasks"),
		AuditRoot:       filepath.Join(dir, "audit"),
		PodReadyTimeout: 3 * time.Second,
	}
	if mod != nil {
		mod(&cfg)
	}
	b, err := NewKubernetesBackend(cfg)
	if err != nil {
		t.Fatalf("NewKubernetesBackend: %v", err)
	}
	return b
}

// dig walks nested map/slice JSON values: dig(o, "spec", "containers", 0, "name").
func dig(v any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				return nil
			}
			v = m[k]
		case int:
			s, ok := v.([]any)
			if !ok || k >= len(s) {
				return nil
			}
			v = s[k]
		}
	}
	return v
}

func envOf(container any) map[string]string {
	out := map[string]string{}
	for _, e := range dig(container, "env").([]any) {
		out[e.(map[string]any)["name"].(string)] = e.(map[string]any)["value"].(string)
	}
	return out
}

func execReq(argv ...string) ExecRequest {
	req := ExecRequest{Argv: argv}
	if err := ValidateExecRequest(&req); err != nil {
		panic(err)
	}
	return req
}

func TestKubeConfigFromEnv(t *testing.T) {
	t.Setenv("ARTEX_KUBE_DATA_CLAIM", "data")
	t.Setenv("ARTEX_KUBE_NAMESPACE", "ns1")
	t.Setenv("ARTEX_KUBE_DNS_LABELS", "k8s-app=kube-dns,tier=dns")
	t.Setenv("ARTEX_KUBE_PROXY_DENIED_CIDRS", "10.0.0.0/8, 192.168.1.7/16")
	t.Setenv("ARTEX_KUBE_POD_READY_TIMEOUT", "45s")
	t.Setenv("ARTEX_KUBE_IMAGE_PULL_POLICY", "Never")
	t.Setenv("ARTEX_KUBE_RUNTIME_CLASS", "gvisor")
	t.Setenv("ARTEX_KUBE_STATE_DIR", " /var/lib/artex-runner ")
	cfg, err := KubeConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DataClaim != "data" || cfg.Namespace != "ns1" || cfg.ImagePullPolicy != "Never" || cfg.RuntimeClassName != "gvisor" || cfg.StateDir != "/var/lib/artex-runner" {
		t.Fatalf("cfg = %+v", cfg)
	}
	if cfg.DNSPodLabels["tier"] != "dns" || cfg.DNSPodLabels["k8s-app"] != "kube-dns" {
		t.Fatalf("dns labels = %v", cfg.DNSPodLabels)
	}
	if strings.Join(cfg.ProxyDeniedCIDRs, " ") != "10.0.0.0/8 192.168.0.0/16" {
		t.Fatalf("denied CIDRs not masked: %v", cfg.ProxyDeniedCIDRs)
	}
	if cfg.PodReadyTimeout != 45*time.Second {
		t.Fatalf("timeout = %v", cfg.PodReadyTimeout)
	}

	for k, v := range map[string]string{
		"ARTEX_KUBE_PROXY_DENIED_CIDRS": "not-a-cidr",
		"ARTEX_KUBE_DNS_LABELS":         "novalue",
		"ARTEX_KUBE_POD_READY_TIMEOUT":  "-1s",
		"ARTEX_KUBE_IMAGE_PULL_POLICY":  "Sometimes",
	} {
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, v)
			if _, err := KubeConfigFromEnv(); err == nil {
				t.Fatalf("%s=%q accepted", k, v)
			}
		})
	}
	t.Run("ipv6 denied cidr", func(t *testing.T) {
		t.Setenv("ARTEX_KUBE_PROXY_DENIED_CIDRS", "fc00::/7")
		if _, err := KubeConfigFromEnv(); err == nil {
			t.Fatal("IPv6 prefix accepted inside the 0.0.0.0/0 ipBlock")
		}
	})
}

func TestNewKubernetesBackendValidation(t *testing.T) {
	base := KubeConfig{APIServer: "http://127.0.0.1:1", Namespace: "ns", DataClaim: "c"}
	if _, err := NewKubernetesBackend(base); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	noClaim := base
	noClaim.DataClaim = ""
	if _, err := NewKubernetesBackend(noClaim); err == nil {
		t.Fatal("missing data claim accepted")
	}
	for _, sp := range []string{"/abs", "../up", "a/../../b"} {
		c := base
		c.TasksSubPath = sp
		if _, err := NewKubernetesBackend(c); err == nil {
			t.Fatalf("sub path %q accepted", sp)
		}
	}
	noAPI := base
	noAPI.APIServer = ""
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if _, err := NewKubernetesBackend(noAPI); err == nil {
		t.Fatal("no API server and no in-cluster env accepted")
	}
	httpsNoCA := base
	httpsNoCA.APIServer = "https://127.0.0.1:6443"
	httpsNoCA.CAPath = filepath.Join(t.TempDir(), "missing.crt")
	if _, err := NewKubernetesBackend(httpsNoCA); err == nil {
		t.Fatal("https API server without a readable CA accepted")
	}
}

func TestKubeTaskNamesAreValidForAnyTaskID(t *testing.T) {
	for _, id := range []string{"a", "Task_ABC.1-x", strings.Repeat("Z", 64), "0.-_"} {
		if err := ValidateTaskID(id); err != nil {
			continue
		}
		h := kubeTaskHash(id)
		for _, n := range []string{"artex-w-" + h, "artex-p-" + h} {
			if !dnsLabelRE.MatchString(n) {
				t.Errorf("task %q -> name %q is not a DNS-1035 label", id, n)
			}
		}
	}
	if kubeTaskHash("a") == kubeTaskHash("A") {
		t.Fatal("task hash is case-insensitive: distinct tasks would share pods")
	}
}

func TestKubeExecCreatesIsolatedTaskAndRunsCommand(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	taskID := "Task_1"
	h := kubeTaskHash(taskID)

	req := execReq("sh", "-c", "echo hi; echo err >&2")
	req.Env = map[string]string{"FOO": "a b; $(rm -rf /)", "BAR": "x=y"}
	req.Workdir = "/workspace/sub"
	req.ScopeDomains = []string{"example.com"}
	req.ScopeCIDRs = []string{"203.0.113.0/24", "10.1.2.3"}
	f.execFn = func(_ string, argv []string) (string, string, int) { return "hi\n", "err\n", 0 }

	res, err := b.Exec(ctx, taskID, req)
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if res.ExitCode != 0 || res.Stdout != "hi\n" || res.Stderr != "err\n" || res.TimedOut || res.Truncated {
		t.Fatalf("result = %+v", res)
	}

	// Ordering: both NetworkPolicies exist before any pod is created.
	ops := f.opsSnapshot()
	firstPod := -1
	policies := 0
	for i, op := range ops {
		if strings.HasPrefix(op, "create pods/") && firstPod < 0 {
			firstPod = i
		}
		if strings.HasPrefix(op, "create networkpolicies/") {
			if firstPod >= 0 {
				t.Fatalf("network policy created after a pod: %v", ops)
			}
			policies++
		}
	}
	if policies != 2 || firstPod < 0 {
		t.Fatalf("ops = %v", ops)
	}

	svc := f.obj("services", "artex-p-"+h)
	clusterIP := dig(svc, "spec", "clusterIP").(string)

	// Exec argv: env(1) clears the environment, sets workdir, the worker base env and
	// the request env, then artex-exec-wrap; every value is one argv element.
	wantArgv := []string{"/usr/bin/env", "-i", "-C", "/workspace/sub"}
	for _, kv := range workerBaseEnv(clusterIP) {
		wantArgv = append(wantArgv, kv[0]+"="+kv[1])
	}
	wantArgv = append(wantArgv, "BAR=x=y", "FOO=a b; $(rm -rf /)",
		"/usr/local/bin/artex-exec-wrap", strconv.Itoa(DefaultTimeoutMS), "--", "sh", "-c", "echo hi; echo err >&2")
	if got := f.lastExec(); strings.Join(got, "\x00") != strings.Join(wantArgv, "\x00") {
		t.Fatalf("exec argv\n got %q\nwant %q", got, wantArgv)
	}
	// Before the first command, the network paths were probed in both pods.
	f.mu.Lock()
	probes := strings.Join(f.execContainers, ",")
	firstProbe := strings.Join(f.execs[0], " ")
	f.mu.Unlock()
	if probes != "worker,egress-proxy,worker" || !strings.Contains(firstProbe, "/dev/tcp/"+clusterIP+"/3128") {
		t.Fatalf("network probes = %s (%s)", probes, firstProbe)
	}
	if sel := dig(svc, "spec", "selector").(map[string]any); sel[LabelComponent] != ComponentProxy || sel[LabelTaskHash] != h {
		t.Fatalf("service selector = %v", sel)
	}

	// Worker pod hardening.
	w := f.obj("pods", "artex-w-"+h)
	if w == nil {
		t.Fatal("worker pod missing")
	}
	spec := dig(w, "spec")
	for k, want := range map[string]any{
		"automountServiceAccountToken": false, "enableServiceLinks": false, "hostNetwork": false,
		"hostPID": false, "hostIPC": false, "dnsPolicy": "None",
	} {
		if got := dig(spec, k); got != want {
			t.Errorf("worker spec.%s = %v, want %v", k, got, want)
		}
	}
	if dig(spec, "securityContext", "runAsNonRoot") != true || dig(spec, "securityContext", "runAsUser") != float64(WorkerUID) ||
		dig(spec, "securityContext", "seccompProfile", "type") != "RuntimeDefault" {
		t.Errorf("worker pod securityContext = %v", dig(spec, "securityContext"))
	}
	c := dig(spec, "containers", 0)
	if dig(c, "securityContext", "readOnlyRootFilesystem") != true || dig(c, "securityContext", "allowPrivilegeEscalation") != false ||
		dig(c, "securityContext", "privileged") != false || dig(c, "securityContext", "capabilities", "drop", 0) != "ALL" {
		t.Errorf("worker container securityContext = %v", dig(c, "securityContext"))
	}
	if dig(c, "image") != "artex-worker:test" || dig(c, "command", 0) != "/usr/local/bin/artex-exec-wrap" {
		t.Errorf("worker image/command = %v %v", dig(c, "image"), dig(c, "command"))
	}
	if dig(c, "volumeMounts", 0, "subPath") != "tasks/"+taskID || dig(c, "volumeMounts", 0, "mountPath") != "/workspace" {
		t.Errorf("worker workspace mount = %v", dig(c, "volumeMounts", 0))
	}
	if dig(spec, "volumes", 0, "persistentVolumeClaim", "claimName") != "artex-data" {
		t.Errorf("worker data volume = %v", dig(spec, "volumes", 0))
	}
	if len(dig(c, "volumeMounts").([]any)) != 3 {
		t.Errorf("worker has unexpected mounts: %v", dig(c, "volumeMounts"))
	}
	env := envOf(c)
	if env["HTTP_PROXY"] != "http://"+clusterIP+":3128" || env["ALL_PROXY"] != "socks5h://"+clusterIP+":1080" {
		t.Errorf("worker proxy env = %v (clusterIP %s)", env, clusterIP)
	}
	for k := range env {
		if IsForbiddenEnvName(k) {
			t.Errorf("worker env carries forbidden %s", k)
		}
	}
	if dig(w, "metadata", "annotations", AnnotationTaskID) != taskID {
		t.Errorf("worker annotations = %v", dig(w, "metadata", "annotations"))
	}

	// Proxy pod: scope in env, audit sub path, same hardening.
	p := f.obj("pods", "artex-p-"+h)
	pc := dig(p, "spec", "containers", 0)
	penv := envOf(pc)
	if penv["ARTEX_SCOPE_DOMAINS"] != "example.com" || penv["ARTEX_SCOPE_CIDRS"] != "203.0.113.0/24,10.1.2.3" || penv["ARTEX_TASK_ID"] != taskID {
		t.Errorf("proxy env = %v", penv)
	}
	if dig(pc, "volumeMounts", 0, "subPath") != "egress-audit/"+taskID || dig(pc, "volumeMounts", 0, "mountPath") != "/audit" {
		t.Errorf("proxy audit mount = %v", dig(pc, "volumeMounts", 0))
	}
	if dig(p, "spec", "automountServiceAccountToken") != false || dig(pc, "securityContext", "readOnlyRootFilesystem") != true {
		t.Errorf("proxy pod not hardened")
	}

	// Worker policy: egress only to own proxy on proxy ports, no ingress.
	wp := f.obj("networkpolicies", "artex-w-"+h)
	if dig(wp, "spec", "podSelector", "matchLabels", LabelComponent) != ComponentWorker ||
		dig(wp, "spec", "podSelector", "matchLabels", LabelTaskHash) != h {
		t.Errorf("worker policy selector = %v", dig(wp, "spec", "podSelector"))
	}
	if n := len(dig(wp, "spec", "ingress").([]any)); n != 0 {
		t.Errorf("worker policy allows ingress: %v", dig(wp, "spec", "ingress"))
	}
	eg := dig(wp, "spec", "egress").([]any)
	if len(eg) != 1 || dig(eg[0], "to", 0, "podSelector", "matchLabels", LabelTaskHash) != h ||
		dig(eg[0], "to", 0, "podSelector", "matchLabels", LabelComponent) != ComponentProxy || len(dig(eg[0], "ports").([]any)) != 2 {
		t.Errorf("worker policy egress = %v", eg)
	}

	// Proxy policy: ingress only from own worker; egress DNS + public minus private + scope CIDRs.
	pp := f.obj("networkpolicies", "artex-p-"+h)
	if dig(pp, "spec", "ingress", 0, "from", 0, "podSelector", "matchLabels", LabelTaskHash) != h ||
		dig(pp, "spec", "ingress", 0, "from", 0, "podSelector", "matchLabels", LabelComponent) != ComponentWorker {
		t.Errorf("proxy policy ingress = %v", dig(pp, "spec", "ingress"))
	}
	peg := dig(pp, "spec", "egress").([]any)
	if dig(peg[0], "to", 0, "podSelector", "matchLabels", "k8s-app") != "kube-dns" {
		t.Errorf("proxy DNS rule = %v", peg[0])
	}
	except := dig(peg[1], "to", 0, "ipBlock", "except").([]any)
	if dig(peg[1], "to", 0, "ipBlock", "cidr") != "0.0.0.0/0" || len(except) != len(DefaultProxyDeniedCIDRs) {
		t.Errorf("proxy public rule = %v", peg[1])
	}
	var scope []string
	for _, blk := range dig(peg[2], "to").([]any) {
		scope = append(scope, dig(blk, "ipBlock", "cidr").(string))
	}
	if strings.Join(scope, ",") != "203.0.113.0/24,10.1.2.3/32" {
		t.Errorf("proxy scope rule = %v", scope)
	}

	// Per-task directories prepared for the mounts.
	for _, d := range []string{filepath.Join(b.cfg.WorkspaceRoot, taskID), filepath.Join(b.cfg.AuditRoot, taskID)} {
		if st, err := os.Stat(d); err != nil || !st.IsDir() {
			t.Errorf("dir %s not prepared: %v", d, err)
		}
	}
	if b.WorkerCount() != 1 {
		t.Fatalf("WorkerCount = %d", b.WorkerCount())
	}
}

func TestKubePinNodeAndWorkerLimits(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	b.cfg.PinNode = "k3d-artex-server-0"
	b.cfg.WorkerCPULimit, b.cfg.WorkerMemoryLimit = "500m", "1Gi"
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	h := kubeTaskHash("t1")
	for _, name := range []string{"artex-w-" + h, "artex-p-" + h} {
		term := dig(f.obj("pods", name), "spec", "affinity", "nodeAffinity", "requiredDuringSchedulingIgnoredDuringExecution", "nodeSelectorTerms", 0, "matchFields", 0)
		if dig(term, "key") != "metadata.name" || dig(term, "operator") != "In" || dig(term, "values", 0) != "k3d-artex-server-0" {
			t.Errorf("%s node affinity = %v", name, term)
		}
	}
	lim := dig(f.obj("pods", "artex-w-"+h), "spec", "containers", 0, "resources", "limits")
	if dig(lim, "cpu") != "500m" || dig(lim, "memory") != "1Gi" {
		t.Errorf("worker limits = %v", lim)
	}
	// Without PinNode there is no affinity at all.
	f2, srv2 := newFakeKubeAPI(t)
	b2 := newTestKubeBackend(t, f2, srv2)
	if _, err := b2.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	if a := dig(f2.obj("pods", "artex-w-"+h), "spec", "affinity"); a != nil {
		t.Errorf("unpinned worker has affinity %v", a)
	}
}

func TestKubeExecReusesTaskAndReportsExitCodes(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	creates := len(f.opsSnapshot())

	f.execFn = func(string, []string) (string, string, int) { return "", "boom", 3 }
	res, err := b.Exec(ctx, "t1", execReq("false"))
	if err != nil || res.ExitCode != 3 || res.Stderr != "boom" || res.TimedOut {
		t.Fatalf("nonzero exit: res=%+v err=%v", res, err)
	}
	f.execFn = func(string, []string) (string, string, int) { return "", "timeout", 124 }
	res, err = b.Exec(ctx, "t1", execReq("sleep", "999"))
	if err != nil || res.ExitCode != 124 || !res.TimedOut {
		t.Fatalf("timeout: res=%+v err=%v", res, err)
	}
	f.execFn = func(string, []string) (string, string, int) { return "", "", -1 }
	if _, err := b.Exec(ctx, "t1", execReq("x")); err == nil {
		t.Fatal("exec failure status (no exit code) not reported as error")
	}
	if got := len(f.opsSnapshot()); got != creates {
		t.Fatalf("second exec mutated cluster: %v", f.opsSnapshot()[creates:])
	}
}

func TestKubeExecTruncatesOutput(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	big := strings.Repeat("A", MaxOutputBytes+100*1024)
	f.execFn = func(string, []string) (string, string, int) { return big, "small", 0 }
	res, err := b.Exec(context.Background(), "t1", execReq("cat", "big"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Stdout) != MaxOutputBytes || !res.Truncated || res.Stderr != "small" {
		t.Fatalf("stdout=%d truncated=%v stderr=%q", len(res.Stdout), res.Truncated, res.Stderr)
	}
}

func TestKubeScopeChangeRecreatesOnlyProxy(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	h := kubeTaskHash("t1")
	req := execReq("true")
	req.ScopeDomains = []string{"a.example"}
	if _, err := b.Exec(ctx, "t1", req); err != nil {
		t.Fatal(err)
	}
	ip := dig(f.obj("services", "artex-p-"+h), "spec", "clusterIP")
	mark := len(f.opsSnapshot())

	req.ScopeDomains = []string{"b.example"}
	req.ScopeCIDRs = []string{"198.51.100.0/24"}
	if _, err := b.Exec(ctx, "t1", req); err != nil {
		t.Fatal(err)
	}
	ops := strings.Join(f.opsSnapshot()[mark:], ",")
	if !strings.Contains(ops, "delete pods/artex-p-"+h) || !strings.Contains(ops, "create pods/artex-p-"+h) {
		t.Fatalf("proxy not recreated: %s", ops)
	}
	if strings.Contains(ops, "pods/artex-w-") || strings.Contains(ops, "services/") {
		t.Fatalf("worker or service touched on scope change: %s", ops)
	}
	if !strings.Contains(ops, "update networkpolicies/artex-p-"+h) {
		t.Fatalf("proxy policy not updated: %s", ops)
	}
	if penv := envOf(dig(f.obj("pods", "artex-p-"+h), "spec", "containers", 0)); penv["ARTEX_SCOPE_DOMAINS"] != "b.example" {
		t.Fatalf("proxy scope env = %v", penv)
	}
	if dig(f.obj("services", "artex-p-"+h), "spec", "clusterIP") != ip {
		t.Fatal("service ClusterIP changed: worker proxy env would be stale")
	}
	peg := dig(f.obj("networkpolicies", "artex-p-"+h), "spec", "egress").([]any)
	if len(peg) != 3 || dig(peg[2], "to", 0, "ipBlock", "cidr") != "198.51.100.0/24" {
		t.Fatalf("proxy policy scope = %v", peg)
	}
}

func TestKubeWaitsForNetworkPolicyToApply(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	var probes atomic.Int32
	f.execFn = func(_ string, argv []string) (string, string, int) {
		if strings.Contains(strings.Join(argv, " "), "/dev/tcp/") {
			// The CNI has not programmed the policy yet for the first few probes.
			if probes.Add(1) <= 3 {
				return "", "connection refused", 1
			}
		}
		return "ok", "", 0
	}
	res, err := b.Exec(context.Background(), "t1", execReq("true"))
	if err != nil || res.Stdout != "ok" {
		t.Fatalf("exec = %+v, %v", res, err)
	}
	if probes.Load() != 4 {
		t.Fatalf("worker probe attempts = %d, want 4", probes.Load())
	}
}

func TestKubeNetworkNeverReadyFails(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	b.cfg.PodReadyTimeout = 1500 * time.Millisecond
	f.execFn = func(_ string, argv []string) (string, string, int) {
		if argv[0] == "getent" {
			return "", "", 2 // DNS blocked: the proxy policy never applied
		}
		return "", "", 0
	}
	_, err := b.Exec(context.Background(), "t1", execReq("true"))
	if err == nil || !strings.Contains(err.Error(), "proxy to cluster DNS") {
		t.Fatalf("err = %v", err)
	}
	if b.WorkerCount() != 0 {
		t.Fatal("task registered although its network never came up")
	}
}

func TestKubeRecreatesDeadWorker(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	h := kubeTaskHash("t1")
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	f.setPodPhase("artex-w-"+h, "Failed", false)
	mark := len(f.opsSnapshot())
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	// Policies are re-asserted (repairing any tampering) before the pod returns;
	// the proxy and the service are left alone.
	ops := strings.Join(f.opsSnapshot()[mark:], ",")
	want := "update networkpolicies/artex-w-" + h + ",update networkpolicies/artex-p-" + h +
		",delete pods/artex-w-" + h + ",create pods/artex-w-" + h
	if ops != want {
		t.Fatalf("ops\n got %s\nwant %s", ops, want)
	}
}

func TestKubeImagePullErrorFailsFast(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	b.cfg.PodReadyTimeout = 30 * time.Second
	f.podMode["artex-w-"+kubeTaskHash("t1")] = "pull-error"
	start := time.Now()
	_, err := b.Exec(context.Background(), "t1", execReq("true"))
	if err == nil || !strings.Contains(err.Error(), "ImagePullBackOff") {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("pull error waited for the full readiness timeout")
	}
	if b.WorkerCount() != 0 {
		t.Fatal("failed task tracked as a worker")
	}
}

func TestKubePodReadyTimeout(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	b.cfg.PodReadyTimeout = 700 * time.Millisecond
	f.podMode["artex-p-"+kubeTaskHash("t1")] = "pending"
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("err = %v", err)
	}
}

// A task pod that no node has room for (an autoscaler scale-up still under way)
// is a capacity condition: the exec fails with ErrCapacity, which the runner
// answers with 429 and the panel does not treat as the runner being down.
func TestKubePodUnschedulableAtTimeoutIsCapacity(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	b.cfg.PodReadyTimeout = 700 * time.Millisecond
	f.podMode["artex-w-"+kubeTaskHash("t1")] = "unschedulable"
	_, err := b.Exec(context.Background(), "t1", execReq("true"))
	if !errors.Is(err, ErrCapacity) || IsUnavailable(err) || !strings.Contains(err.Error(), "Insufficient cpu") ||
		!strings.Contains(err.Error(), "sandbox.podReadyTimeout") {
		t.Fatalf("err = %v", err)
	}

	rs, _ := NewRunnerServer("tok", "v", b)
	hs := httptest.NewServer(rs.Handler())
	defer hs.Close()
	_, err = NewClient(hs.URL, "tok").Exec(context.Background(), "t1", execReq("true"))
	if !errors.Is(err, ErrCapacity) || IsUnavailable(err) {
		t.Fatalf("client err = %v (want ErrCapacity, not unavailable)", err)
	}

	// Scheduled but slow (pending without the Unschedulable condition) stays a
	// plain timeout.
	f.podMode["artex-w-"+kubeTaskHash("t2")] = "pending"
	if _, err := b.Exec(context.Background(), "t2", execReq("true")); err == nil || errors.Is(err, ErrCapacity) || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("pending err = %v", err)
	}
}

// After a start timed out on pods that are still Pending (waiting for a node),
// the next exec keeps those pods and waits for them instead of deleting and
// recreating them, which would restart the wait for the autoscaler's node.
func TestKubeRetryKeepsPendingPods(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	b.cfg.PodReadyTimeout = 500 * time.Millisecond
	h := kubeTaskHash("t1")
	f.podMode["artex-w-"+h] = "unschedulable"
	f.podMode["artex-p-"+h] = "unschedulable"
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); !errors.Is(err, ErrCapacity) {
		t.Fatalf("first exec: %v", err)
	}
	wUID := f.obj("pods", "artex-w-"+h)

	// Still pending: the retry waits on the same pods and creates nothing.
	mark := len(f.opsSnapshot())
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); !errors.Is(err, ErrCapacity) {
		t.Fatalf("retry while pending: %v", err)
	}
	for _, op := range f.opsSnapshot()[mark:] {
		if strings.Contains(op, "pods/") {
			t.Fatalf("retry replaced a pending pod: %s", op)
		}
	}

	// The node arrived: the pods run, and the next exec uses them.
	f.setPodPhase("artex-w-"+h, "Running", true)
	f.setPodPhase("artex-p-"+h, "Running", true)
	mark = len(f.opsSnapshot())
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatalf("exec after the node arrived: %v", err)
	}
	for _, op := range f.opsSnapshot()[mark:] {
		if strings.Contains(op, "pods/") {
			t.Fatalf("exec replaced a pod that became ready: %s", op)
		}
	}
	if f.obj("pods", "artex-w-"+h) == nil || wUID == nil {
		t.Fatal("worker pod gone")
	}

	// A pending proxy with another scope, or a pending pod that cannot start, is
	// replaced as before.
	f.podMode["artex-w-"+kubeTaskHash("t2")] = "pull-error"
	if _, err := b.Exec(context.Background(), "t2", execReq("true")); err == nil {
		t.Fatal("pull error not reported")
	}
	mark = len(f.opsSnapshot())
	_, _ = b.Exec(context.Background(), "t2", execReq("true"))
	if ops := strings.Join(f.opsSnapshot()[mark:], " "); !strings.Contains(ops, "delete pods/artex-w-"+kubeTaskHash("t2")) {
		t.Fatalf("pod with an image pull error was not replaced: %s", ops)
	}
	f.podMode["artex-p-"+kubeTaskHash("t3")] = "unschedulable"
	f.podMode["artex-w-"+kubeTaskHash("t3")] = "unschedulable"
	_, _ = b.Exec(context.Background(), "t3", execReq("true"))
	mark = len(f.opsSnapshot())
	req := execReq("true")
	req.ScopeDomains = []string{"example.com"}
	_, _ = b.Exec(context.Background(), "t3", req)
	ops := strings.Join(f.opsSnapshot()[mark:], " ")
	if !strings.Contains(ops, "delete pods/artex-p-"+kubeTaskHash("t3")) || strings.Contains(ops, "delete pods/artex-w-"+kubeTaskHash("t3")) {
		t.Fatalf("scope change: want the pending proxy replaced and the pending worker kept: %s", ops)
	}
}

func TestKubeRefusesForeignService(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	h := kubeTaskHash("t1")
	f.objs["services"]["artex-p-"+h] = map[string]any{
		"metadata": map[string]any{"name": "artex-p-" + h, "labels": map[string]any{"app": "evil"}},
		"spec":     map[string]any{"clusterIP": "10.43.9.9"},
	}
	_, err := b.Exec(context.Background(), "t1", execReq("true"))
	if err == nil || !strings.Contains(err.Error(), "untrusted labels") {
		t.Fatalf("err = %v", err)
	}
	if f.count("pods") != 0 {
		t.Fatal("pods created behind a foreign service")
	}
}

func TestKubeKill(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	h := kubeTaskHash("t1")
	if err := b.Kill(ctx, "t1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("kill unknown = %v", err)
	}
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	f.execFn = nil
	if err := b.Kill(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.lastExec(), " "); got != "/usr/local/bin/artex-exec-wrap --kill-uid 10001" {
		t.Fatalf("kill argv = %q", got)
	}
	if f.obj("pods", "artex-w-"+h) == nil {
		t.Fatal("successful kill-uid removed the worker")
	}

	// kill-uid fails: fall back to deleting the worker pod; next exec recreates it.
	f.execFn = func(string, []string) (string, string, int) { return "", "survivors", 1 }
	if err := b.Kill(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	if f.obj("pods", "artex-w-"+h) != nil {
		t.Fatal("worker pod survived a failed kill-uid")
	}
	if f.obj("pods", "artex-p-"+h) == nil {
		t.Fatal("proxy pod removed by Kill")
	}
	f.execFn = nil
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	if f.obj("pods", "artex-w-"+h) == nil {
		t.Fatal("worker not recreated after kill fallback")
	}
}

func TestKubeExecCancelKillsTask(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	var killed atomic.Bool
	f.execFn = func(_ string, argv []string) (string, string, int) {
		if len(argv) > 1 && argv[1] == "--kill-uid" {
			killed.Store(true)
			return "", "", 0
		}
		<-release
		return "", "", 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err := b.Exec(ctx, "t1", execReq("sleep", "100"))
	close(release)
	if err == nil {
		t.Fatal("cancelled exec returned no error")
	}
	if !killed.Load() {
		t.Fatal("cancelled exec did not kill the task's processes")
	}
}

func TestKubeDelete(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if err := b.Delete(ctx, "t1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete unknown = %v", err)
	}
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Exec(ctx, "t2", execReq("true")); err != nil {
		t.Fatal(err)
	}
	if err := b.Delete(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	h1, h2 := kubeTaskHash("t1"), kubeTaskHash("t2")
	for _, kind := range []string{"pods", "services", "networkpolicies"} {
		for _, pfx := range []string{"artex-w-", "artex-p-"} {
			if f.obj(kind, pfx+h1) != nil {
				t.Errorf("%s/%s%s survived Delete", kind, pfx, h1)
			}
		}
	}
	if f.obj("pods", "artex-w-"+h2) == nil || f.obj("networkpolicies", "artex-w-"+h2) == nil {
		t.Fatal("Delete removed another task's objects")
	}
	// Policies go after pods: no window where a pod exists without its policy.
	ops := f.opsSnapshot()
	lastPod, firstPol := -1, len(ops)
	for i, op := range ops {
		if strings.HasPrefix(op, "delete pods/") && strings.HasSuffix(op, h1) {
			lastPod = i
		}
		if strings.HasPrefix(op, "delete networkpolicies/") && i < firstPol {
			firstPol = i
		}
	}
	if lastPod > firstPol {
		t.Fatalf("policy deleted before pod: %v", ops)
	}
	if _, err := os.Stat(filepath.Join(b.cfg.WorkspaceRoot, "t1")); err != nil {
		t.Fatalf("workspace removed by Delete: %v", err)
	}
	if b.WorkerCount() != 1 {
		t.Fatalf("WorkerCount = %d", b.WorkerCount())
	}
}

func TestKubeRecoverAdoptsOnlyManagedPods(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if _, err := b.Exec(ctx, "good", execReq("true")); err != nil {
		t.Fatal(err)
	}
	// A pod with runner labels whose annotation does not hash to its label, a pod with
	// an invalid task id, and an unlabelled pod: none may be adopted.
	f.objs["pods"]["artex-w-forged"] = map[string]any{"metadata": map[string]any{"name": "artex-w-forged",
		"labels":      map[string]any{LabelManagedBy: ManagedByRunner, LabelComponent: ComponentWorker, LabelTaskHash: "0000000000000000"},
		"annotations": map[string]any{AnnotationTaskID: "victim"}}}
	f.objs["pods"]["artex-w-bad"] = map[string]any{"metadata": map[string]any{"name": "artex-w-bad",
		"labels":      map[string]any{LabelManagedBy: ManagedByRunner, LabelComponent: ComponentWorker, LabelTaskHash: kubeTaskHash("../x")},
		"annotations": map[string]any{AnnotationTaskID: "../x"}}}
	f.objs["pods"]["other"] = map[string]any{"metadata": map[string]any{"name": "other", "labels": map[string]any{"app": "x"}}}

	fresh := newTestKubeBackend(t, f, srv)
	n, err := fresh.Recover(ctx)
	if err != nil || n != 1 {
		t.Fatalf("Recover = %d, %v", n, err)
	}
	kt := fresh.tasks["good"]
	h := kubeTaskHash("good")
	if kt == nil || kt.workerPod != "artex-w-"+h || kt.proxyPod != "artex-p-"+h || kt.proxyIP == "" || kt.scopeHash == "" {
		t.Fatalf("recovered task = %+v", kt)
	}
	// After recovery the same scope needs no cluster changes, and Kill/Delete work.
	mark := len(f.opsSnapshot())
	if _, err := fresh.Exec(ctx, "good", execReq("true")); err != nil {
		t.Fatal(err)
	}
	if ops := f.opsSnapshot()[mark:]; len(ops) != 0 {
		t.Fatalf("exec after recover mutated cluster: %v", ops)
	}
	if err := fresh.Delete(ctx, "good"); err != nil {
		t.Fatal(err)
	}
}

func TestKubeConcurrentExecSameTaskCreatesOnce(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	creates := 0
	for _, op := range f.opsSnapshot() {
		if strings.HasPrefix(op, "create pods/") || strings.HasPrefix(op, "delete pods/") {
			creates++
		}
	}
	if creates != 2 {
		t.Fatalf("pod create/delete ops = %d: %v", creates, f.opsSnapshot())
	}
}

func TestKubePingAndRunnerHealth(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	if err := b.Ping(context.Background()); err != nil {
		t.Fatalf("ping: %v", err)
	}
	f.failPing.Store(true)
	if err := b.Ping(context.Background()); !errors.Is(err, ErrDockerUnavailable) {
		t.Fatalf("ping with RBAC denied = %v, want ErrDockerUnavailable", err)
	}

	rs, err := NewRunnerServer("tok", "v", b)
	if err != nil {
		t.Fatal(err)
	}
	h := httptest.NewServer(rs.Handler())
	defer h.Close()
	get := func() int {
		req, _ := http.NewRequest(http.MethodGet, h.URL+"/v1/health", nil)
		req.Header.Set("Authorization", "Bearer tok")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := get(); code != http.StatusConflict {
		t.Fatalf("health with API denied = %d", code)
	}
	f.failPing.Store(false)
	if code := get(); code != http.StatusOK {
		t.Fatalf("health = %d", code)
	}
}

func TestKubeRunnerHTTPEndToEnd(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	rs, _ := NewRunnerServer("tok", "v", b)
	h := httptest.NewServer(rs.Handler())
	defer h.Close()
	c := NewClient(h.URL, "tok")
	ctx := context.Background()
	f.execFn = func(_ string, argv []string) (string, string, int) { return "out:" + argv[len(argv)-1], "", 0 }
	res, err := c.Exec(ctx, "Task.HTTP", ExecRequest{Argv: []string{"echo", "x"}})
	if err != nil || res.Stdout != "out:x" {
		t.Fatalf("exec via client = %+v, %v", res, err)
	}
	if _, err := c.Exec(ctx, "Task.HTTP", ExecRequest{Argv: []string{"x"}, Workdir: "/etc"}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("workdir escape = %v", err)
	}
	if _, err := c.Exec(ctx, "Task.HTTP", ExecRequest{Argv: []string{"x"}, Env: map[string]string{"AWS_SECRET": "x"}}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("forbidden env = %v", err)
	}
	if _, err := c.Kill(ctx, "Task.HTTP"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Delete(ctx, "Task.HTTP"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Delete(ctx, "Task.HTTP"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete = %v", err)
	}
}

func TestKubeAPIUnauthorizedIsUnavailable(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	if err := os.WriteFile(b.cfg.TokenPath, []byte("wrong"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b.Ping(context.Background()); !IsUnavailable(err) {
		t.Fatalf("ping with bad token = %v", err)
	}
	// Token is re-read per request: rotating it back restores access.
	if err := os.WriteFile(b.cfg.TokenPath, []byte(f.token), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b.Ping(context.Background()); err != nil {
		t.Fatalf("ping after token rotation: %v", err)
	}
}
