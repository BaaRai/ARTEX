package sandbox

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func newTestKubeBackend(t *testing.T, f *fakeKubeAPI, srv *httptest.Server, mods ...func(*KubeConfig)) *KubernetesBackend {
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
		allowPlainHTTP:  true,
	}
	for _, m := range mods {
		m(&cfg)
	}
	b, err := NewKubernetesBackend(cfg)
	if err != nil {
		t.Fatalf("NewKubernetesBackend: %v", err)
	}
	return b
}

func execReq(argv ...string) ExecRequest {
	req := ExecRequest{Argv: argv}
	if err := ValidateExecRequest(&req); err != nil {
		panic(err)
	}
	return req
}

func TestKubeDeleteRemovesPoliciesOnlyAfterPodsAreGone(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	f.podLinger = 3 // a deleted pod stays visible (terminating) for 3 GETs
	for _, id := range []string{"t1", "t2"} {
		if _, err := b.Exec(ctx, id, execReq("true")); err != nil {
			t.Fatal(err)
		}
	}
	mark := len(f.opsSnapshot())
	if err := b.Delete(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	h := kubeTaskHash("t1")
	ops := f.opsSnapshot()[mark:]
	firstPol, gone := -1, 0
	for i, op := range ops {
		if strings.HasPrefix(op, "gone pods/") {
			gone++
		}
		if strings.HasPrefix(op, "delete networkpolicies/") && firstPol < 0 {
			firstPol = i
			if gone != 2 {
				t.Fatalf("policy deleted while a pod still ran: %v", ops)
			}
		}
	}
	if firstPol < 0 || f.obj("networkpolicies", "artex-p-"+h) != nil || f.count("pods") != 2 {
		t.Fatalf("delete incomplete: %v", ops)
	}

	// A pod that cannot be deleted keeps its policies, and the task stays tracked.
	h2 := kubeTaskHash("t2")
	f.failDelete[b.getTask("t2").workerPod] = true
	err := b.Delete(ctx, "t2")
	if err == nil || strings.Contains(err.Error(), "etcd") {
		t.Fatalf("failed pod delete = %v (want error without the API body)", err)
	}
	if f.obj("networkpolicies", "artex-w-"+h2) == nil || f.obj("networkpolicies", "artex-p-"+h2) == nil || b.WorkerCount() != 1 {
		t.Fatal("policies removed although the worker pod is still running")
	}
	f.failDelete = map[string]bool{}
	if err := b.Delete(ctx, "t2"); err != nil {
		t.Fatal(err)
	}
	if f.count("pods")+f.count("services")+f.count("networkpolicies") != 0 {
		t.Fatalf("objects left: %v", f.opsSnapshot())
	}
	if err := b.Delete(ctx, "t2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete of nothing = %v", err)
	}
	b.mu.Lock()
	locks := len(b.locks)
	b.mu.Unlock()
	if locks != 0 {
		t.Fatalf("%d task locks left after Delete", locks)
	}
}

func TestKubeApplyPolicyUpdatesWithResourceVersionOnlyOwnPolicy(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	h := kubeTaskHash("t1")
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	// The fake enforces the API server rule: an update without resourceVersion is 422.
	pol := b.workerPolicyObj("artex-w-"+h, &kubeTask{taskID: "t1", hash: h})
	if err := b.do(ctx, http.MethodPut, b.nsPath("networkpolicies")+"/artex-w-"+h, pol, nil); !isKubeStatus(err, http.StatusUnprocessableEntity) {
		t.Fatalf("PUT without resourceVersion = %v", err)
	}
	rv := dig(f.obj("networkpolicies", "artex-w-"+h), "metadata", "resourceVersion")
	if err := b.applyPolicy(ctx, pol); err != nil {
		t.Fatalf("409 -> PUT: %v", err)
	}
	if got := dig(f.obj("networkpolicies", "artex-w-"+h), "metadata", "resourceVersion"); got == rv {
		t.Fatal("policy not replaced")
	}

	// A same-named policy without the runner's labels is never overwritten, and the
	// failed setup leaves nothing of its own behind.
	h2 := kubeTaskHash("t2")
	f.mu.Lock()
	f.objs["networkpolicies"]["artex-p-"+h2] = map[string]any{
		"metadata": map[string]any{"name": "artex-p-" + h2, "labels": map[string]any{"app": "x"}, "resourceVersion": "1"},
		"spec":     map[string]any{"podSelector": map[string]any{"foreign": true}}}
	f.mu.Unlock()
	_, err := b.Exec(ctx, "t2", execReq("true"))
	if err == nil || !strings.Contains(err.Error(), "not managed by the runner") {
		t.Fatalf("foreign policy = %v", err)
	}
	if dig(f.obj("networkpolicies", "artex-p-"+h2), "spec", "podSelector", "foreign") != true || f.obj("networkpolicies", "artex-w-"+h2) != nil {
		t.Fatal("foreign policy replaced or own policy left behind")
	}
}

func TestKubeDeniedCIDRsExtendDefaults(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	cfg := newTestKubeBackend(t, f, srv).cfg
	cfg.ProxyDeniedCIDRs = []string{"198.51.100.7/24", "10.0.0.0/8"}
	nb, err := NewKubernetesBackend(cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join(append(slices.Clone(DefaultProxyDeniedCIDRs), "198.51.100.0/24"), ",")
	if got := strings.Join(nb.cfg.ProxyDeniedCIDRs, ","); got != want {
		t.Fatalf("denied CIDRs = %s\nwant %s", got, want)
	}
	cfg.ProxyDeniedCIDRs = []string{"fc00::/7"}
	if _, err := NewKubernetesBackend(cfg); err == nil {
		t.Fatal("IPv6 denied CIDR accepted")
	}
	// An empty label map must not select every pod in the DNS namespace.
	cfg.ProxyDeniedCIDRs, cfg.DNSPodLabels = nil, map[string]string{}
	if nb, err = NewKubernetesBackend(cfg); err != nil || nb.cfg.DNSPodLabels["k8s-app"] != "kube-dns" {
		t.Fatalf("empty DNS labels: %v", err)
	}
}

func TestKubeCancelledExecKeepsTask(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	// A failed pod lookup (here a cancelled request) says nothing about the pods:
	// only this exec fails, and it is not reported as the runner being unavailable.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := b.Exec(ctx, "t1", execReq("true"))
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrDockerUnavailable) || f.count("pods")+f.count("networkpolicies") != 4 || b.WorkerCount() != 1 {
		t.Fatalf("cancelled exec = %v; %d pods, %d tasks", err, f.count("pods"), b.WorkerCount())
	}
}

func TestKubeWorkerPythonBytecodeEnvAndPycacheMounts(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"PYTHONPYCACHEPREFIX":     "/usr/local/lib/artex-pycache",
		"PYTHONDONTWRITEBYTECODE": "1",
		"PYTHONNOUSERSITE":        "1",
	}
	pod := f.obj("pods", b.getTask("t1").workerPod)
	ctr := dig(pod, "spec", "containers", 0)
	env := envOf(ctr)
	argv := f.lastExec()
	for k, v := range want {
		if env[k] != v {
			t.Errorf("pod env %s = %q, want %q", k, env[k], v)
		}
		if !slices.Contains(argv, k+"="+v) {
			t.Errorf("exec argv lacks %s=%s: %v", k, v, argv)
		}
	}
	if dig(ctr, "securityContext", "readOnlyRootFilesystem") != true {
		t.Fatal("worker rootfs is writable, so the prebuilt pycache is too")
	}
	vols := map[string]any{}
	for _, v := range dig(pod, "spec", "volumes").([]any) {
		vols[v.(map[string]any)["name"].(string)] = v
	}
	mounts := map[string]string{}
	for _, m := range dig(ctr, "volumeMounts").([]any) {
		mounts[m.(map[string]any)["mountPath"].(string)] = m.(map[string]any)["name"].(string)
	}
	for _, sub := range []string{"/workspace", "/tmp", "/home/exec"} {
		name, ok := mounts["/usr/local/lib/artex-pycache"+sub]
		if !ok {
			t.Errorf("no writable mount at the pycache %s subtree", sub)
			continue
		}
		if dig(vols[name], "emptyDir", "medium") != "Memory" || dig(vols[name], "emptyDir", "sizeLimit") != "64Mi" {
			t.Errorf("pycache %s volume = %v", sub, vols[name])
		}
	}
	if _, ok := mounts["/usr/local/lib/artex-pycache"]; ok {
		t.Error("the whole pycache prefix is writable")
	}
}
