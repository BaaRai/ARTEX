package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// statusBackend is a fakeBackend that also reports status.
type statusBackend struct {
	*fakeBackend
	res   TasksResponse
	err   error
	calls atomic.Int32
}

func (s *statusBackend) Status(context.Context) (TasksResponse, error) {
	s.calls.Add(1)
	return s.res, s.err
}

func rawGet(t *testing.T, url, token string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	if token != "" {
		req.Header.Set("Authorization", token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func TestRunnerTasksRequiresAuth(t *testing.T) {
	sb := &statusBackend{fakeBackend: newFakeBackend(), res: TasksResponse{Backend: BackendDocker}}
	rs, err := NewRunnerServer("tok", "v", sb)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()

	for name, hdr := range map[string]string{
		"none":         "",
		"wrong":        "Bearer nope",
		"basic":        "Basic dG9r",
		"prefix-only":  "Bearer ",
		"token-prefix": "Bearer to",
		"token-suffix": "Bearer tok2",
	} {
		code, raw := rawGet(t, srv.URL+"/v1/tasks", hdr)
		if code != http.StatusUnauthorized {
			t.Fatalf("%s: code = %d body=%s", name, code, raw)
		}
		if strings.Contains(string(raw), "tasks") {
			t.Fatalf("%s: unauthorized body leaks task data: %s", name, raw)
		}
	}
	if n := sb.calls.Load(); n != 0 {
		t.Fatalf("backend Status called %d times without valid auth", n)
	}
	for _, c := range []*Client{NewClient(srv.URL, "wrong"), NewClient(srv.URL, "")} {
		if _, err := c.Tasks(context.Background()); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("client Tasks err = %v, want ErrUnauthorized", err)
		}
	}
	// The endpoint is read-only: other methods on the collection are not routed.
	for _, m := range []string{http.MethodPost, http.MethodDelete, http.MethodPut} {
		req, _ := http.NewRequest(m, srv.URL+"/v1/tasks", nil)
		req.Header.Set("Authorization", "Bearer tok")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed && resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s /v1/tasks = %d", m, resp.StatusCode)
		}
	}
}

func TestRunnerTasksShapeAndClient(t *testing.T) {
	sb := &statusBackend{fakeBackend: newFakeBackend(), res: TasksResponse{
		Backend:   BackendKubernetes,
		Namespace: "artex",
		Tasks: []TaskStatus{{
			TaskID:          "7",
			Tracked:         true,
			Worker:          ComponentStatus{Name: "artex-w-x", State: "Running", Ready: true, StartedAt: "2026-01-02T03:04:05Z", Node: "n1", IP: "10.42.0.7"},
			Proxy:           ComponentStatus{Name: "artex-p-x", State: "Pending", Reason: "ContainerCreating"},
			ProxyIP:         "10.43.0.9",
			ScopeDomains:    []string{"example.com"},
			ScopeHash:       "abcd1234",
			NetworkPolicies: []string{"artex-w-x", "artex-p-x"},
		}},
	}}
	rs, _ := NewRunnerServer("tok", "v", sb)
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()

	code, raw := rawGet(t, srv.URL+"/v1/tasks", "Bearer tok")
	if code != http.StatusOK {
		t.Fatalf("code = %d body=%s", code, raw)
	}
	var wire map[string]any
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	if wire["backend"] != "kubernetes" || wire["supported"] != true || wire["namespace"] != "artex" {
		t.Fatalf("wire = %s", raw)
	}
	task := wire["tasks"].([]any)[0].(map[string]any)
	for _, k := range []string{"task_id", "tracked", "worker", "proxy", "proxy_ip", "scope_domains", "scope_cidrs", "scope_hash", "network_policies"} {
		if _, ok := task[k]; !ok {
			t.Fatalf("task is missing %q: %s", k, raw)
		}
	}
	// A nil scope list is sent as [] so a client can always iterate it.
	if c, ok := task["scope_cidrs"].([]any); !ok || len(c) != 0 {
		t.Fatalf("scope_cidrs = %#v, want []", task["scope_cidrs"])
	}
	worker := task["worker"].(map[string]any)
	for _, k := range []string{"name", "state", "ready", "started_at", "node", "ip"} {
		if _, ok := worker[k]; !ok {
			t.Fatalf("worker is missing %q: %s", k, raw)
		}
	}

	got, err := NewClient(srv.URL, "tok").Tasks(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := sb.res
	want.Supported = true
	want.Tasks[0].ScopeCIDRs = []string{}
	// The runner classifies a task the backend left without a health: the proxy
	// is not ready, so the task is degraded.
	want.Tasks[0].Health = HealthDegraded
	want.Summary = TaskSummary{Total: 1, Expected: 1, Degraded: 1}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("client Tasks\n got %+v\nwant %+v", got, want)
	}

	// Backend failure -> 409, mapped to ErrDockerUnavailable by the client.
	sb.err = ErrDockerUnavailable
	if _, err := NewClient(srv.URL, "tok").Tasks(context.Background()); !errors.Is(err, ErrDockerUnavailable) {
		t.Fatalf("Tasks with backend down = %v", err)
	}
	sb.err = errors.New("boom")
	if _, err := NewClient(srv.URL, "tok").Tasks(context.Background()); !errors.Is(err, ErrRunnerUnavailable) {
		t.Fatalf("Tasks with backend error = %v", err)
	}
}

func TestRunnerTasksWithoutStatusReporter(t *testing.T) {
	rs, _ := NewRunnerServer("tok", "v", newFakeBackend())
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	code, raw := rawGet(t, srv.URL+"/v1/tasks", "Bearer tok")
	if code != http.StatusOK || !strings.Contains(string(raw), `"tasks":[]`) || !strings.Contains(string(raw), `"supported":false`) {
		t.Fatalf("code = %d body = %s", code, raw)
	}
	got, err := NewClient(srv.URL, "tok").Tasks(context.Background())
	if err != nil || got.Supported || got.Tasks == nil || len(got.Tasks) != 0 {
		t.Fatalf("Tasks = %+v, %v", got, err)
	}
}

func TestClientTasksEdgeCases(t *testing.T) {
	// A runner that predates the endpoint answers 404.
	old := httptest.NewServer(http.NotFoundHandler())
	defer old.Close()
	got, err := NewClient(old.URL, "tok").Tasks(context.Background())
	if !errors.Is(err, ErrNotFound) || got.Tasks == nil {
		t.Fatalf("old runner: %+v, %v", got, err)
	}
	// Unreachable runner.
	old.Close()
	if _, err := NewClient(old.URL, "tok").Tasks(context.Background()); !errors.Is(err, ErrRunnerUnavailable) {
		t.Fatalf("unreachable runner = %v", err)
	}
	if _, err := NewClient("", "tok").Tasks(context.Background()); !errors.Is(err, ErrRunnerUnavailable) {
		t.Fatalf("empty URL = %v", err)
	}
	var nilClient *Client
	if _, err := nilClient.Tasks(context.Background()); !errors.Is(err, ErrRunnerUnavailable) {
		t.Fatalf("nil client = %v", err)
	}
	// Garbage body.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }))
	defer bad.Close()
	if _, err := NewClient(bad.URL, "tok").Tasks(context.Background()); err == nil {
		t.Fatal("garbage body decoded without error")
	}
}

func findTask(t *testing.T, res TasksResponse, id string) TaskStatus {
	t.Helper()
	for _, ts := range res.Tasks {
		if ts.TaskID == id {
			return ts
		}
	}
	t.Fatalf("task %q not in %+v", id, res.Tasks)
	return TaskStatus{}
}

func TestKubeStatus(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()

	// No tasks: an empty, non-nil list.
	res, err := b.Status(ctx)
	if err != nil || res.Backend != BackendKubernetes || res.Namespace != "artex" || res.Tasks == nil || len(res.Tasks) != 0 {
		t.Fatalf("empty Status = %+v, %v", res, err)
	}

	reqA := execReq("true")
	reqA.ScopeDomains = []string{"example.com", "api.example.com"}
	reqA.ScopeCIDRs = []string{"203.0.113.0/24"}
	for id, req := range map[string]ExecRequest{"alpha": reqA, "beta": execReq("true"), "gamma": execReq("true"), "Delta.4": execReq("true")} {
		if _, err := b.Exec(ctx, id, req); err != nil {
			t.Fatalf("exec %s: %v", id, err)
		}
	}
	hA, hB, hG := kubeTaskHash("alpha"), kubeTaskHash("beta"), kubeTaskHash("gamma")

	f.mu.Lock()
	// alpha: server-populated fields on both pods.
	wa := f.objs["pods"]["artex-w-"+hA]
	wa["spec"].(map[string]any)["nodeName"] = "node-1"
	wa["status"].(map[string]any)["startTime"] = "2026-11-30T10:00:00Z"
	wa["status"].(map[string]any)["podIP"] = "10.42.0.21"
	pa := f.objs["pods"]["artex-p-"+hA]
	pa["spec"].(map[string]any)["nodeName"] = "node-2"
	pa["status"].(map[string]any)["podIP"] = "10.42.1.5"
	// beta: the proxy pod is gone.
	delete(f.objs["pods"], "artex-p-"+hB)
	// gamma: the worker is pending on an image pull, the proxy is terminating.
	f.objs["pods"]["artex-w-"+hG]["status"] = map[string]any{"phase": "Pending", "containerStatuses": []any{map[string]any{
		"ready": false, "state": map[string]any{"waiting": map[string]any{"reason": "ImagePullBackOff", "message": "secret-registry-detail"}},
	}}}
	f.objs["pods"]["artex-p-"+hG]["metadata"].(map[string]any)["deletionTimestamp"] = "2026-11-30T10:05:00Z"
	// Foreign pods: forged hash, invalid task id, unknown component, unlabelled,
	// and a managed-by label with a different value.
	f.objs["pods"]["artex-w-forged"] = map[string]any{"metadata": map[string]any{"name": "artex-w-forged",
		"labels":      map[string]any{LabelManagedBy: ManagedByRunner, LabelComponent: ComponentWorker, LabelTaskHash: "0000000000000000"},
		"annotations": map[string]any{AnnotationTaskID: "victim"}}, "status": map[string]any{"phase": "Running"}}
	f.objs["pods"]["artex-w-bad"] = map[string]any{"metadata": map[string]any{"name": "artex-w-bad",
		"labels":      map[string]any{LabelManagedBy: ManagedByRunner, LabelComponent: ComponentWorker, LabelTaskHash: kubeTaskHash("../x")},
		"annotations": map[string]any{AnnotationTaskID: "../x"}}}
	f.objs["pods"]["artex-x-odd"] = map[string]any{"metadata": map[string]any{"name": "artex-x-odd",
		"labels":      map[string]any{LabelManagedBy: ManagedByRunner, LabelComponent: "sidecar", LabelTaskHash: kubeTaskHash("odd")},
		"annotations": map[string]any{AnnotationTaskID: "odd"}}}
	f.objs["pods"]["other"] = map[string]any{"metadata": map[string]any{"name": "other", "labels": map[string]any{"app": "x"}}}
	f.objs["pods"]["imposter"] = map[string]any{"metadata": map[string]any{"name": "imposter",
		"labels":      map[string]any{LabelManagedBy: "someone-else", LabelComponent: ComponentWorker, LabelTaskHash: kubeTaskHash("imp")},
		"annotations": map[string]any{AnnotationTaskID: "imp"}}}
	f.mu.Unlock()

	mark := len(f.opsSnapshot())
	res, err = b.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ops := f.opsSnapshot()[mark:]; len(ops) != 0 {
		t.Fatalf("Status mutated the cluster: %v", ops)
	}
	var ids []string
	for _, ts := range res.Tasks {
		ids = append(ids, ts.TaskID)
	}
	if want := []string{"Delta.4", "alpha", "beta", "gamma"}; !reflect.DeepEqual(ids, want) {
		t.Fatalf("task ids = %v, want %v (sorted, foreign pods ignored)", ids, want)
	}

	a := findTask(t, res, "alpha")
	if !a.Tracked || a.ProxyIP == "" || net.ParseIP(a.ProxyIP) == nil || len(a.ScopeHash) != 8 {
		t.Fatalf("alpha = %+v", a)
	}
	if want := (ComponentStatus{Name: "artex-w-" + hA, State: "Running", Ready: true, StartedAt: "2026-11-30T10:00:00Z", Node: "node-1", IP: "10.42.0.21"}); a.Worker != want {
		t.Fatalf("alpha worker = %+v, want %+v", a.Worker, want)
	}
	if want := (ComponentStatus{Name: "artex-p-" + hA, State: "Running", Ready: true, Node: "node-2", IP: "10.42.1.5"}); a.Proxy != want {
		t.Fatalf("alpha proxy = %+v, want %+v", a.Proxy, want)
	}
	if !reflect.DeepEqual(a.ScopeDomains, []string{"example.com", "api.example.com"}) || !reflect.DeepEqual(a.ScopeCIDRs, []string{"203.0.113.0/24"}) {
		t.Fatalf("alpha scope = %v %v", a.ScopeDomains, a.ScopeCIDRs)
	}
	if !reflect.DeepEqual(a.NetworkPolicies, []string{"artex-w-" + hA, "artex-p-" + hA}) {
		t.Fatalf("alpha policies = %v", a.NetworkPolicies)
	}
	for _, name := range a.NetworkPolicies {
		if f.obj("networkpolicies", name) == nil {
			t.Fatalf("reported policy %s does not exist", name)
		}
	}

	be := findTask(t, res, "beta")
	if be.Worker.State != "Running" || !be.Worker.Ready {
		t.Fatalf("beta worker = %+v", be.Worker)
	}
	if want := (ComponentStatus{Name: "artex-p-" + hB, State: StateMissing}); be.Proxy != want {
		t.Fatalf("beta proxy = %+v, want %+v", be.Proxy, want)
	}
	if be.ScopeDomains == nil || be.ScopeCIDRs == nil || len(be.ScopeDomains) != 0 {
		t.Fatalf("beta scope = %#v %#v", be.ScopeDomains, be.ScopeCIDRs)
	}

	g := findTask(t, res, "gamma")
	if g.Worker.State != "Pending" || g.Worker.Ready || g.Worker.Reason != "ImagePullBackOff" {
		t.Fatalf("gamma worker = %+v", g.Worker)
	}
	if g.Proxy.State != StateTerminating || g.Proxy.Ready {
		t.Fatalf("gamma proxy = %+v", g.Proxy)
	}
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), "secret-registry-detail") {
		t.Fatal("Status leaked a container waiting message")
	}

	// Not ready while running.
	f.setPodPhase("artex-w-"+hA, "Running", false)
	res, _ = b.Status(ctx)
	if w := findTask(t, res, "alpha").Worker; w.State != "Running" || w.Ready {
		t.Fatalf("unready worker = %+v", w)
	}

	// A fresh runner (nothing tracked) still reports pods it has not adopted,
	// and scope comes from the proxy pod rather than runner memory.
	fresh := newTestKubeBackend(t, f, srv)
	res, err = fresh.Status(ctx)
	if err != nil || len(res.Tasks) != 4 {
		t.Fatalf("fresh Status = %+v, %v", res, err)
	}
	fa := findTask(t, res, "alpha")
	if fa.Tracked || fa.ProxyIP != "" || !reflect.DeepEqual(fa.ScopeDomains, a.ScopeDomains) || fa.ScopeHash != a.ScopeHash {
		t.Fatalf("fresh alpha = %+v", fa)
	}
	if fresh.WorkerCount() != 0 {
		t.Fatal("Status adopted tasks")
	}

	// A tracked task whose pods are all gone is still listed.
	f.mu.Lock()
	delete(f.objs["pods"], "artex-w-"+hB)
	f.mu.Unlock()
	res, _ = b.Status(ctx)
	if be := findTask(t, res, "beta"); be.Worker.State != StateMissing || be.Proxy.State != StateMissing || !be.Tracked {
		t.Fatalf("beta without pods = %+v", be)
	}

	// Delete removes it from the status.
	if err := b.Delete(ctx, "beta"); err != nil {
		t.Fatal(err)
	}
	res, _ = b.Status(ctx)
	if len(res.Tasks) != 3 {
		t.Fatalf("after delete: %+v", res.Tasks)
	}
}

func TestKubeStatusUsesOnePodList(t *testing.T) {
	f, api := newFakeKubeAPI(t)
	var mu sync.Mutex
	var reqs []string
	counting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqs = append(reqs, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
		mu.Unlock()
		f.serve(w, r)
	}))
	defer counting.Close()
	_ = api
	b := newTestKubeBackend(t, f, counting)
	ctx := context.Background()
	for _, id := range []string{"a", "b", "c"} {
		if _, err := b.Exec(ctx, id, execReq("true")); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	reqs = nil
	mu.Unlock()
	if _, err := b.Status(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reqs) != 1 || !strings.HasPrefix(reqs[0], "GET /api/v1/namespaces/artex/pods?") || !strings.Contains(reqs[0], "artex.managed_by%3Dartex-runner") {
		t.Fatalf("Status requests = %v, want one label-selected pod list", reqs)
	}
}

func TestKubeStatusAPIFailure(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	f.failPing.Store(true)
	if _, err := b.Status(context.Background()); !errors.Is(err, ErrDockerUnavailable) {
		t.Fatalf("Status with RBAC denied = %v, want ErrDockerUnavailable", err)
	}
	rs, _ := NewRunnerServer("tok", "v", b)
	h := httptest.NewServer(rs.Handler())
	defer h.Close()
	if code, _ := rawGet(t, h.URL+"/v1/tasks", "Bearer tok"); code != http.StatusConflict {
		t.Fatalf("/v1/tasks with API denied = %d", code)
	}
	f.failPing.Store(false)
	srv.Close()
	if _, err := b.Status(context.Background()); !errors.Is(err, ErrDockerUnavailable) {
		t.Fatalf("Status with API down = %v", err)
	}
}

func TestKubeStatusOverRunnerHTTP(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	rs, _ := NewRunnerServer("tok", "v", b)
	h := httptest.NewServer(rs.Handler())
	defer h.Close()
	c := NewClient(h.URL, "tok")
	ctx := context.Background()
	req := ExecRequest{Argv: []string{"true"}, ScopeDomains: []string{"example.org"}}
	if _, err := c.Exec(ctx, "42", req); err != nil {
		t.Fatal(err)
	}
	res, err := c.Tasks(ctx)
	if err != nil || !res.Supported || res.Backend != BackendKubernetes || len(res.Tasks) != 1 {
		t.Fatalf("Tasks = %+v, %v", res, err)
	}
	ts := res.Tasks[0]
	if ts.TaskID != "42" || !ts.Worker.Ready || !ts.Proxy.Ready || !reflect.DeepEqual(ts.ScopeDomains, []string{"example.org"}) {
		t.Fatalf("task = %+v", ts)
	}
}

func TestKubeStatusConcurrentWithExec(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := b.Exec(ctx, "t"+string(rune('a'+i)), execReq("true")); err != nil {
				t.Error(err)
			}
		}()
		go func() {
			defer wg.Done()
			for range 5 {
				if _, err := b.Status(ctx); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	res, err := b.Status(ctx)
	if err != nil || len(res.Tasks) != 4 {
		t.Fatalf("Status = %+v, %v", res, err)
	}
}

// fakeDockerStatus serves the container list and inspect calls Status makes.
type fakeDockerStatus struct {
	mu          sync.Mutex
	list        []map[string]any
	inspect     map[string]map[string]any
	listCode    int
	listFilters []string
	other       []string
}

func (f *fakeDockerStatus) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := r.URL.Path
	switch {
	case r.Method == http.MethodGet && p == "/containers/json":
		f.listFilters = append(f.listFilters, r.URL.Query().Get("filters")+"|all="+r.URL.Query().Get("all"))
		if f.listCode != 0 {
			w.WriteHeader(f.listCode)
			return
		}
		_ = json.NewEncoder(w).Encode(f.list)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/json"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/json")
		in, ok := f.inspect[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(in)
	default:
		f.other = append(f.other, r.Method+" "+p)
		w.WriteHeader(http.StatusTeapot)
	}
}

func newFakeDockerStatusBackend(t *testing.T, f *fakeDockerStatus) *DockerBackend {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return NewDockerBackend(DockerConfig{SocketPath: sock})
}

func dockerLabels(task, component string) map[string]string {
	return map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: task, LabelComponent: component}
}

func TestDockerStatus(t *testing.T) {
	f := &fakeDockerStatus{
		list: []map[string]any{
			{"Id": "w1", "Names": []string{"/artex-worker-1"}, "State": "running", "Labels": dockerLabels("1", ComponentWorker)},
			{"Id": "p1", "Names": []string{"/artex-egress-1"}, "State": "running", "Labels": dockerLabels("1", ComponentProxy)},
			// Task 2: exited worker, no proxy.
			{"Id": "w2", "Names": []string{"/artex-worker-2"}, "State": "exited", "Labels": dockerLabels("2", ComponentWorker)},
			// Task 3: inspect fails for the proxy.
			{"Id": "p3", "Names": []string{"/artex-egress-3"}, "State": "running", "Labels": dockerLabels("3", ComponentProxy)},
			// Foreign: wrong managed-by, invalid task id, unknown component.
			{"Id": "x1", "Names": []string{"/x1"}, "State": "running", "Labels": map[string]string{LabelManagedBy: "other", LabelTask: "9", LabelComponent: ComponentWorker}},
			{"Id": "x2", "Names": []string{"/x2"}, "State": "running", "Labels": dockerLabels("../etc", ComponentWorker)},
			{"Id": "x3", "Names": []string{"/x3"}, "State": "running", "Labels": dockerLabels("8", "sidecar")},
			{"Id": "x4", "Names": []string{"/x4"}, "State": "running", "Labels": map[string]string{}},
		},
		inspect: map[string]map[string]any{
			"w1": {"Name": "/artex-worker-1",
				"State":           map[string]any{"Status": "running", "Running": true, "StartedAt": "2026-11-30T09:00:00.5Z"},
				"Config":          map[string]any{"Env": []string{"HOME=/home/exec"}},
				"NetworkSettings": map[string]any{"Networks": map[string]any{"artex-task-1": map[string]any{"IPAddress": "172.30.0.3"}}}},
			"p1": {"Name": "/artex-egress-1",
				"State":  map[string]any{"Status": "running", "Running": true, "StartedAt": "2026-11-30T08:59:00Z"},
				"Config": map[string]any{"Env": []string{"ARTEX_TASK_ID=1", "ARTEX_SCOPE_DOMAINS=example.com, b.example.com,", "ARTEX_SCOPE_CIDRS=198.51.100.0/24", "ARTEX_PROXY_PORT=3128"}},
				"NetworkSettings": map[string]any{"Networks": map[string]any{
					"artex-task-1": map[string]any{"IPAddress": "172.30.0.2"},
					"egress-net":   map[string]any{"IPAddress": "172.31.0.9"},
				}}},
			"w2": {"Name": "/artex-worker-2",
				"State":  map[string]any{"Status": "exited", "Running": false, "StartedAt": "2026-11-29T00:00:00Z", "Error": "oom"},
				"Config": map[string]any{}},
		},
	}
	b := newFakeDockerStatusBackend(t, f)
	seedTask(b, "1", "w1", "p1", "artex-task-1")
	seedTask(b, "ghost", "", "", "artex-task-ghost")

	res, err := b.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Backend != BackendDocker || res.Namespace != "" {
		t.Fatalf("res = %+v", res)
	}
	var ids []string
	for _, ts := range res.Tasks {
		ids = append(ids, ts.TaskID)
	}
	if want := []string{"1", "2", "3", "ghost"}; !reflect.DeepEqual(ids, want) {
		t.Fatalf("ids = %v, want %v", ids, want)
	}

	t1 := findTask(t, res, "1")
	if want := (ComponentStatus{Name: "artex-worker-1", State: "running", Ready: true, StartedAt: "2026-11-30T09:00:00.5Z", IP: "172.30.0.3"}); t1.Worker != want {
		t.Fatalf("worker 1 = %+v, want %+v", t1.Worker, want)
	}
	if want := (ComponentStatus{Name: "artex-egress-1", State: "running", Ready: true, StartedAt: "2026-11-30T08:59:00Z", IP: "172.30.0.2"}); t1.Proxy != want {
		t.Fatalf("proxy 1 = %+v, want %+v", t1.Proxy, want)
	}
	if !t1.Tracked || t1.ProxyIP != "172.30.0.2" || t1.Network != "artex-task-1" || len(t1.NetworkPolicies) != 0 {
		t.Fatalf("task 1 = %+v", t1)
	}
	if !reflect.DeepEqual(t1.ScopeDomains, []string{"example.com", "b.example.com"}) || !reflect.DeepEqual(t1.ScopeCIDRs, []string{"198.51.100.0/24"}) || len(t1.ScopeHash) != 8 {
		t.Fatalf("task 1 scope = %v %v %q", t1.ScopeDomains, t1.ScopeCIDRs, t1.ScopeHash)
	}

	t2 := findTask(t, res, "2")
	if want := (ComponentStatus{Name: "artex-worker-2", State: "exited", Reason: "oom"}); t2.Worker != want {
		t.Fatalf("worker 2 = %+v, want %+v", t2.Worker, want)
	}
	if want := (ComponentStatus{Name: "artex-egress-2", State: StateMissing}); t2.Proxy != want || t2.Tracked {
		t.Fatalf("task 2 = %+v", t2)
	}

	t3 := findTask(t, res, "3")
	if t3.Proxy.Name != "artex-egress-3" || t3.Proxy.State != "running" || !t3.Proxy.Ready || t3.Proxy.Reason != "inspect failed" || t3.Worker.State != StateMissing {
		t.Fatalf("task 3 = %+v", t3)
	}
	if t3.ScopeDomains == nil || len(t3.ScopeDomains) != 0 || t3.ScopeHash != "" {
		t.Fatalf("task 3 scope = %#v %q", t3.ScopeDomains, t3.ScopeHash)
	}

	gh := findTask(t, res, "ghost")
	if !gh.Tracked || gh.Worker.State != StateMissing || gh.Proxy.State != StateMissing {
		t.Fatalf("ghost = %+v", gh)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.other) != 0 {
		t.Fatalf("Status made non-read calls: %v", f.other)
	}
	if len(f.listFilters) != 1 || !strings.Contains(f.listFilters[0], `"artex.managed_by=artex-runner"`) || !strings.HasSuffix(f.listFilters[0], "|all=true") {
		t.Fatalf("list filters = %v", f.listFilters)
	}
}

func TestDockerStatusEmptyAndFailures(t *testing.T) {
	f := &fakeDockerStatus{list: []map[string]any{}}
	b := newFakeDockerStatusBackend(t, f)
	res, err := b.Status(context.Background())
	if err != nil || res.Tasks == nil || len(res.Tasks) != 0 {
		t.Fatalf("empty = %+v, %v", res, err)
	}
	f.mu.Lock()
	f.listCode = http.StatusInternalServerError
	f.mu.Unlock()
	if _, err := b.Status(context.Background()); !errors.Is(err, ErrDockerUnavailable) {
		t.Fatalf("list 500 = %v", err)
	}
	gone := NewDockerBackend(DockerConfig{SocketPath: filepath.Join(t.TempDir(), "nope.sock")})
	if _, err := gone.Status(context.Background()); !errors.Is(err, ErrDockerUnavailable) {
		t.Fatalf("no socket = %v", err)
	}
}

// Both backends must satisfy the optional interface.
var (
	_ StatusReporter = (*KubernetesBackend)(nil)
	_ StatusReporter = (*DockerBackend)(nil)
)
