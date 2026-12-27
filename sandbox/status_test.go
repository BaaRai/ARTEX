package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// statusClient serves b through a real runner and returns a client for it.
func statusClient(t *testing.T, b Backend) (*Client, string) {
	t.Helper()
	rs, err := NewRunnerServer("tok-status", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	t.Cleanup(srv.Close)
	return NewClient(srv.URL, "tok-status"), srv.URL
}

// rawTasks is the body of GET /v1/tasks as sent.
func rawTasks(t *testing.T, base string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, base+"/v1/tasks", nil)
	req.Header.Set("Authorization", "Bearer tok-status")
	rec := httptest.NewRecorder()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = rec.Body.ReadFrom(resp.Body)
	return resp.StatusCode, rec.Body.String()
}

func statusByID(t *testing.T, res TasksResponse, id string) TaskStatus {
	t.Helper()
	i := slices.IndexFunc(res.Tasks, func(ts TaskStatus) bool { return ts.TaskID == id })
	if i < 0 {
		t.Fatalf("task %s is not listed: %+v", id, res.Tasks)
	}
	return res.Tasks[i]
}

func TestRunnerTasksNeedsTokenAndCapability(t *testing.T) {
	c, base := statusClient(t, &stubTaskIDBackend{})
	if _, err := c.Tasks(t.Context()); !errors.Is(err, ErrNotFound) {
		t.Errorf("backend without status: err = %v, want ErrNotFound", err)
	}
	if _, err := NewClient(base, "wrong").Tasks(t.Context()); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("wrong token: err = %v, want ErrUnauthorized", err)
	}
	resp, err := http.Get(base + "/v1/tasks")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no token: HTTP %d, want 401", resp.StatusCode)
	}
}

func TestKubeTaskStatus(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) {
		c.CaptureUpstream = "panel:8788"
		c.CapturePodLabels = map[string]string{"app": "panel"}
	})
	ca, _ := testCert(t, true)
	req := execReq("id")
	req.Env = map[string]string{"MY_VALUE": "env-secret-value"}
	req.ScopeDomains, req.ScopeCIDRs = []string{"example.com", "=api.example.org"}, []string{"203.0.113.0/24"}
	req.DenyRules = []DenyRule{{Kind: "exact_domain", Pattern: "blocked.example.com"}}
	req.Capture = &ExecCapture{CACertPEM: ca, Token: "capture-token-value"}
	if _, err := b.Exec(t.Context(), "7", req); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	b.tasks["9"] = &kubeTask{taskID: "9", hash: kubeTaskHash("9")} // only a service or policy is left
	b.mu.Unlock()
	worker := f.pod("artex-w-")["metadata"].(map[string]any)["name"].(string)
	extra := func(name, id, hash, component string, mods map[string]any) {
		meta := map[string]any{
			"name": name, "annotations": map[string]any{AnnotationTaskID: id}, "creationTimestamp": "2026-12-24T10:00:00Z",
			"labels": map[string]any{LabelManagedBy: ManagedByRunner, LabelTaskHash: hash, LabelComponent: component},
		}
		for k, v := range mods {
			meta[k] = v
		}
		f.mu.Lock()
		f.objs["pods"][name] = map[string]any{"metadata": meta, "status": map[string]any{"phase": "Running"},
			"spec": map[string]any{"containers": []any{map[string]any{"name": "mcp", "env": []any{map[string]any{"name": "MCP_KEY", "value": "mcp-secret-value"}}}}}}
		f.mu.Unlock()
	}
	h7, h8 := kubeTaskHash("7"), kubeTaskHash("8")
	extra("artex-m-"+h7+"-aaaaaa", "7", h7, "mcp", nil)
	extra("artex-m-"+h7+"-bbbbbb", "7", h7, ComponentWorker, nil) // not a worker, whatever its label says
	extra("artex-w-"+h7+"-cccccc", "7", h7, ComponentWorker, map[string]any{"deletionTimestamp": "2026-12-25T10:00:00Z", "creationTimestamp": "2026-12-25T10:00:00Z"})
	extra("artex-w-"+h8+"-dddddd", "8", h8, ComponentWorker, nil)                  // a pod of a task the runner does not track
	extra("artex-w-"+h8+"-eeeeee", "7", h8, ComponentWorker, nil)                  // the annotation names another task
	extra("foreign", "../../etc", kubeTaskHash("../../etc"), ComponentWorker, nil) // no valid task ID
	ops, execs := f.opsSnapshot(), len(f.execs)

	// An exec under way holds the task lock: the status does not wait for it.
	unlock, _ := b.lockTask("7")
	defer unlock()
	c, base := statusClient(t, b)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	res, err := c.Tasks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Backend != BackendKubernetes || res.Total != 3 || len(res.Tasks) != 3 || res.Truncated {
		t.Fatalf("response = %+v", res)
	}
	ts := statusByID(t, res, "7")
	if ts.Health != HealthHealthy || !ts.Tracked || ts.Worker.Name != worker || ts.Worker.State != StateRunning || !ts.Proxy.Ready || ts.Extra != 2 {
		t.Errorf("task 7 = %+v, want a healthy task with worker %s and 2 extra pods", ts, worker)
	}
	if want := (ScopeStatus{Known: true, Domains: []string{"example.com", "=api.example.org"}, CIDRs: []string{"203.0.113.0/24"}, DenyRules: 1}); !reflect.DeepEqual(ts.Scope, want) {
		t.Errorf("scope = %+v, want %+v", ts.Scope, want)
	}
	if ts := statusByID(t, res, "8"); ts.Tracked || ts.Worker.CreatedAt != "2026-12-24T10:00:00Z" || ts.Proxy.State != StateMissing || ts.Scope.Known {
		t.Errorf("task 8 = %+v, want an untracked worker without a proxy or known scope", ts)
	}
	if ts := statusByID(t, res, "9"); ts.Health != HealthStopped || !ts.Tracked || ts.Worker.State != StateMissing {
		t.Errorf("task 9 = %+v, want stopped", ts)
	}
	_, body := rawTasks(t, base)
	for _, secret := range []string{"env-secret-value", "capture-token-value", "mcp-secret-value", "CERTIFICATE", f.token, "panel:8788", "blocked.example.com"} {
		if strings.Contains(body, secret) {
			t.Errorf("the response holds %q: %s", secret, body)
		}
	}
	if !slices.Equal(ops, f.opsSnapshot()) || len(f.execs) != execs {
		t.Errorf("the status call changed the cluster: %v", f.opsSnapshot()[len(ops):])
	}
}

func TestKubePodStates(t *testing.T) {
	for name, tc := range map[string]struct {
		pod, state, reason string
		ready              bool
	}{
		"ready":       {`{"status":{"phase":"Running","containerStatuses":[{"ready":true}]}}`, StateRunning, "", true},
		"probe":       {`{"status":{"phase":"Running","containerStatuses":[{"ready":false}]}}`, StateStarting, "", false},
		"scheduling":  {`{"status":{"phase":"Pending"}}`, StateStarting, "", false},
		"creating":    {`{"status":{"phase":"Pending","containerStatuses":[{"state":{"waiting":{"reason":"ContainerCreating"}}}]}}`, StateStarting, "ContainerCreating", false},
		"image":       {`{"status":{"phase":"Pending","containerStatuses":[{"state":{"waiting":{"reason":"ImagePullBackOff","message":"secret registry"}}}]}}`, StateFailed, "ImagePullBackOff", false},
		"crash loop":  {`{"status":{"phase":"Running","containerStatuses":[{"state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}}`, StateFailed, "CrashLoopBackOff", false},
		"exited":      {`{"status":{"phase":"Running","containerStatuses":[{"state":{"terminated":{"reason":"OOMKilled"}}}]}}`, StateStopped, "OOMKilled", false},
		"restarted":   {`{"status":{"phase":"Running","containerStatuses":[{"ready":true,"restartCount":3,"lastState":{"terminated":{"reason":"OOMKilled"}}}]}}`, StateRunning, "OOMKilled", true},
		"restarted 2": {`{"status":{"phase":"Running","containerStatuses":[{"ready":true,"restartCount":1}]}}`, StateRunning, "Restarted", true},
		"evicted":     {`{"status":{"phase":"Failed"}}`, StateStopped, "", false},
		"terminating": {`{"metadata":{"deletionTimestamp":"now"},"status":{"phase":"Running","containerStatuses":[{"ready":true}]}}`, StateTerminating, "", false},
		"node lost":   {`{"status":{"phase":"Unknown"}}`, StateUnknown, "", false},
		"odd reason":  {`{"status":{"phase":"Pending","containerStatuses":[{"state":{"waiting":{"reason":"free text: 1.2.3.4"}}}]}}`, StateFailed, "", false},
	} {
		var p kubeStatusPod
		if err := json.Unmarshal([]byte(tc.pod), &p); err != nil {
			t.Fatal(err)
		}
		if o := p.object(); o.State != tc.state || o.Reason != tc.reason || o.Ready != tc.ready {
			t.Errorf("%s: %+v, want %s %q ready=%t", name, o.ComponentStatus, tc.state, tc.reason, tc.ready)
		}
	}
}

func TestTaskHealth(t *testing.T) {
	run := ComponentStatus{State: StateRunning, Ready: true}
	in := func(s string) ComponentStatus { return ComponentStatus{State: s} }
	for _, tc := range []struct {
		worker, proxy ComponentStatus
		want          string
	}{
		{run, run, HealthHealthy},
		{in(StateMissing), in(StateStarting), HealthStarting},
		{run, in(StateStarting), HealthStarting},
		{in(StateFailed), in(StateStarting), HealthDegraded},
		{run, in(StateMissing), HealthDegraded},
		{in(StateStopped), run, HealthDegraded},
		{in(StateStopped), in(StateMissing), HealthStopped},
		{in(StateTerminating), in(StateTerminating), HealthStopped},
		{in(StateUnknown), in(StateUnknown), HealthUnknown},
	} {
		if got := taskHealth(tc.worker, tc.proxy); got != tc.want {
			t.Errorf("worker %s, proxy %s: %s, want %s", tc.worker.State, tc.proxy.State, got, tc.want)
		}
	}
}

func TestKubeTaskStatusFailureAndPartialList(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	b.tasks["7"] = &kubeTask{taskID: "7", hash: kubeTaskHash("7")}
	f.failPing.Store(true) // the pod list answers 403
	c, base := statusClient(t, b)
	if _, err := c.Tasks(t.Context()); !errors.Is(err, ErrDockerUnavailable) {
		t.Errorf("err = %v, want ErrDockerUnavailable", err)
	}
	if code, body := rawTasks(t, base); code != http.StatusConflict || strings.Contains(body, "Forbidden") {
		t.Errorf("HTTP %d %s, want 409 without the API error", code, body)
	}

	// More pods than one list call returns: an absent pod is not reported as missing.
	var query string
	partial := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		writeJSON(w, map[string]any{"metadata": map[string]any{"continue": "next"}, "items": []any{}})
	}))
	defer partial.Close()
	b = newTestKubeBackend(t, f, partial)
	b.tasks["7"] = &kubeTask{taskID: "7", hash: kubeTaskHash("7")}
	res, err := b.taskStatus(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if ts := statusByID(t, res, "7"); !res.Truncated || ts.Worker.State != StateUnknown || ts.Health != HealthUnknown {
		t.Errorf("response = %+v, want truncated with an unknown worker", res)
	}
	if !strings.Contains(query, "limit=1000") || !strings.Contains(query, "labelSelector=artex.managed_by%3Dartex-runner") {
		t.Errorf("pod list query = %q", query)
	}

	// An answer above the byte limit is refused, not read to its end.
	huge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte(" "), maxStatusListBytes))
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	defer huge.Close()
	if _, err := newTestKubeBackend(t, f, huge).taskStatus(t.Context()); err == nil {
		t.Error("a pod list above maxStatusListBytes was accepted")
	}
}

// statusDocker is an Engine API with fixed containers. It refuses every call
// that is not a read.
type statusDocker struct {
	t          *testing.T
	containers []map[string]any
	env        map[string][]string // by container ID; no entry answers 404
	fail       bool
	hang       map[string]bool // inspects that never answer

	mu       sync.Mutex
	inspects []string
}

func (f *statusDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/json")
	switch {
	case r.Method != http.MethodGet:
		f.t.Errorf("the status call sent %s %s", r.Method, r.URL.Path)
	case f.fail:
		http.Error(w, `{"message":"daemon detail"}`, http.StatusInternalServerError)
	case r.URL.Path == "/containers/json":
		if r.URL.Query().Get("all") != "true" || !strings.Contains(r.URL.Query().Get("filters"), LabelManagedBy+"="+ManagedByRunner) ||
			!strings.Contains(r.URL.Query().Get("filters"), LabelInstallation+"="+testInstallation) {
			f.t.Errorf("container list query = %q", r.URL.RawQuery)
		}
		writeJSON(w, f.containers)
	case f.hang[id]:
		f.mu.Lock()
		f.inspects = append(f.inspects, id)
		f.mu.Unlock()
		<-r.Context().Done()
	case f.env[id] != nil:
		f.mu.Lock()
		f.inspects = append(f.inspects, id)
		f.mu.Unlock()
		writeJSON(w, map[string]any{"Id": id, "Config": map[string]any{"Env": f.env[id]}})
	default:
		http.Error(w, "no such container", http.StatusNotFound)
	}
}

func (f *statusDocker) add(id, task, component, state string) {
	f.containers = append(f.containers, map[string]any{
		"Id": id, "Names": []string{"/" + id}, "State": state, "Created": 1782000000 + len(f.containers),
		"Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: task, LabelComponent: component, LabelInstallation: testInstallation},
	})
}

// The mark of an upstream proxy is an entry of the CIDRs only: as a domain the
// same text is part of the scope.
func TestScopeStatusUpstreamMark(t *testing.T) {
	s := newScopeStatus()
	s.setEnv("ARTEX_SCOPE_DOMAINS", EgressNeedsUpstream)
	s.setEnv("ARTEX_SCOPE_CIDRS", ","+EgressNeedsUpstream)
	if want := (ScopeStatus{Known: true, Domains: []string{EgressNeedsUpstream}, CIDRs: []string{}}); !reflect.DeepEqual(s, want) {
		t.Errorf("scope = %+v, want %+v", s, want)
	}
}

func TestDockerTaskStatus(t *testing.T) {
	f := &statusDocker{t: t, env: map[string][]string{"p7": {
		"ARTEX_SCOPE_DOMAINS=example.com,example.org", "ARTEX_SCOPE_CIDRS=10.1.0.0/16," + EgressNeedsUpstream, `ARTEX_DENY_RULES=[{"kind":"a"},{"kind":"b"}]`,
		EnvCaptureToken + "=capture-token-value", EnvADBSerial + "=device-serial", "PATH=/bin",
		EnvEgressUpstreamProxy + "=http://operator:upstream-password@192.0.2.1:3128",
	}}}
	f.add("w7", "7", ComponentWorker, "running")
	f.add("p7", "7", ComponentProxy, "running")
	f.add("m7", "7", componentMCP, "running")
	f.add("w8", "8", ComponentWorker, "exited")
	f.add("p8", "8", ComponentProxy, "exited") // removed between the list and its inspect
	f.add("bad", "../etc", ComponentWorker, "running")
	b, _ := newCaptureBackend(t, f, "")
	b.installID = testInstallation
	// An exec under way holds the task's lifecycle locks: the status does not wait.
	tc := seedTask(b, "7", "w7", "p7", "artex-task-7")
	tc.cleanupMu.Lock()
	defer tc.cleanupMu.Unlock()
	tc.admitMu.Lock()
	defer tc.admitMu.Unlock()

	c, base := statusClient(t, b)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	res, err := c.Tasks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Backend != BackendDocker || res.Total != 2 || len(res.Tasks) != 2 {
		t.Fatalf("response = %+v", res)
	}
	want := TaskStatus{
		TaskID: "7", Health: HealthHealthy, Tracked: true, Extra: 1,
		Worker: ComponentStatus{Name: "w7", State: StateRunning, Ready: true, CreatedAt: "2026-06-21T00:00:00Z"},
		Proxy:  ComponentStatus{Name: "p7", State: StateRunning, Ready: true, CreatedAt: "2026-06-21T00:00:01Z"},
		Scope:  ScopeStatus{Known: true, Domains: []string{"example.com", "example.org"}, CIDRs: []string{"10.1.0.0/16"}, DenyRules: 2},
	}
	if got := res.Tasks[0]; !reflect.DeepEqual(got, want) {
		t.Errorf("task 7 = %+v\nwant     %+v", got, want)
	}
	if ts := res.Tasks[1]; ts.TaskID != "8" || ts.Health != HealthStopped || ts.Tracked || ts.Worker.Reason != "exited" || ts.Scope.Known || ts.Scope.Domains == nil {
		t.Errorf("task 8 = %+v, want stopped with a scope that is not known", ts)
	}
	_, body := rawTasks(t, base)
	for _, secret := range []string{"capture-token-value", "device-serial", "upstream-password", EgressNeedsUpstream, "PATH"} {
		if strings.Contains(body, secret) {
			t.Errorf("the response holds %q: %s", secret, body)
		}
	}
	f.fail = true
	if code, body := rawTasks(t, base); code != http.StatusConflict || strings.Contains(body, "daemon detail") {
		t.Errorf("failing engine: HTTP %d %s, want 409 without the engine's message", code, body)
	}
}

// A proxy whose inspect hangs costs its own scope, not the list, and many of
// them stay below the time the panel waits.
func TestDockerTaskStatusHangingInspect(t *testing.T) {
	f := &statusDocker{t: t, env: map[string][]string{"p7": {"ARTEX_SCOPE_DOMAINS=example.com"}}, hang: map[string]bool{"p8": true}}
	for _, id := range []string{"7", "8"} {
		f.add("w"+id, id, ComponentWorker, "running")
		f.add("p"+id, id, ComponentProxy, "running")
	}
	b, _ := newCaptureBackend(t, f, "")
	b.installID = testInstallation
	var logs strings.Builder
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	start := time.Now()
	res, err := b.taskStatus(t.Context())
	if took := time.Since(start); err != nil || took > 3*time.Second {
		t.Fatalf("err = %v after %s", err, took)
	}
	if ts := statusByID(t, res, "7"); !ts.Scope.Known {
		t.Errorf("task 7 = %+v, want its scope", ts)
	}
	if ts := statusByID(t, res, "8"); ts.Scope.Known || ts.Health != HealthHealthy {
		t.Errorf("task 8 = %+v, want it listed without a known scope", ts)
	}

	// A new engine: handlers of the first one can still be reading its maps.
	f = &statusDocker{t: t, hang: map[string]bool{}}
	for i := range 62 {
		id := fmt.Sprint(100 + i)
		f.add("p"+id, id, ComponentProxy, "running")
		f.hang["p"+id] = true
	}
	b, _ = newCaptureBackend(t, f, "")
	b.installID = testInstallation
	logs.Reset()
	start = time.Now()
	res, err = b.taskStatus(t.Context())
	if took := time.Since(start); err != nil || len(res.Tasks) != 62 || took > statusInspectsTimeout+time.Second {
		t.Errorf("%d tasks, err = %v after %s", len(res.Tasks), err, took)
	}
	if n := strings.Count(logs.String(), "task status"); n != 1 {
		t.Errorf("%d log lines, want 1: %s", n, logs.String())
	}

	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start = time.Now()
	if _, err := b.taskStatus(ctx); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 900*time.Millisecond {
		t.Errorf("cancelled request: err = %v after %s", err, time.Since(start))
	}
}

// The largest answer fits what the client reads, and only reported tasks are inspected.
func TestDockerTaskStatusBounds(t *testing.T) {
	f := &statusDocker{t: t, env: map[string][]string{}}
	domains := make([]string, 80)
	for i := range domains {
		domains[i] = fmt.Sprintf("=%s.%02d.example.com", strings.Repeat(strings.Repeat("a", 59)+".", 4)[:236], i)
	}
	for i := range 130 {
		id := fmt.Sprint(i)
		state := "running"
		if i >= 125 {
			state = "exited"
		}
		f.add("w"+id, id, ComponentWorker, state)
		f.add("p"+id, id, ComponentProxy, state)
		f.env["p"+id] = []string{"ARTEX_SCOPE_DOMAINS=" + strings.Join(domains, ","), "ARTEX_SCOPE_CIDRS="}
	}
	b, _ := newCaptureBackend(t, f, "")
	b.installID = testInstallation
	c, base := statusClient(t, b)
	res, err := c.Tasks(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Tasks) != MaxStatusTasks || res.Total != 130 || !res.Truncated {
		t.Fatalf("%d of %d tasks, truncated=%t", len(res.Tasks), res.Total, res.Truncated)
	}
	if first, last := res.Tasks[0].TaskID, res.Tasks[MaxStatusTasks-1].TaskID; first != "124" || last != "25" {
		t.Errorf("tasks %s to %s, want the newest running ones, 124 to 25", first, last)
	}
	if sc := res.Tasks[0].Scope; len(sc.Domains) != maxStatusScope || !sc.Truncated {
		t.Errorf("%d scope domains, truncated=%t", len(sc.Domains), sc.Truncated)
	}
	if len(f.inspects) != MaxStatusTasks {
		t.Errorf("%d inspects, want %d", len(f.inspects), MaxStatusTasks)
	}
	if _, body := rawTasks(t, base); len(body) > 2<<20 {
		t.Errorf("response of %d bytes", len(body))
	}
}
