package sandbox

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Bounds of GET /v1/tasks. The largest answer stays below the 4 MiB the client
// reads: 100 tasks with 100 scope entries of about 256 bytes.
const (
	MaxStatusTasks       = 100
	maxStatusScope       = 50 // per list
	maxStatusObjects     = 1000
	maxStatusListBytes   = 32 << 20
	maxStatusObjectBytes = 1 << 20
	statusTimeout        = 10 * time.Second

	// The proxy inspects of one Docker answer: a container that does not answer
	// costs its scope, not the list. Together they stay below the panel's 8 s.
	statusInspectTimeout  = time.Second
	statusInspectsTimeout = 4 * time.Second
	statusInspectParallel = 8
)

// ComponentStatus.State values, the same for both backends.
const (
	StateRunning     = "running"
	StateStarting    = "starting"
	StateStopped     = "stopped" // exists, runs nothing
	StateFailed      = "failed"  // cannot start (image pull, crash loop)
	StateTerminating = "terminating"
	StateMissing     = "missing"
	StateUnknown     = "unknown"
)

// TaskStatus.Health values.
const (
	HealthHealthy  = "healthy"  // worker and proxy are ready
	HealthStarting = "starting" // at least one is coming up, none failed
	HealthStopped  = "stopped"  // neither runs
	HealthUnknown  = "unknown"  // the engine did not say
	HealthDegraded = "degraded" // anything else, such as a worker without its proxy
)

// ComponentStatus is a task's worker or egress proxy: a container on Docker, a
// pod on Kubernetes.
type ComponentStatus struct {
	Name      string `json:"name,omitempty"`
	State     string `json:"state"`
	Ready     bool   `json:"ready"`
	Reason    string `json:"reason,omitempty"`     // the engine's word for a state that is not running, or why a running pod last restarted
	CreatedAt string `json:"created_at,omitempty"` // RFC 3339
}

// ScopeStatus is the allowlist the task's egress proxy was created with. Known
// is false without a proxy, or when its scope could not be read: the empty lists
// then mean "not known", not "everything denied". DenyRules counts the block rules.
type ScopeStatus struct {
	Known     bool     `json:"known"`
	Domains   []string `json:"domains"`
	CIDRs     []string `json:"cidrs"`
	DenyRules int      `json:"deny_rules"`
	Truncated bool     `json:"truncated"`
}

// TaskStatus is one task's sandbox. Tracked is false for one the runner has not
// taken over, such as a first setup under way. Extra counts the task's other
// containers or pods (MCP servers).
type TaskStatus struct {
	TaskID  string          `json:"task_id"`
	Health  string          `json:"health"`
	Tracked bool            `json:"tracked"`
	Worker  ComponentStatus `json:"worker"`
	Proxy   ComponentStatus `json:"proxy"`
	Extra   int             `json:"extra"`
	Scope   ScopeStatus     `json:"scope"`
}

// TasksResponse is the response body for GET /v1/tasks. Total counts the tasks
// found; Truncated says that Tasks does not hold every one of them, or that the
// engine had more objects than the runner reads.
type TasksResponse struct {
	Backend   string       `json:"backend"`
	Tasks     []TaskStatus `json:"tasks"`
	Total     int          `json:"total"`
	Truncated bool         `json:"truncated"`
}

// taskReporter is implemented by backends that can list their tasks. It only
// reads: no task lock, nothing started or changed.
type taskReporter interface {
	taskStatus(ctx context.Context) (TasksResponse, error)
}

func (rs *RunnerServer) handleTasks(w http.ResponseWriter, r *http.Request) {
	b, ok := rs.backend.(taskReporter)
	if !ok {
		writeRunnerErr(w, http.StatusNotFound, "this backend does not report task status")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), statusTimeout)
	defer cancel()
	res, err := b.taskStatus(ctx)
	if err != nil {
		log.Printf("[runner] task status: %v", err)
		writeRunnerErr(w, http.StatusConflict, "the sandbox backend did not list its tasks (see the runner log)")
		return
	}
	writeRunnerJSON(w, http.StatusOK, res)
}

// Tasks calls GET /v1/tasks. A runner without the route answers ErrNotFound.
func (c *Client) Tasks(ctx context.Context) (TasksResponse, error) {
	var out TasksResponse
	err := c.doJSON(ctx, http.MethodGet, "/v1/tasks", nil, &out)
	return out, err
}

// statusTask collects one task's objects while a backend lists them.
type statusTask struct {
	tracked       bool
	worker, proxy *statusObject
	extra         int
}

type statusObject struct {
	ComponentStatus
	id      string // Docker container ID
	created int64
	scope   ScopeStatus // of a proxy
}

type statusTasks map[string]*statusTask

// newStatusTasks starts with the tasks the runner tracks. It is called before
// the engine is listed: a task set up in between is then reported as not
// tracked yet, instead of as tracked with nothing running.
func newStatusTasks(tracked []string) statusTasks {
	s := make(statusTasks, len(tracked))
	for _, id := range tracked {
		s.task(id).tracked = true
	}
	return s
}

func (s statusTasks) task(id string) *statusTask {
	t := s[id]
	if t == nil {
		t = &statusTask{}
		s[id] = t
	}
	return t
}

// add files an object under its task. While a worker or proxy is replaced two
// can exist: the newest one that is not going away is reported.
func (s statusTasks) add(id, component string, o *statusObject) {
	t := s.task(id)
	var slot **statusObject
	switch component {
	case ComponentWorker:
		slot = &t.worker
	case ComponentProxy:
		slot = &t.proxy
	default:
		t.extra++
		return
	}
	cur := *slot
	if cur == nil {
		*slot = o
		return
	}
	gone, curGone := o.State == StateTerminating, cur.State == StateTerminating
	if gone != curGone {
		if curGone {
			*slot = o
		}
	} else if o.created > cur.created {
		*slot = o
	}
}

// pick returns the IDs to report: tasks that run something first, then the
// longer and higher ID, which for the panel's numeric IDs is the newer task.
func (s statusTasks) pick() []string {
	idle := func(t *statusTask) int {
		for _, o := range []*statusObject{t.worker, t.proxy} {
			if o != nil && (o.State == StateRunning || o.State == StateStarting || o.State == StateFailed) {
				return 0
			}
		}
		return 1
	}
	ids := make([]string, 0, len(s))
	for id := range s {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b string) int {
		return cmp.Or(cmp.Compare(idle(s[a]), idle(s[b])), cmp.Compare(len(b), len(a)), cmp.Compare(b, a))
	})
	return ids[:min(len(ids), MaxStatusTasks)]
}

// response builds the answer for the given IDs. partial says that the engine
// had more objects than were read, so an absent one is unknown, not missing.
func (s statusTasks) response(backend string, ids []string, partial bool) TasksResponse {
	out := TasksResponse{Backend: backend, Tasks: make([]TaskStatus, 0, len(ids)), Total: len(s), Truncated: partial || len(ids) < len(s)}
	component := func(o *statusObject) ComponentStatus {
		switch {
		case o != nil:
			return o.ComponentStatus
		case partial:
			return ComponentStatus{State: StateUnknown}
		}
		return ComponentStatus{State: StateMissing}
	}
	for _, id := range ids {
		t := s[id]
		ts := TaskStatus{TaskID: id, Tracked: t.tracked, Extra: t.extra, Worker: component(t.worker), Proxy: component(t.proxy), Scope: newScopeStatus()}
		if t.proxy != nil {
			ts.Scope = t.proxy.scope
		}
		ts.Health = taskHealth(ts.Worker, ts.Proxy)
		out.Tasks = append(out.Tasks, ts)
	}
	return out
}

func taskHealth(worker, proxy ComponentStatus) string {
	idle := func(c ComponentStatus) bool {
		return c.State == StateMissing || c.State == StateStopped || c.State == StateTerminating
	}
	switch {
	case worker.Ready && proxy.Ready:
		return HealthHealthy
	case worker.State == StateUnknown || proxy.State == StateUnknown:
		return HealthUnknown
	case idle(worker) && idle(proxy):
		return HealthStopped
	case worker.State == StateFailed || proxy.State == StateFailed:
		return HealthDegraded
	case worker.State == StateStarting || proxy.State == StateStarting:
		return HealthStarting
	}
	return HealthDegraded
}

func newScopeStatus() ScopeStatus {
	return ScopeStatus{Domains: []string{}, CIDRs: []string{}}
}

// setEnv reads one variable of a proxy's environment. Only these three may
// leave the runner: the environment also holds the capture token.
func (s *ScopeStatus) setEnv(name, value string) {
	list := func(l []string) []string {
		if len(l) > maxStatusScope {
			l, s.Truncated = l[:maxStatusScope], true
		}
		return append([]string{}, l...)
	}
	switch name {
	case "ARTEX_SCOPE_DOMAINS":
		s.Known, s.Domains = true, list(ParseCSV(value))
	case "ARTEX_SCOPE_CIDRS":
		// The runner's mark for an upstream proxy is no network of the scope.
		s.Known, s.CIDRs = true, list(slices.DeleteFunc(ParseCSV(value), func(v string) bool { return v == EgressNeedsUpstream }))
	case "ARTEX_DENY_RULES":
		var rules []json.RawMessage
		_ = json.Unmarshal([]byte(value), &rules)
		s.DenyRules = len(rules)
	}
}

// kubeStatusPod is a pod with the environment of its containers, which holds
// the scope of an egress proxy.
type kubeStatusPod struct {
	kubePod
	Spec struct {
		Containers []struct {
			Name string `json:"name"`
			Env  []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"env"`
		} `json:"containers"`
	} `json:"spec"`
}

func (p *kubeStatusPod) object() *statusObject {
	o := &statusObject{created: p.Metadata.createdNano(), scope: newScopeStatus()}
	o.Name = p.Metadata.Name
	if o.created > 0 {
		o.CreatedAt = p.Metadata.Created
	}
	for _, c := range p.Spec.Containers {
		if c.Name != kubeProxyName {
			continue
		}
		for _, e := range c.Env {
			o.scope.setEnv(e.Name, e.Value)
		}
	}
	reason := ""
	switch p.Status.Phase {
	case "Pending":
		o.State = StateStarting
	case "Running":
		o.State, o.Ready = StateRunning, len(p.Status.ContainerStatuses) > 0
	case "Succeeded", "Failed":
		o.State = StateStopped
	default:
		o.State = StateUnknown
	}
	for _, c := range p.Status.ContainerStatuses {
		// Between two restarts a crashing container runs and can be ready.
		if c.RestartCount > 0 {
			reason = "Restarted"
			if t := c.LastState.Terminated; t != nil && t.Reason != "" {
				reason = t.Reason
			}
		}
		if t := c.State.Terminated; t != nil {
			o.State, o.Ready, reason = StateStopped, false, t.Reason
		} else if w := c.State.Waiting; w != nil {
			o.State, o.Ready, reason = StateFailed, false, w.Reason
			if w.Reason == "" || w.Reason == "ContainerCreating" || w.Reason == "PodInitializing" {
				o.State = StateStarting
			}
		} else if !c.Ready {
			o.Ready = false
			if o.State == StateRunning {
				o.State = StateStarting
			}
		}
	}
	if p.Metadata.Deletion != nil {
		o.State, o.Ready = StateTerminating, false
	}
	if kubeReasonRE.MatchString(reason) {
		o.Reason = reason
	}
	return o
}

// taskStatus reads the runner's pods with one list call. Pods are trusted on
// the terms of Recover; a pod of a task that is neither its worker nor its
// proxy is only counted.
func (b *KubernetesBackend) taskStatus(ctx context.Context) (TasksResponse, error) {
	tasks := newStatusTasks(b.TaskIDs())
	var list struct {
		Metadata struct {
			Continue string `json:"continue"`
		} `json:"metadata"`
		Items []kubeStatusPod `json:"items"`
	}
	query := fmt.Sprintf("?limit=%d&labelSelector=%s", maxStatusObjects, url.QueryEscape(LabelManagedBy+"="+ManagedByRunner))
	if err := b.doLimited(ctx, http.MethodGet, b.nsPath("pods")+query, nil, &list, maxStatusListBytes); err != nil {
		return TasksResponse{}, err
	}
	for i := range list.Items {
		p := &list.Items[i]
		tid := p.Metadata.Annotations[AnnotationTaskID]
		hash := kubeTaskHash(tid)
		if kubeTaskID(tid) != nil || !owned(p.Metadata, hash) {
			continue
		}
		component := ""
		if m := kubePodNameRE.FindStringSubmatch(p.Metadata.Name); m != nil && m[2] == hash {
			component = map[string]string{"w": ComponentWorker, "p": ComponentProxy}[m[1]]
		}
		if component != p.Metadata.Labels[LabelComponent] {
			component = ""
		}
		tasks.add(tid, component, p.object())
	}
	return tasks.response(BackendKubernetes, tasks.pick(), list.Metadata.Continue != ""), nil
}

// dockerState maps a container state of the Engine API.
func dockerState(state string) string {
	switch state {
	case "running":
		return StateRunning
	case "created", "restarting":
		return StateStarting
	case "paused", "exited", "dead", "stopped": // "stopped" is Podman's
		return StateStopped
	case "removing":
		return StateTerminating
	}
	return StateUnknown
}

// getStatusJSON decodes a bounded Engine API answer.
func (b *DockerBackend) getStatusJSON(ctx context.Context, path string, limit int64, out any) error {
	resp, err := b.dockerDo(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	defer drainClose(resp)
	if resp.StatusCode == http.StatusNotFound {
		return ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: HTTP %d", ErrDockerUnavailable, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, limit)).Decode(out)
}

// taskStatus lists this installation's containers with one call (another one on
// the daemon can have the same task IDs, and a container without the label
// cannot be attributed to either) and inspects the
// proxy of each reported task, the only place that holds its scope.
func (b *DockerBackend) taskStatus(ctx context.Context) (TasksResponse, error) {
	installation, err := b.installationID(ctx)
	if err != nil {
		return TasksResponse{}, err
	}
	tracked, unattributed := b.attributedTaskIDs()
	tasks := newStatusTasks(tracked)
	filters, _ := json.Marshal(map[string][]string{"label": {LabelManagedBy + "=" + ManagedByRunner, LabelInstallation + "=" + installation}})
	var list []struct {
		ID      string            `json:"Id"`
		Names   []string          `json:"Names"`
		Labels  map[string]string `json:"Labels"`
		State   string            `json:"State"`
		Created int64             `json:"Created"`
	}
	if err := b.getStatusJSON(ctx, "/containers/json?all=true&filters="+url.QueryEscape(string(filters)), maxStatusListBytes, &list); err != nil {
		return TasksResponse{}, fmt.Errorf("list containers: %w", err)
	}
	for _, c := range list {
		tid := c.Labels[LabelTask]
		if c.Labels[LabelManagedBy] != ManagedByRunner || c.Labels[LabelInstallation] != installation || unattributed[tid] || kubeTaskID(tid) != nil {
			continue
		}
		o := &statusObject{id: c.ID, created: c.Created, scope: newScopeStatus()}
		o.State = dockerState(c.State)
		o.Ready = o.State == StateRunning
		if !o.Ready {
			o.Reason = c.State
		}
		if len(c.Names) > 0 {
			o.Name = strings.TrimPrefix(c.Names[0], "/")
		}
		if c.Created > 0 {
			o.CreatedAt = time.Unix(c.Created, 0).UTC().Format(time.RFC3339)
		}
		tasks.add(tid, c.Labels[LabelComponent], o)
	}
	ids := tasks.pick()
	proxies := make([]*statusObject, 0, len(ids))
	for _, id := range ids {
		if p := tasks[id].proxy; p != nil {
			proxies = append(proxies, p)
		}
	}
	b.readScopes(ctx, proxies)
	if err := ctx.Err(); err != nil {
		return TasksResponse{}, err
	}
	return tasks.response(BackendDocker, ids, false), nil
}

// readScopes inspects the proxies, a few at a time. The scope of one that does
// not answer in time stays unknown.
func (b *DockerBackend) readScopes(parent context.Context, proxies []*statusObject) {
	ctx, cancel := context.WithTimeout(parent, statusInspectsTimeout)
	defer cancel()
	errs := make([]error, len(proxies))
	slots := make(chan struct{}, statusInspectParallel)
	var wg sync.WaitGroup
	for i, p := range proxies {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			errs[i] = b.readScope(ctx, p)
		})
	}
	wg.Wait()
	// A proxy removed since the list is no failure.
	errs = slices.DeleteFunc(errs, func(err error) bool { return err == nil || errors.Is(err, ErrNotFound) })
	if len(errs) > 0 && parent.Err() == nil {
		log.Printf("[runner] task status: scope of %d of %d proxies not read, first error: %v", len(errs), len(proxies), errs[0])
	}
}

func (b *DockerBackend) readScope(ctx context.Context, p *statusObject) error {
	ctx, cancel := context.WithTimeout(ctx, statusInspectTimeout)
	defer cancel()
	var info struct {
		Config struct{ Env []string }
	}
	if err := b.getStatusJSON(ctx, "/containers/"+url.PathEscape(p.id)+"/json", maxStatusObjectBytes, &info); err != nil {
		return err
	}
	for _, kv := range info.Config.Env {
		k, v, _ := strings.Cut(kv, "=")
		p.scope.setEnv(k, v)
	}
	return nil
}
