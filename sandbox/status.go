package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// Component states reported when the backing object is absent or going away.
const (
	StateMissing     = "Missing"
	StateTerminating = "Terminating"
)

// ComponentStatus describes one sandbox object of a task: the worker or the
// egress proxy (a pod on Kubernetes, a container on Docker).
type ComponentStatus struct {
	Name      string `json:"name"`
	State     string `json:"state"`
	Ready     bool   `json:"ready"`
	Reason    string `json:"reason,omitempty"`
	StartedAt string `json:"started_at,omitempty"`
	Node      string `json:"node,omitempty"`
	IP        string `json:"ip,omitempty"`
}

// TaskStatus is the read-only view of one task's sandbox.
type TaskStatus struct {
	TaskID string `json:"task_id"`
	// Tracked is false for a task whose objects exist but that the runner has
	// not adopted (for example pods created after the last Recover).
	Tracked bool            `json:"tracked"`
	Worker  ComponentStatus `json:"worker"`
	Proxy   ComponentStatus `json:"proxy"`
	// ProxyIP is the address the worker reaches its proxy on (the Service
	// ClusterIP on Kubernetes, the proxy container address on Docker).
	ProxyIP      string   `json:"proxy_ip,omitempty"`
	ScopeDomains []string `json:"scope_domains"`
	ScopeCIDRs   []string `json:"scope_cidrs"`
	ScopeHash    string   `json:"scope_hash,omitempty"`
	// ScopeKnown is false when the runner does not know the task's scope (no
	// proxy pod and no recorded scope): the lists are then empty because nothing
	// is known, not because all egress is denied. ScopeSource says where a known
	// scope comes from: "live" is the running proxy's own configuration;
	// "last_applied" is the scope last applied to the task's proxy
	// NetworkPolicy while no proxy runs (a task scaled to zero).
	ScopeKnown      bool     `json:"scope_known"`
	ScopeSource     string   `json:"scope_source,omitempty"`
	NetworkPolicies []string `json:"network_policies,omitempty"`
	Network         string   `json:"network,omitempty"`

	// Scaling fields; empty on a backend without scaling. ScalingState is one of
	// active, starting, queued or scaled_to_zero. IdleExpiresAt is when an idle
	// task will be scaled to zero (RFC 3339), absent while a command runs.
	ScalingState  string `json:"scaling_state,omitempty"`
	InFlight      int    `json:"in_flight"`
	LastActivity  string `json:"last_activity,omitempty"`
	IdleExpiresAt string `json:"idle_expires_at,omitempty"`

	// Health is the task's condition against what it should be (see
	// TaskHealth): healthy, degraded, starting, queued or scaled_to_zero.
	Health string `json:"health,omitempty"`
}

// Task health values. A task scaled to zero or queued has no pods by design and
// is neither healthy nor degraded.
const (
	HealthHealthy      = "healthy"
	HealthDegraded     = "degraded"
	HealthStarting     = "starting"
	HealthQueued       = "queued"
	HealthScaledToZero = "scaled_to_zero"
)

// TaskHealth classifies a task: scaled_to_zero and queued tasks are expected to
// have no pods, starting ones to be coming up; any other task is healthy when
// both its worker and its proxy are ready, degraded otherwise.
func TaskHealth(ts TaskStatus) string {
	switch ts.ScalingState {
	case ScaleStateZero:
		return HealthScaledToZero
	case ScaleStateQueued:
		return HealthQueued
	case ScaleStateStarting:
		return HealthStarting
	}
	if ts.Worker.Ready && ts.Proxy.Ready {
		return HealthHealthy
	}
	return HealthDegraded
}

// TaskSummary counts tasks by Health. Expected is the number of tasks that
// should have running pods (healthy + degraded): the denominator of
// "N of M healthy". Total also counts starting, queued and scaled-to-zero tasks.
type TaskSummary struct {
	Total        int `json:"total"`
	Expected     int `json:"expected"`
	Healthy      int `json:"healthy"`
	Degraded     int `json:"degraded"`
	Starting     int `json:"starting"`
	Queued       int `json:"queued"`
	ScaledToZero int `json:"scaled_to_zero"`
}

// SummarizeTasks counts tasks by health, classifying those without a Health
// (from a runner that predates it) with TaskHealth.
func SummarizeTasks(tasks []TaskStatus) TaskSummary {
	var s TaskSummary
	for _, ts := range tasks {
		h := ts.Health
		if h == "" {
			h = TaskHealth(ts)
		}
		s.Total++
		switch h {
		case HealthHealthy:
			s.Healthy++
		case HealthDegraded:
			s.Degraded++
		case HealthStarting:
			s.Starting++
		case HealthQueued:
			s.Queued++
		case HealthScaledToZero:
			s.ScaledToZero++
		}
	}
	s.Expected = s.Healthy + s.Degraded
	return s
}

// ScaleEvent is one scale-up, failed scale-up or scale-down of a task.
// DurationMS is set on a scale-up: from the first API call to the network paths
// being open (on a failed one: until it gave up). QueueMS is how long that
// scale-up waited for a capacity slot first. Error is set on a failed scale-up.
type ScaleEvent struct {
	Time       string `json:"time"`
	TaskID     string `json:"task_id"`
	Kind       string `json:"kind"`
	Reason     string `json:"reason"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	QueueMS    int64  `json:"queue_ms,omitempty"`
	Error      string `json:"error,omitempty"`
}

// ScaleTotals counts every scale event since Since (when the runner first
// kept history in its state directory, or its start without one).
type ScaleTotals struct {
	ScaleUps        int64  `json:"scale_ups"`
	ScaleDowns      int64  `json:"scale_downs"`
	ScaleUpFailures int64  `json:"scale_up_failures"`
	Since           string `json:"since,omitempty"`
}

// ColdStartStats summarises the scale-ups from zero (first_exec and resume)
// the runner remembers. SamplesMS is oldest first.
type ColdStartStats struct {
	Count     int     `json:"count"`
	LastMS    int64   `json:"last_ms"`
	P50MS     int64   `json:"p50_ms"`
	P95MS     int64   `json:"p95_ms"`
	SamplesMS []int64 `json:"samples_ms"`
}

// ScalingStatus is the scaling view of the runner. Active counts the capacity
// slots in use (tasks with pods, plus deleted tasks whose pods are still going
// away), Starting the tasks still coming up. A zero
// IdleTimeoutSeconds means idle scale-down is off, a zero MaxActive no cap.
type ScalingStatus struct {
	Supported           bool           `json:"supported"`
	IdleTimeoutSeconds  int64          `json:"idle_timeout_seconds"`
	MaxActive           int            `json:"max_active"`
	QueueTimeoutSeconds int64          `json:"queue_timeout_seconds"`
	Active              int            `json:"active"`
	Starting            int            `json:"starting"`
	Queued              int            `json:"queued"`
	ScaledToZero        int            `json:"scaled_to_zero"`
	ColdStart           ColdStartStats `json:"cold_start"`
	Totals              ScaleTotals    `json:"totals"`
	// Persisted is true when history, totals and cold starts survive a runner
	// restart (a state directory is configured).
	Persisted bool `json:"persisted"`
	// Events is the bounded scale history, oldest first.
	Events []ScaleEvent `json:"events"`
}

// TasksResponse is the response body for GET /v1/tasks.
type TasksResponse struct {
	Backend string `json:"backend"`
	// Supported is false when the runner's backend cannot report status.
	Supported bool         `json:"supported"`
	Namespace string       `json:"namespace,omitempty"`
	Tasks     []TaskStatus `json:"tasks"`
	// Summary counts Tasks by Health.
	Summary TaskSummary `json:"summary"`
	// Scaling is absent on a runner that predates it; Supported is false on a
	// backend that keeps every task running (Docker).
	Scaling *ScalingStatus `json:"scaling,omitempty"`
}

// ScopeSource values (TaskStatus.ScopeSource).
const (
	ScopeSourceLive        = "live"
	ScopeSourceLastApplied = "last_applied"
)

// StatusReporter is an optional Backend capability: a read-only snapshot of the
// sandbox objects the backend manages. It never mutates backend state.
type StatusReporter interface {
	Status(ctx context.Context) (TasksResponse, error)
}

func (rs *RunnerServer) handleTasks(w http.ResponseWriter, r *http.Request) {
	sr, ok := rs.backend.(StatusReporter)
	if !ok {
		writeRunnerJSON(w, http.StatusOK, TasksResponse{Tasks: []TaskStatus{}})
		return
	}
	res, err := sr.Status(r.Context())
	if err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	res.Supported = true
	if res.Tasks == nil {
		res.Tasks = []TaskStatus{}
	}
	for i := range res.Tasks {
		if res.Tasks[i].ScopeDomains == nil {
			res.Tasks[i].ScopeDomains = []string{}
		}
		if res.Tasks[i].ScopeCIDRs == nil {
			res.Tasks[i].ScopeCIDRs = []string{}
		}
		if res.Tasks[i].Health == "" {
			res.Tasks[i].Health = TaskHealth(res.Tasks[i])
		}
	}
	res.Summary = SummarizeTasks(res.Tasks)
	writeRunnerJSON(w, http.StatusOK, res)
}

// Tasks calls GET /v1/tasks. A runner that predates the endpoint answers 404,
// which surfaces as ErrNotFound.
func (c *Client) Tasks(ctx context.Context) (TasksResponse, error) {
	var out TasksResponse
	err := c.doJSON(ctx, http.MethodGet, "/v1/tasks", nil, &out)
	if out.Tasks == nil {
		out.Tasks = []TaskStatus{}
	}
	return out, err
}

func splitScopeEnv(v string) []string {
	out := []string{}
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func sortTaskStatuses(tasks []TaskStatus) {
	sort.Slice(tasks, func(i, j int) bool { return tasks[i].TaskID < tasks[j].TaskID })
}

// kubeStatusPod is the part of a Pod that Status reads.
type kubeStatusPod struct {
	Metadata kubeObjectMeta `json:"metadata"`
	Spec     struct {
		NodeName   string `json:"nodeName"`
		Containers []struct {
			Name string `json:"name"`
			Env  []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"env"`
		} `json:"containers"`
	} `json:"spec"`
	Status struct {
		Phase             string `json:"phase"`
		PodIP             string `json:"podIP"`
		StartTime         string `json:"startTime"`
		Reason            string `json:"reason"`
		ContainerStatuses []struct {
			Ready bool `json:"ready"`
			State struct {
				Waiting *struct {
					Reason string `json:"reason"`
				} `json:"waiting"`
				Terminated *struct {
					Reason string `json:"reason"`
				} `json:"terminated"`
			} `json:"state"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

func (p *kubeStatusPod) component() ComponentStatus {
	cs := ComponentStatus{
		Name:      p.Metadata.Name,
		State:     p.Status.Phase,
		Reason:    p.Status.Reason,
		StartedAt: p.Status.StartTime,
		Node:      p.Spec.NodeName,
		IP:        p.Status.PodIP,
	}
	if cs.State == "" {
		cs.State = "Unknown"
	}
	ready := p.Status.Phase == "Running" && len(p.Status.ContainerStatuses) > 0
	for _, c := range p.Status.ContainerStatuses {
		if !c.Ready {
			ready = false
		}
		if c.State.Waiting != nil && c.State.Waiting.Reason != "" {
			cs.Reason = c.State.Waiting.Reason
		} else if c.State.Terminated != nil && c.State.Terminated.Reason != "" {
			cs.Reason = c.State.Terminated.Reason
		}
	}
	if p.Metadata.Deletion != nil {
		cs.State = StateTerminating
		ready = false
	}
	cs.Ready = ready
	return cs
}

// Status lists the runner-managed pods once and reports every task that is
// tracked or has a pod. Pods are trusted on the same terms as Recover: the
// managed-by label, a valid task annotation and a matching task hash label.
func (b *KubernetesBackend) Status(ctx context.Context) (TasksResponse, error) {
	var list struct {
		Items []kubeStatusPod `json:"items"`
	}
	sel := url.QueryEscape(LabelManagedBy + "=" + ManagedByRunner)
	if err := b.do(ctx, http.MethodGet, b.nsPath("pods")+"?labelSelector="+sel, nil, &list); err != nil {
		if !errors.Is(err, ErrDockerUnavailable) {
			return TasksResponse{}, fmt.Errorf("%w: %v", ErrDockerUnavailable, err)
		}
		return TasksResponse{}, err
	}
	byID := map[string]*TaskStatus{}
	get := func(tid string) *TaskStatus {
		ts := byID[tid]
		if ts == nil {
			h := kubeTaskHash(tid)
			ts = &TaskStatus{
				TaskID:          tid,
				Worker:          ComponentStatus{Name: "artex-w-" + h, State: StateMissing},
				Proxy:           ComponentStatus{Name: "artex-p-" + h, State: StateMissing},
				ScopeDomains:    []string{},
				ScopeCIDRs:      []string{},
				NetworkPolicies: []string{"artex-w-" + h, "artex-p-" + h},
			}
			byID[tid] = ts
		}
		return ts
	}
	b.mu.Lock()
	for tid, kt := range b.tasks {
		ts := get(tid)
		ts.Tracked = true
		ts.ProxyIP = kt.proxyIP
		ts.ScopeHash = kt.scopeHash
		if kt.scopeKnown {
			ts.ScopeDomains = append([]string{}, kt.scopeDomains...)
			ts.ScopeCIDRs = append([]string{}, kt.scopeCIDRs...)
			ts.ScopeSource, ts.ScopeKnown = ScopeSourceLastApplied, true
		}
	}
	// A task waiting for a slot or coming up for the first time is not tracked yet.
	for tid, st := range b.scale {
		if st.queued || st.starting || st.active {
			get(tid)
		}
	}
	for tid, ts := range byID {
		b.applyScaleLocked(ts, b.scale[tid])
	}
	scaling := b.scalingStatusLocked()
	b.mu.Unlock()
	for i := range list.Items {
		p := &list.Items[i]
		if p.Metadata.Labels[LabelManagedBy] != ManagedByRunner {
			continue
		}
		tid := p.Metadata.Annotations[AnnotationTaskID]
		if ValidateTaskID(tid) != nil || kubeTaskHash(tid) != p.Metadata.Labels[LabelTaskHash] {
			continue
		}
		comp := p.Metadata.Labels[LabelComponent]
		if comp != ComponentWorker && comp != ComponentProxy {
			continue
		}
		ts := get(tid)
		if comp == ComponentWorker {
			ts.Worker = p.component()
			continue
		}
		ts.Proxy = p.component()
		if h := p.Metadata.Annotations[AnnotationScope]; h != "" {
			ts.ScopeHash = h
		}
		// The running proxy's own configuration wins over the remembered scope.
		ts.ScopeDomains, ts.ScopeCIDRs, ts.ScopeSource, ts.ScopeKnown = []string{}, []string{}, ScopeSourceLive, true
		for _, c := range p.Spec.Containers {
			for _, e := range c.Env {
				switch e.Name {
				case "ARTEX_SCOPE_DOMAINS":
					ts.ScopeDomains = splitScopeEnv(e.Value)
				case "ARTEX_SCOPE_CIDRS":
					ts.ScopeCIDRs = splitScopeEnv(e.Value)
				}
			}
		}
	}
	out := TasksResponse{Backend: BackendKubernetes, Namespace: b.cfg.Namespace, Tasks: make([]TaskStatus, 0, len(byID)), Scaling: scaling}
	for _, ts := range byID {
		out.Tasks = append(out.Tasks, *ts)
	}
	sortTaskStatuses(out.Tasks)
	return out, nil
}

// dockerInspect is the part of a container inspect that Status reads.
type dockerInspect struct {
	Name  string `json:"Name"`
	State struct {
		Status    string `json:"Status"`
		Running   bool   `json:"Running"`
		StartedAt string `json:"StartedAt"`
		Error     string `json:"Error"`
	} `json:"State"`
	Config struct {
		Env []string `json:"Env"`
	} `json:"Config"`
	NetworkSettings struct {
		Networks map[string]struct {
			IPAddress string `json:"IPAddress"`
		} `json:"Networks"`
	} `json:"NetworkSettings"`
}

func (b *DockerBackend) inspectContainer(ctx context.Context, id string) (*dockerInspect, error) {
	resp, err := b.dockerDo(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("inspect container HTTP %d", resp.StatusCode)
	}
	var in dockerInspect
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&in); err != nil {
		return nil, err
	}
	return &in, nil
}

// Status lists the runner-managed containers by label and inspects each one.
// Containers are trusted on the same terms as Recover.
func (b *DockerBackend) Status(ctx context.Context) (TasksResponse, error) {
	filters, _ := json.Marshal(map[string][]string{
		"label": {LabelManagedBy + "=" + ManagedByRunner},
	})
	resp, err := b.dockerDo(ctx, http.MethodGet, "/containers/json?all=true&filters="+url.QueryEscape(string(filters)), nil)
	if err != nil {
		return TasksResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return TasksResponse{}, fmt.Errorf("%w: list containers HTTP %d: %s", ErrDockerUnavailable, resp.StatusCode, string(raw))
	}
	var list []struct {
		ID     string            `json:"Id"`
		Names  []string          `json:"Names"`
		Labels map[string]string `json:"Labels"`
		State  string            `json:"State"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return TasksResponse{}, err
	}
	byID := map[string]*TaskStatus{}
	get := func(tid string) *TaskStatus {
		ts := byID[tid]
		if ts == nil {
			ts = &TaskStatus{
				TaskID:       tid,
				Worker:       ComponentStatus{Name: "artex-worker-" + tid, State: StateMissing},
				Proxy:        ComponentStatus{Name: "artex-egress-" + tid, State: StateMissing},
				ScopeDomains: []string{},
				ScopeCIDRs:   []string{},
				Network:      b.cfg.TaskNetPrefix + tid,
			}
			byID[tid] = ts
		}
		return ts
	}
	b.mu.Lock()
	for tid := range b.tasks {
		get(tid).Tracked = true
	}
	b.mu.Unlock()
	for _, c := range list {
		if c.Labels[LabelManagedBy] != ManagedByRunner {
			continue
		}
		tid := c.Labels[LabelTask]
		if ValidateTaskID(tid) != nil {
			continue
		}
		comp := c.Labels[LabelComponent]
		if comp != ComponentWorker && comp != ComponentProxy {
			continue
		}
		ts := get(tid)
		cs := ComponentStatus{State: c.State}
		if len(c.Names) > 0 {
			cs.Name = strings.TrimPrefix(c.Names[0], "/")
		}
		in, ierr := b.inspectContainer(ctx, c.ID)
		if ierr == nil {
			if cs.Name == "" {
				cs.Name = strings.TrimPrefix(in.Name, "/")
			}
			if in.State.Status != "" {
				cs.State = in.State.Status
			}
			cs.Ready = in.State.Running
			cs.Reason = in.State.Error
			if in.State.Running {
				cs.StartedAt = in.State.StartedAt
			}
			if n, ok := in.NetworkSettings.Networks[ts.Network]; ok {
				cs.IP = n.IPAddress
			}
		} else {
			cs.Ready = c.State == "running"
			cs.Reason = "inspect failed"
		}
		if cs.State == "" {
			cs.State = "unknown"
		}
		if comp == ComponentWorker {
			if cs.Name == "" {
				cs.Name = ts.Worker.Name
			}
			ts.Worker = cs
			continue
		}
		if cs.Name == "" {
			cs.Name = ts.Proxy.Name
		}
		ts.Proxy = cs
		ts.ProxyIP = cs.IP
		if ierr != nil {
			continue
		}
		for _, kv := range in.Config.Env {
			k, v, _ := strings.Cut(kv, "=")
			switch k {
			case "ARTEX_SCOPE_DOMAINS":
				ts.ScopeDomains = splitScopeEnv(v)
			case "ARTEX_SCOPE_CIDRS":
				ts.ScopeCIDRs = splitScopeEnv(v)
			}
		}
		ts.ScopeHash = kubeTaskHash(scopeFingerprint(ts.ScopeDomains, ts.ScopeCIDRs))[:8]
		ts.ScopeSource, ts.ScopeKnown = ScopeSourceLive, true
	}
	// Docker keeps every task's containers until the task is deleted.
	out := TasksResponse{Backend: BackendDocker, Tasks: make([]TaskStatus, 0, len(byID)),
		Scaling: &ScalingStatus{Events: []ScaleEvent{}, ColdStart: ColdStartStats{SamplesMS: []int64{}}}}
	for _, ts := range byID {
		out.Tasks = append(out.Tasks, *ts)
	}
	sortTaskStatuses(out.Tasks)
	return out, nil
}
