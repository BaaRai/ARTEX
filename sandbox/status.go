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
	ProxyIP         string   `json:"proxy_ip,omitempty"`
	ScopeDomains    []string `json:"scope_domains"`
	ScopeCIDRs      []string `json:"scope_cidrs"`
	ScopeHash       string   `json:"scope_hash,omitempty"`
	NetworkPolicies []string `json:"network_policies,omitempty"`
	Network         string   `json:"network,omitempty"`
}

// TasksResponse is the response body for GET /v1/tasks.
type TasksResponse struct {
	Backend string `json:"backend"`
	// Supported is false when the runner's backend cannot report status.
	Supported bool         `json:"supported"`
	Namespace string       `json:"namespace,omitempty"`
	Tasks     []TaskStatus `json:"tasks"`
}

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
	}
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
	}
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
	out := TasksResponse{Backend: BackendKubernetes, Namespace: b.cfg.Namespace, Tasks: make([]TaskStatus, 0, len(byID))}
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
	}
	out := TasksResponse{Backend: BackendDocker, Tasks: make([]TaskStatus, 0, len(byID))}
	for _, ts := range byID {
		out.Tasks = append(out.Tasks, *ts)
	}
	sortTaskStatuses(out.Tasks)
	return out, nil
}
