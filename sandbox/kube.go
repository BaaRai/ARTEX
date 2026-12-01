package sandbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// Kubernetes-specific labels and annotations. Task IDs may contain characters or
// lengths that Kubernetes names and label values reject, so objects are keyed by a
// short hash of the task ID (LabelTaskHash) and carry the real ID in an annotation.
const (
	LabelTaskHash    = "artex.task_hash"
	AnnotationTaskID = "artex.task"
	AnnotationScope  = "artex.scope_hash"
	// The scope last applied to a task, as JSON string arrays, on its proxy
	// NetworkPolicy. It outlives the proxy pod, so status can report the scope of
	// a task that was scaled to zero, also after a runner restart.
	AnnotationScopeDomains = "artex.scope_domains"
	AnnotationScopeCIDRs   = "artex.scope_cidrs"
	kubeSATokenPath        = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	kubeSACAPath           = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	kubeSANSPath           = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
	kubeWorkerName         = "worker"
	kubeProxyName          = "egress-proxy"
	kubeDefaultTimeout     = 2 * time.Minute
)

// KubeConfig configures the KubernetesBackend for artex-runner.
type KubeConfig struct {
	APIServer string // default https://$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT
	TokenPath string // default service-account token path (re-read on every request: bound tokens rotate)
	CAPath    string // default service-account CA path
	Namespace string // default: the runner's own namespace

	WorkerImage      string
	ProxyImage       string
	ImagePullPolicy  string // IfNotPresent by default
	RuntimeClassName string // optional, e.g. gvisor or kata
	ServiceAccount   string // service account for worker/proxy pods (token is never mounted)

	// DataClaim is the PersistentVolumeClaim shared with the panel and the runner.
	// Workers mount <TasksSubPath>/<task id> at /workspace; proxies mount
	// <AuditSubPath>/<task id> at /audit.
	DataClaim    string
	TasksSubPath string // default "tasks"
	AuditSubPath string // default "egress-audit"

	// WorkspaceRoot and AuditRoot are where the runner itself mounts the same two
	// directories, so it can create and chown per-task directories before a pod
	// mounts them (kubelet would otherwise create them root:root 0755).
	WorkspaceRoot string
	AuditRoot     string

	// ProxyDeniedCIDRs is the egress "except" list on the proxy's per-task
	// NetworkPolicy (defence in depth below the proxy's own allowlist). Scope CIDRs
	// of the task are added back as explicit allow rules.
	ProxyDeniedCIDRs []string
	// DNSNamespace/DNSPodLabels select the cluster DNS pods the proxy may query.
	DNSNamespace string
	DNSPodLabels map[string]string

	PodReadyTimeout time.Duration

	// PinNode, when set, schedules task pods onto that node (nodeAffinity on
	// metadata.name). Needed when DataClaim is ReadWriteOnce: every pod mounting it
	// must share a node.
	PinNode string

	// Placement of task pods: a node selector, tolerations (Kubernetes
	// Toleration objects) and a PriorityClass, for example to keep them on a
	// dedicated, tainted node pool that a cluster autoscaler scales.
	NodeSelector      map[string]string
	Tolerations       []map[string]any
	PriorityClassName string

	// Worker resources; defaults mirror DockerBackend (2 CPU, 2Gi).
	WorkerCPULimit    string
	WorkerMemoryLimit string
	// Worker resource requests (defaults 100m, 128Mi): what the scheduler and a
	// cluster autoscaler reserve per worker.
	WorkerCPURequest    string
	WorkerMemoryRequest string

	// IdleTimeout scales a task to zero (worker and proxy pods deleted; Service,
	// NetworkPolicies and workspace kept) once it has had no exec for this long.
	// Zero disables idle scale-down.
	IdleTimeout time.Duration
	// MaxActive caps the tasks that have pods at the same time. At the cap a
	// scale-up evicts the least recently used idle task or waits. Zero is unlimited.
	MaxActive int
	// QueueTimeout bounds that wait; default PodReadyTimeout.
	QueueTimeout time.Duration

	// StateDir, when set, keeps the scale history, totals and cold-start samples
	// in StateDir/scaling.json so they survive a runner restart.
	StateDir string
}

type kubeTask struct {
	taskID    string
	hash      string
	scopeHash string
	workerPod string
	proxyPod  string
	proxyIP   string // ClusterIP of the per-task proxy Service
	// The scope last applied to the task's proxy NetworkPolicy. It stays known
	// after the proxy pod is gone (scaled to zero). scopeKnown is false for a
	// task adopted without a readable proxy policy.
	scopeDomains []string
	scopeCIDRs   []string
	scopeKnown   bool
}

// KubernetesBackend implements Backend by creating per-task worker and egress-proxy
// pods through the Kubernetes API. It needs no container runtime socket: isolation
// comes from pod security settings and per-task NetworkPolicies.
type KubernetesBackend struct {
	cfg   KubeConfig
	http  *http.Client
	tls   *tls.Config
	mu    sync.Mutex
	tasks map[string]*kubeTask
	// locks serialises ensureTask per task so concurrent execs never race to
	// delete and recreate each other's pods.
	locks map[string]*sync.Mutex
	// tokenOverride is used by tests instead of reading TokenPath.
	tokenOverride string

	// Scaling state, guarded by mu (see kube_scale.go). now is the clock, replaced
	// in tests.
	now        func() time.Time
	scale      map[string]*kubeScaleState
	waiters    []*kubeSlotWaiter
	events     []ScaleEvent
	coldStarts []int64
	totals     ScaleTotals
	// draining counts capacity slots of deleted tasks whose pods are still
	// being removed.
	draining int

	// State file (see kube_state.go). saveMu serialises writes and is never
	// taken with mu held; saveTimer is the pending debounced save, guarded by mu.
	saveMu    sync.Mutex
	saveTimer *time.Timer

	queueRetry time.Duration

	// testHook, set only by tests, runs at the named points of the scaling code
	// (no lock held) so a test can interleave work deterministically.
	testHook func(point, taskID string)
}

// DefaultProxyDeniedCIDRs mirrors the proxy's default-denied IPv4 prefixes that a
// NetworkPolicy ipBlock can express inside 0.0.0.0/0.
var DefaultProxyDeniedCIDRs = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "100.100.100.200/32", "127.0.0.0/8",
	"168.63.129.16/32", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
	"224.0.0.0/4", "240.0.0.0/4",
}

// NewKubernetesBackend builds a backend from cfg, filling defaults from the
// in-cluster environment.
func NewKubernetesBackend(cfg KubeConfig) (*KubernetesBackend, error) {
	if cfg.APIServer == "" {
		host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
		if host == "" || port == "" {
			return nil, errors.New("kubernetes backend: KUBERNETES_SERVICE_HOST/PORT unset and no API server configured")
		}
		cfg.APIServer = "https://" + net.JoinHostPort(host, port)
	}
	cfg.APIServer = strings.TrimRight(cfg.APIServer, "/")
	if cfg.TokenPath == "" {
		cfg.TokenPath = kubeSATokenPath
	}
	if cfg.CAPath == "" {
		cfg.CAPath = kubeSACAPath
	}
	if cfg.Namespace == "" {
		raw, err := os.ReadFile(kubeSANSPath)
		if err != nil {
			return nil, fmt.Errorf("kubernetes backend: namespace not set and %s unreadable: %w", kubeSANSPath, err)
		}
		cfg.Namespace = strings.TrimSpace(string(raw))
	}
	if cfg.WorkerImage == "" {
		cfg.WorkerImage = DefaultWorkerImage
	}
	if cfg.ProxyImage == "" {
		cfg.ProxyImage = DefaultProxyImage
	}
	if cfg.ImagePullPolicy == "" {
		cfg.ImagePullPolicy = "IfNotPresent"
	}
	if cfg.DataClaim == "" {
		return nil, errors.New("kubernetes backend: data PersistentVolumeClaim name is required")
	}
	if cfg.TasksSubPath == "" {
		cfg.TasksSubPath = "tasks"
	}
	if cfg.AuditSubPath == "" {
		cfg.AuditSubPath = "egress-audit"
	}
	for _, p := range []string{cfg.TasksSubPath, cfg.AuditSubPath} {
		if path.IsAbs(p) || strings.Contains(p, "..") {
			return nil, fmt.Errorf("kubernetes backend: sub path %q must be relative without ..", p)
		}
	}
	if cfg.WorkspaceRoot == "" {
		cfg.WorkspaceRoot = DefaultWorkspaceRoot
	}
	if cfg.AuditRoot == "" {
		cfg.AuditRoot = DefaultAuditRoot
	}
	if cfg.ProxyDeniedCIDRs == nil {
		cfg.ProxyDeniedCIDRs = DefaultProxyDeniedCIDRs
	}
	if cfg.DNSNamespace == "" {
		cfg.DNSNamespace = "kube-system"
	}
	if cfg.DNSPodLabels == nil {
		cfg.DNSPodLabels = map[string]string{"k8s-app": "kube-dns"}
	}
	if cfg.WorkerCPULimit == "" {
		cfg.WorkerCPULimit = "2"
	}
	if cfg.WorkerMemoryLimit == "" {
		cfg.WorkerMemoryLimit = "2Gi"
	}
	if cfg.PodReadyTimeout <= 0 {
		cfg.PodReadyTimeout = kubeDefaultTimeout
	}
	if cfg.WorkerCPURequest == "" {
		cfg.WorkerCPURequest = "100m"
	}
	if cfg.WorkerMemoryRequest == "" {
		cfg.WorkerMemoryRequest = "128Mi"
	}
	if err := checkKubeRequest("CPU", cfg.WorkerCPURequest, cfg.WorkerCPULimit); err != nil {
		return nil, err
	}
	if err := checkKubeRequest("memory", cfg.WorkerMemoryRequest, cfg.WorkerMemoryLimit); err != nil {
		return nil, err
	}
	if cfg.IdleTimeout < 0 || cfg.MaxActive < 0 || cfg.QueueTimeout < 0 {
		return nil, errors.New("kubernetes backend: idle timeout, max active and queue timeout must not be negative")
	}
	if cfg.QueueTimeout == 0 {
		cfg.QueueTimeout = cfg.PodReadyTimeout
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.HasPrefix(cfg.APIServer, "https://") {
		ca, err := os.ReadFile(cfg.CAPath)
		if err != nil {
			return nil, fmt.Errorf("kubernetes backend: read CA %s: %w", cfg.CAPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return nil, fmt.Errorf("kubernetes backend: no certificates in %s", cfg.CAPath)
		}
		tlsCfg.RootCAs = pool
	}
	b := &KubernetesBackend{
		cfg:   cfg,
		tls:   tlsCfg,
		http:  &http.Client{Transport: &http.Transport{Proxy: nil, TLSClientConfig: tlsCfg}, Timeout: 30 * time.Second},
		tasks: map[string]*kubeTask{},
		locks: map[string]*sync.Mutex{},
		now:   time.Now,
		scale: map[string]*kubeScaleState{},

		queueRetry: kubeQueueRetry,
	}
	b.loadState()
	return b, nil
}

// Namespace returns the namespace task pods are created in.
func (b *KubernetesBackend) Namespace() string { return b.cfg.Namespace }

// KubeConfigFromEnv reads the Kubernetes backend settings:
//
//	ARTEX_KUBE_NAMESPACE            namespace for task pods (default: the runner's own)
//	ARTEX_KUBE_DATA_CLAIM           shared data PersistentVolumeClaim (required)
//	ARTEX_KUBE_TASKS_SUBPATH        default "tasks"
//	ARTEX_KUBE_AUDIT_SUBPATH        default "egress-audit"
//	ARTEX_KUBE_IMAGE_PULL_POLICY    default IfNotPresent
//	ARTEX_KUBE_RUNTIME_CLASS        optional RuntimeClass (gvisor, kata, ...)
//	ARTEX_KUBE_SERVICE_ACCOUNT      service account for task pods (token never mounted)
//	ARTEX_KUBE_PROXY_DENIED_CIDRS   comma list; default DefaultProxyDeniedCIDRs
//	ARTEX_KUBE_DNS_NAMESPACE        default kube-system
//	ARTEX_KUBE_DNS_LABELS           comma list of k=v; default k8s-app=kube-dns
//	ARTEX_KUBE_POD_READY_TIMEOUT    Go duration; default 2m
//	ARTEX_KUBE_PIN_NODE             node name task pods must run on (ReadWriteOnce data volume)
//	ARTEX_KUBE_WORKER_CPU_LIMIT     default "2"
//	ARTEX_KUBE_WORKER_MEMORY_LIMIT  default "2Gi"
//	ARTEX_KUBE_WORKER_CPU_REQUEST   default "100m"
//	ARTEX_KUBE_WORKER_MEMORY_REQUEST default "128Mi"
//	ARTEX_KUBE_IDLE_TIMEOUT         Go duration; scale an idle task to zero after it. Default 0 (never)
//	ARTEX_KUBE_MAX_ACTIVE           tasks with pods at the same time. Default 0 (unlimited)
//	ARTEX_KUBE_QUEUE_TIMEOUT        Go duration; wait for a free slot at the cap. Default: the pod ready timeout
//	ARTEX_KUBE_STATE_DIR            directory for scaling.json (history across restarts). Default: none
func KubeConfigFromEnv() (KubeConfig, error) {
	get := func(k string) string { return strings.TrimSpace(os.Getenv(k)) }
	cfg := KubeConfig{
		Namespace:        get("ARTEX_KUBE_NAMESPACE"),
		DataClaim:        get("ARTEX_KUBE_DATA_CLAIM"),
		TasksSubPath:     get("ARTEX_KUBE_TASKS_SUBPATH"),
		AuditSubPath:     get("ARTEX_KUBE_AUDIT_SUBPATH"),
		ImagePullPolicy:  get("ARTEX_KUBE_IMAGE_PULL_POLICY"),
		RuntimeClassName: get("ARTEX_KUBE_RUNTIME_CLASS"),
		ServiceAccount:   get("ARTEX_KUBE_SERVICE_ACCOUNT"),
		DNSNamespace:     get("ARTEX_KUBE_DNS_NAMESPACE"),
		PinNode:          get("ARTEX_KUBE_PIN_NODE"),
		StateDir:         get("ARTEX_KUBE_STATE_DIR"),

		PriorityClassName: get("ARTEX_KUBE_PRIORITY_CLASS"),

		WorkerCPULimit:    get("ARTEX_KUBE_WORKER_CPU_LIMIT"),
		WorkerMemoryLimit: get("ARTEX_KUBE_WORKER_MEMORY_LIMIT"),

		WorkerCPURequest:    get("ARTEX_KUBE_WORKER_CPU_REQUEST"),
		WorkerMemoryRequest: get("ARTEX_KUBE_WORKER_MEMORY_REQUEST"),
	}
	for k, v := range map[string]string{"ARTEX_KUBE_WORKER_CPU_REQUEST": cfg.WorkerCPURequest, "ARTEX_KUBE_WORKER_MEMORY_REQUEST": cfg.WorkerMemoryRequest} {
		if v == "" {
			continue
		}
		if _, err := parseKubeQuantity(v); err != nil {
			return KubeConfig{}, fmt.Errorf("%s: %w", k, err)
		}
	}
	if v := get("ARTEX_KUBE_IDLE_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			return KubeConfig{}, fmt.Errorf("ARTEX_KUBE_IDLE_TIMEOUT: %q is not a duration (0 disables idle scale-down)", v)
		}
		cfg.IdleTimeout = d
	}
	if v := get("ARTEX_KUBE_MAX_ACTIVE"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return KubeConfig{}, fmt.Errorf("ARTEX_KUBE_MAX_ACTIVE: %q is not a non-negative integer (0 is unlimited)", v)
		}
		cfg.MaxActive = n
	}
	if v := get("ARTEX_KUBE_QUEUE_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return KubeConfig{}, fmt.Errorf("ARTEX_KUBE_QUEUE_TIMEOUT: %q is not a positive duration", v)
		}
		cfg.QueueTimeout = d
	}
	if v := get("ARTEX_KUBE_PROXY_DENIED_CIDRS"); v != "" {
		for _, c := range ParseCSV(v) {
			p, err := netip.ParsePrefix(c)
			if err != nil || !p.Addr().Is4() {
				return KubeConfig{}, fmt.Errorf("ARTEX_KUBE_PROXY_DENIED_CIDRS: %q is not an IPv4 CIDR", c)
			}
			cfg.ProxyDeniedCIDRs = append(cfg.ProxyDeniedCIDRs, p.Masked().String())
		}
	}
	if v := get("ARTEX_KUBE_DNS_LABELS"); v != "" {
		cfg.DNSPodLabels = map[string]string{}
		for _, kv := range ParseCSV(v) {
			k, val, ok := strings.Cut(kv, "=")
			if !ok || k == "" {
				return KubeConfig{}, fmt.Errorf("ARTEX_KUBE_DNS_LABELS: %q is not key=value", kv)
			}
			cfg.DNSPodLabels[k] = val
		}
	}
	if v := get("ARTEX_KUBE_NODE_SELECTOR"); v != "" {
		cfg.NodeSelector = map[string]string{}
		for _, kv := range ParseCSV(v) {
			k, val, ok := strings.Cut(kv, "=")
			if !ok || k == "" {
				return KubeConfig{}, fmt.Errorf("ARTEX_KUBE_NODE_SELECTOR: %q is not key=value", kv)
			}
			cfg.NodeSelector[k] = val
		}
	}
	if v := get("ARTEX_KUBE_TOLERATIONS"); v != "" {
		t, err := parseKubeTolerations(v)
		if err != nil {
			return KubeConfig{}, fmt.Errorf("ARTEX_KUBE_TOLERATIONS: %w", err)
		}
		cfg.Tolerations = t
	}
	if v := get("ARTEX_KUBE_POD_READY_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return KubeConfig{}, fmt.Errorf("ARTEX_KUBE_POD_READY_TIMEOUT: %q is not a positive duration", v)
		}
		cfg.PodReadyTimeout = d
	}
	switch cfg.ImagePullPolicy {
	case "", "Always", "IfNotPresent", "Never":
	default:
		return KubeConfig{}, fmt.Errorf("ARTEX_KUBE_IMAGE_PULL_POLICY: %q (want Always, IfNotPresent or Never)", cfg.ImagePullPolicy)
	}
	return cfg, nil
}

func kubeTaskHash(taskID string) string {
	sum := sha256.Sum256([]byte(taskID))
	return hex.EncodeToString(sum[:])[:16]
}

func (b *KubernetesBackend) token() (string, error) {
	if b.tokenOverride != "" {
		return b.tokenOverride, nil
	}
	raw, err := os.ReadFile(b.cfg.TokenPath)
	if err != nil {
		return "", fmt.Errorf("%w: read service account token: %v", ErrDockerUnavailable, err)
	}
	return strings.TrimSpace(string(raw)), nil
}

// kubeAPIError carries the HTTP status of a failed API call.
type kubeAPIError struct {
	Code int
	Body string
}

func (e *kubeAPIError) Error() string {
	return fmt.Sprintf("kubernetes API HTTP %d: %s", e.Code, e.Body)
}

func isKubeStatus(err error, code int) bool {
	var ae *kubeAPIError
	return errors.As(err, &ae) && ae.Code == code
}

func (b *KubernetesBackend) do(ctx context.Context, method, apiPath string, body, out any) error {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, b.cfg.APIServer+apiPath, r)
	if err != nil {
		return err
	}
	tok, err := b.token()
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.http.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDockerUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return &kubeAPIError{Code: resp.StatusCode, Body: strings.TrimSpace(string(raw))}
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

func (b *KubernetesBackend) nsPath(kind string) string {
	switch kind {
	case "networkpolicies":
		return "/apis/networking.k8s.io/v1/namespaces/" + url.PathEscape(b.cfg.Namespace) + "/networkpolicies"
	default:
		return "/api/v1/namespaces/" + url.PathEscape(b.cfg.Namespace) + "/" + kind
	}
}

func (b *KubernetesBackend) create(ctx context.Context, kind string, obj any) error {
	return b.do(ctx, http.MethodPost, b.nsPath(kind), obj, nil)
}

// deleteObj deletes an object; a missing object is not an error.
func (b *KubernetesBackend) deleteObj(ctx context.Context, kind, name string, grace *int) error {
	var body any
	if grace != nil {
		body = map[string]any{"gracePeriodSeconds": *grace, "propagationPolicy": "Background"}
	}
	err := b.do(ctx, http.MethodDelete, b.nsPath(kind)+"/"+url.PathEscape(name), body, nil)
	if isKubeStatus(err, http.StatusNotFound) {
		return nil
	}
	return err
}

// Ping verifies the API server is reachable and the runner may list pods.
func (b *KubernetesBackend) Ping(ctx context.Context) error {
	err := b.do(ctx, http.MethodGet, b.nsPath("pods")+"?limit=1&labelSelector="+url.QueryEscape(LabelManagedBy+"="+ManagedByRunner), nil, nil)
	if err != nil && !errors.Is(err, ErrDockerUnavailable) {
		return fmt.Errorf("%w: %v", ErrDockerUnavailable, err)
	}
	return err
}

// WorkerCount returns the number of tracked tasks that have pods; tasks scaled
// to zero do not count.
func (b *KubernetesBackend) WorkerCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, kt := range b.tasks {
		if kt.workerPod != "" || kt.proxyPod != "" {
			n++
		}
	}
	return n
}

type kubeObjectMeta struct {
	Name        string            `json:"name"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
	Deletion    *string           `json:"deletionTimestamp,omitempty"`
}

type kubePod struct {
	Metadata kubeObjectMeta `json:"metadata"`
	Status   struct {
		Phase      string `json:"phase"`
		Conditions []struct {
			Type    string `json:"type"`
			Status  string `json:"status"`
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"conditions"`
		ContainerStatuses []struct {
			Ready bool `json:"ready"`
			State struct {
				Waiting *struct {
					Reason  string `json:"reason"`
					Message string `json:"message"`
				} `json:"waiting"`
				Terminated *struct {
					Reason string `json:"reason"`
				} `json:"terminated"`
			} `json:"state"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

// Recover rebuilds task state from pods and proxy Services carrying
// artex.managed_by=artex-runner. Only objects that also carry a valid task
// annotation whose hash matches their label are adopted. A Service without pods
// is a task that was scaled to zero. Adopted tasks start their idle timer now:
// the runner does not know when they last ran a command.
func (b *KubernetesBackend) Recover(ctx context.Context) (int, error) {
	var list struct {
		Items []kubePod `json:"items"`
	}
	sel := url.QueryEscape(LabelManagedBy + "=" + ManagedByRunner)
	if err := b.do(ctx, http.MethodGet, b.nsPath("pods")+"?labelSelector="+sel, nil, &list); err != nil {
		return 0, err
	}
	var svcs struct {
		Items []struct {
			Metadata kubeObjectMeta `json:"metadata"`
			Spec     struct {
				ClusterIP string `json:"clusterIP"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := b.do(ctx, http.MethodGet, b.nsPath("services")+"?labelSelector="+sel, nil, &svcs); err != nil {
		return 0, err
	}
	svcIP := map[string]string{}
	for _, s := range svcs.Items {
		svcIP[s.Metadata.Labels[LabelTaskHash]] = s.Spec.ClusterIP
	}
	// The last-applied scope of each task, from its proxy policy. Best effort: a
	// task without it still recovers, and its scope is known again after its next
	// command.
	var pols struct {
		Items []struct {
			Metadata kubeObjectMeta `json:"metadata"`
		} `json:"items"`
	}
	if err := b.do(ctx, http.MethodGet, b.nsPath("networkpolicies")+"?labelSelector="+sel, nil, &pols); err != nil {
		log.Printf("[runner] recover: list network policies: %v (task scopes unknown until their next command)", err)
	}
	type lastScope struct{ domains, cidrs []string }
	scopes := map[string]lastScope{}
	for _, p := range pols.Items {
		tid := p.Metadata.Annotations[AnnotationTaskID]
		if p.Metadata.Deletion != nil || p.Metadata.Labels[LabelManagedBy] != ManagedByRunner || p.Metadata.Labels[LabelComponent] != ComponentProxy ||
			ValidateTaskID(tid) != nil || kubeTaskHash(tid) != p.Metadata.Labels[LabelTaskHash] {
			continue
		}
		if d, c, ok := parseScopeAnnotations(p.Metadata.Annotations); ok {
			scopes[tid] = lastScope{d, c}
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, s := range svcs.Items {
		tid := s.Metadata.Annotations[AnnotationTaskID]
		if s.Metadata.Deletion != nil || s.Metadata.Labels[LabelManagedBy] != ManagedByRunner ||
			ValidateTaskID(tid) != nil || kubeTaskHash(tid) != s.Metadata.Labels[LabelTaskHash] || net.ParseIP(s.Spec.ClusterIP) == nil {
			continue
		}
		if b.tasks[tid] == nil {
			b.tasks[tid] = &kubeTask{taskID: tid, hash: kubeTaskHash(tid), proxyIP: s.Spec.ClusterIP}
		}
	}
	for _, p := range list.Items {
		if p.Metadata.Deletion != nil || p.Metadata.Labels[LabelManagedBy] != ManagedByRunner {
			continue
		}
		tid := p.Metadata.Annotations[AnnotationTaskID]
		if ValidateTaskID(tid) != nil || kubeTaskHash(tid) != p.Metadata.Labels[LabelTaskHash] {
			continue
		}
		kt := b.tasks[tid]
		if kt == nil {
			kt = &kubeTask{taskID: tid, hash: kubeTaskHash(tid), proxyIP: svcIP[kubeTaskHash(tid)]}
			b.tasks[tid] = kt
		}
		switch p.Metadata.Labels[LabelComponent] {
		case ComponentWorker:
			kt.workerPod = p.Metadata.Name
		case ComponentProxy:
			kt.proxyPod = p.Metadata.Name
			kt.scopeHash = p.Metadata.Annotations[AnnotationScope]
		}
	}
	for tid, kt := range b.tasks {
		if sc, ok := scopes[tid]; ok && !kt.scopeKnown {
			kt.scopeDomains, kt.scopeCIDRs, kt.scopeKnown = sc.domains, sc.cidrs, true
		}
		st := b.stateLocked(tid)
		st.lastActive = b.now()
		st.active = kt.workerPod != "" || kt.proxyPod != ""
	}
	return len(b.tasks), nil
}

func (b *KubernetesBackend) taskLabels(kt *kubeTask, component string) map[string]string {
	return map[string]string{
		LabelManagedBy: ManagedByRunner,
		LabelTaskHash:  kt.hash,
		LabelComponent: component,
	}
}

func (b *KubernetesBackend) meta(name string, kt *kubeTask, component string, extra map[string]string) map[string]any {
	ann := map[string]string{AnnotationTaskID: kt.taskID}
	for k, v := range extra {
		ann[k] = v
	}
	m := map[string]any{"name": name, "annotations": ann}
	labels := map[string]string{LabelManagedBy: ManagedByRunner, LabelTaskHash: kt.hash}
	if component != "" {
		labels[LabelComponent] = component
	}
	m["labels"] = labels
	return m
}

// prepareDirs creates the per-task workspace and audit directories owned by the
// worker uid, mirroring DockerBackend (best effort: the runner may lack CAP_CHOWN
// when the volume is already owned by 10001).
func (b *KubernetesBackend) prepareDirs(taskID string) {
	for _, dir := range []string{filepath.Join(b.cfg.WorkspaceRoot, taskID), filepath.Join(b.cfg.AuditRoot, taskID)} {
		if err := os.MkdirAll(dir, 0o775); err != nil {
			log.Printf("[runner] mkdir %s: %v", dir, err)
			continue
		}
		_ = os.Chown(dir, WorkerUID, WorkerGID)
	}
}

func (b *KubernetesBackend) podSecurity() (map[string]any, map[string]any) {
	pod := map[string]any{
		"runAsUser":    WorkerUID,
		"runAsGroup":   WorkerGID,
		"runAsNonRoot": true,
		"seccompProfile": map[string]any{
			"type": "RuntimeDefault",
		},
	}
	ctr := map[string]any{
		"allowPrivilegeEscalation": false,
		"readOnlyRootFilesystem":   true,
		"privileged":               false,
		"capabilities":             map[string]any{"drop": []string{"ALL"}},
	}
	return pod, ctr
}

func (b *KubernetesBackend) basePodSpec() map[string]any {
	podSec, _ := b.podSecurity()
	spec := map[string]any{
		"restartPolicy":                 "Always",
		"automountServiceAccountToken":  false,
		"enableServiceLinks":            false,
		"hostNetwork":                   false,
		"hostPID":                       false,
		"hostIPC":                       false,
		"shareProcessNamespace":         false,
		"terminationGracePeriodSeconds": 5,
		"securityContext":               podSec,
	}
	if b.cfg.ServiceAccount != "" {
		spec["serviceAccountName"] = b.cfg.ServiceAccount
	}
	if b.cfg.RuntimeClassName != "" {
		spec["runtimeClassName"] = b.cfg.RuntimeClassName
	}
	if len(b.cfg.NodeSelector) > 0 {
		spec["nodeSelector"] = b.cfg.NodeSelector
	}
	if len(b.cfg.Tolerations) > 0 {
		spec["tolerations"] = b.cfg.Tolerations
	}
	if b.cfg.PriorityClassName != "" {
		spec["priorityClassName"] = b.cfg.PriorityClassName
	}
	if b.cfg.PinNode != "" {
		spec["affinity"] = map[string]any{"nodeAffinity": map[string]any{
			"requiredDuringSchedulingIgnoredDuringExecution": map[string]any{
				"nodeSelectorTerms": []any{map[string]any{"matchFields": []any{map[string]any{
					"key": "metadata.name", "operator": "In", "values": []string{b.cfg.PinNode},
				}}}},
			},
		}}
	}
	return spec
}

func (b *KubernetesBackend) proxyPodObj(name string, kt *kubeTask, scopeDomains, scopeCIDRs []string) map[string]any {
	_, ctrSec := b.podSecurity()
	spec := b.basePodSpec()
	spec["containers"] = []any{map[string]any{
		"name":            kubeProxyName,
		"image":           b.cfg.ProxyImage,
		"imagePullPolicy": b.cfg.ImagePullPolicy,
		"env": []any{
			map[string]any{"name": "ARTEX_TASK_ID", "value": kt.taskID},
			map[string]any{"name": "ARTEX_SCOPE_DOMAINS", "value": strings.Join(scopeDomains, ",")},
			map[string]any{"name": "ARTEX_SCOPE_CIDRS", "value": strings.Join(scopeCIDRs, ",")},
			map[string]any{"name": "ARTEX_PROXY_PORT", "value": strconv.Itoa(DefaultProxyPort)},
			map[string]any{"name": "ARTEX_SOCKS_PORT", "value": strconv.Itoa(DefaultSocksPort)},
			map[string]any{"name": "ARTEX_EGRESS_LOG_PATH", "value": "/audit/egress.jsonl"},
		},
		"ports": []any{
			map[string]any{"name": "http-proxy", "containerPort": DefaultProxyPort, "protocol": "TCP"},
			map[string]any{"name": "socks", "containerPort": DefaultSocksPort, "protocol": "TCP"},
		},
		"readinessProbe": map[string]any{
			"tcpSocket":     map[string]any{"port": DefaultProxyPort},
			"periodSeconds": 2,
		},
		"securityContext": ctrSec,
		"resources": map[string]any{
			"requests": map[string]string{"cpu": "50m", "memory": "32Mi"},
			"limits":   map[string]string{"cpu": "500m", "memory": "256Mi"},
		},
		"volumeMounts": []any{map[string]any{
			"name": "data", "mountPath": "/audit", "subPath": path.Join(b.cfg.AuditSubPath, kt.taskID),
		}},
	}}
	spec["volumes"] = []any{map[string]any{
		"name": "data", "persistentVolumeClaim": map[string]any{"claimName": b.cfg.DataClaim},
	}}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   b.meta(name, kt, ComponentProxy, map[string]string{AnnotationScope: kt.scopeHash}),
		"spec":       spec,
	}
}

// workerBaseEnv is the environment every worker command runs with, matching the
// DockerBackend worker container.
func workerBaseEnv(proxyIP string) [][2]string {
	proxyURL := fmt.Sprintf("http://%s:%d", proxyIP, DefaultProxyPort)
	socksURL := fmt.Sprintf("socks5h://%s:%d", proxyIP, DefaultSocksPort)
	return [][2]string{
		{"PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
		{"HOME", "/home/exec"}, {"LANG", "C.UTF-8"}, {"TERM", "xterm"},
		{"HTTP_PROXY", proxyURL}, {"HTTPS_PROXY", proxyURL}, {"ALL_PROXY", socksURL}, {"NO_PROXY", "localhost,127.0.0.1"},
		{"http_proxy", proxyURL}, {"https_proxy", proxyURL}, {"all_proxy", socksURL}, {"no_proxy", "localhost,127.0.0.1"},
	}
}

func (b *KubernetesBackend) workerPodObj(name string, kt *kubeTask) map[string]any {
	_, ctrSec := b.podSecurity()
	env := []any{}
	for _, kv := range workerBaseEnv(kt.proxyIP) {
		env = append(env, map[string]any{"name": kv[0], "value": kv[1]})
	}
	spec := b.basePodSpec()
	// The worker never talks to cluster DNS (its NetworkPolicy only reaches the
	// proxy ClusterIP); a resolver pointing nowhere keeps lookups from leaking.
	spec["dnsPolicy"] = "None"
	spec["dnsConfig"] = map[string]any{"nameservers": []string{"127.0.0.1"}}
	spec["containers"] = []any{map[string]any{
		"name":            kubeWorkerName,
		"image":           b.cfg.WorkerImage,
		"imagePullPolicy": b.cfg.ImagePullPolicy,
		"command":         []string{"/usr/local/bin/artex-exec-wrap", "--init"},
		"workingDir":      "/workspace",
		"env":             env,
		"securityContext": ctrSec,
		"resources": map[string]any{
			"requests": map[string]string{"cpu": b.cfg.WorkerCPURequest, "memory": b.cfg.WorkerMemoryRequest},
			"limits":   map[string]string{"cpu": b.cfg.WorkerCPULimit, "memory": b.cfg.WorkerMemoryLimit, "ephemeral-storage": "1Gi"},
		},
		"volumeMounts": []any{
			map[string]any{"name": "data", "mountPath": "/workspace", "subPath": path.Join(b.cfg.TasksSubPath, kt.taskID)},
			map[string]any{"name": "tmp", "mountPath": "/tmp"},
			map[string]any{"name": "home", "mountPath": "/home/exec"},
		},
	}}
	spec["volumes"] = []any{
		map[string]any{"name": "data", "persistentVolumeClaim": map[string]any{"claimName": b.cfg.DataClaim}},
		map[string]any{"name": "tmp", "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": "512Mi"}},
		map[string]any{"name": "home", "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": "128Mi"}},
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   b.meta(name, kt, ComponentWorker, nil),
		"spec":       spec,
	}
}

func (b *KubernetesBackend) proxyServiceObj(name string, kt *kubeTask) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata":   b.meta(name, kt, ComponentProxy, nil),
		"spec": map[string]any{
			"type":     "ClusterIP",
			"selector": b.taskLabels(kt, ComponentProxy),
			"ports": []any{
				map[string]any{"name": "http-proxy", "port": DefaultProxyPort, "targetPort": DefaultProxyPort, "protocol": "TCP"},
				map[string]any{"name": "socks", "port": DefaultSocksPort, "targetPort": DefaultSocksPort, "protocol": "TCP"},
			},
		},
	}
}

func proxyPorts() []any {
	return []any{
		map[string]any{"protocol": "TCP", "port": DefaultProxyPort},
		map[string]any{"protocol": "TCP", "port": DefaultSocksPort},
	}
}

// workerPolicyObj lets the task's worker reach only its own proxy. Together with the
// chart's default-deny policy for every runner-managed pod, a worker whose per-task
// policy is missing has no network at all (fail closed).
func (b *KubernetesBackend) workerPolicyObj(name string, kt *kubeTask) map[string]any {
	return map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata":   b.meta(name, kt, ComponentWorker, nil),
		"spec": map[string]any{
			"podSelector": map[string]any{"matchLabels": b.taskLabels(kt, ComponentWorker)},
			"policyTypes": []string{"Ingress", "Egress"},
			"ingress":     []any{},
			"egress": []any{map[string]any{
				"to":    []any{map[string]any{"podSelector": map[string]any{"matchLabels": b.taskLabels(kt, ComponentProxy)}}},
				"ports": proxyPorts(),
			}},
		},
	}
}

// proxyPolicyObj admits only the task's worker and lets the proxy reach cluster DNS,
// public addresses, and the task's scope CIDRs.
func (b *KubernetesBackend) proxyPolicyObj(name string, kt *kubeTask, scopeDomains, scopeCIDRs []string) map[string]any {
	egress := []any{
		map[string]any{
			"to": []any{map[string]any{
				"namespaceSelector": map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": b.cfg.DNSNamespace}},
				"podSelector":       map[string]any{"matchLabels": b.cfg.DNSPodLabels},
			}},
			"ports": []any{
				map[string]any{"protocol": "UDP", "port": 53},
				map[string]any{"protocol": "TCP", "port": 53},
			},
		},
		map[string]any{"to": []any{map[string]any{"ipBlock": map[string]any{"cidr": "0.0.0.0/0", "except": b.cfg.ProxyDeniedCIDRs}}}},
	}
	var scopeBlocks []any
	for _, c := range scopeCIDRs {
		if p, err := netip.ParsePrefix(strings.TrimSpace(c)); err == nil {
			scopeBlocks = append(scopeBlocks, map[string]any{"ipBlock": map[string]any{"cidr": p.Masked().String()}})
		} else if a, err := netip.ParseAddr(strings.TrimSpace(c)); err == nil {
			scopeBlocks = append(scopeBlocks, map[string]any{"ipBlock": map[string]any{"cidr": netip.PrefixFrom(a, a.BitLen()).String()}})
		}
	}
	if len(scopeBlocks) > 0 {
		egress = append(egress, map[string]any{"to": scopeBlocks})
	}
	return map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata":   b.meta(name, kt, ComponentProxy, scopeAnnotations(scopeDomains, scopeCIDRs)),
		"spec": map[string]any{
			"podSelector": map[string]any{"matchLabels": b.taskLabels(kt, ComponentProxy)},
			"policyTypes": []string{"Ingress", "Egress"},
			"ingress": []any{map[string]any{
				"from":  []any{map[string]any{"podSelector": map[string]any{"matchLabels": b.taskLabels(kt, ComponentWorker)}}},
				"ports": proxyPorts(),
			}},
			"egress": egress,
		},
	}
}

// scopeAnnotations records a task scope on its proxy NetworkPolicy.
func scopeAnnotations(domains, cidrs []string) map[string]string {
	enc := func(v []string) string {
		if v == nil {
			v = []string{}
		}
		raw, _ := json.Marshal(v)
		return string(raw)
	}
	return map[string]string{AnnotationScopeDomains: enc(domains), AnnotationScopeCIDRs: enc(cidrs)}
}

// parseScopeAnnotations reads what scopeAnnotations wrote. ok is false when
// either annotation is missing or malformed (a policy written by an older
// runner, or edited by hand).
func parseScopeAnnotations(ann map[string]string) (domains, cidrs []string, ok bool) {
	dec := func(key string) ([]string, bool) {
		raw, found := ann[key]
		if !found {
			return nil, false
		}
		var v []string
		if json.Unmarshal([]byte(raw), &v) != nil {
			return nil, false
		}
		out := []string{}
		for _, s := range v {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out, true
	}
	d, okD := dec(AnnotationScopeDomains)
	c, okC := dec(AnnotationScopeCIDRs)
	if !okD || !okC {
		return nil, nil, false
	}
	return d, c, true
}

// parseKubeTolerations reads a JSON array of Kubernetes Toleration objects and
// rejects unknown fields and malformed values, so a typo fails at startup
// instead of on every task pod the API server refuses.
func parseKubeTolerations(raw string) ([]map[string]any, error) {
	var in []map[string]any
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		return nil, fmt.Errorf("not a JSON array of tolerations: %v", err)
	}
	for i, t := range in {
		for k, v := range t {
			switch k {
			case "key", "value":
				if _, ok := v.(string); !ok {
					return nil, fmt.Errorf("toleration %d: %s must be a string", i, k)
				}
			case "operator":
				if v != "Exists" && v != "Equal" {
					return nil, fmt.Errorf("toleration %d: operator %v (want Exists or Equal)", i, v)
				}
			case "effect":
				if v != "NoSchedule" && v != "PreferNoSchedule" && v != "NoExecute" {
					return nil, fmt.Errorf("toleration %d: effect %v (want NoSchedule, PreferNoSchedule or NoExecute)", i, v)
				}
			case "tolerationSeconds":
				if n, ok := v.(float64); !ok || n != float64(int64(n)) {
					return nil, fmt.Errorf("toleration %d: tolerationSeconds must be an integer", i)
				}
			default:
				return nil, fmt.Errorf("toleration %d: unknown field %q", i, k)
			}
		}
	}
	return in, nil
}

// applyPolicy creates a NetworkPolicy or replaces an existing one.
func (b *KubernetesBackend) applyPolicy(ctx context.Context, obj map[string]any) error {
	name := obj["metadata"].(map[string]any)["name"].(string)
	err := b.create(ctx, "networkpolicies", obj)
	if isKubeStatus(err, http.StatusConflict) {
		return b.do(ctx, http.MethodPut, b.nsPath("networkpolicies")+"/"+url.PathEscape(name), obj, nil)
	}
	return err
}

func (b *KubernetesBackend) getPod(ctx context.Context, name string) (*kubePod, error) {
	var p kubePod
	if err := b.do(ctx, http.MethodGet, b.nsPath("pods")+"/"+url.PathEscape(name), nil, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// unschedulable returns the scheduler's message when the pod is waiting for a
// node with room for it (PodScheduled=False, reason Unschedulable), which on an
// autoscaled cluster is what a pending scale-up looks like.
func (p *kubePod) unschedulable() (string, bool) {
	for _, c := range p.Status.Conditions {
		if c.Type == "PodScheduled" && c.Status == "False" && c.Reason == "Unschedulable" {
			return c.Message, true
		}
	}
	return "", false
}

// waitPodReady polls until every container of the pod is ready. It fails fast on
// image pull errors and terminated containers. A pod still unschedulable at the
// timeout is a capacity condition, not a runner failure: the error wraps
// ErrCapacity (HTTP 429), so the panel reports a failed command the agent may
// retry instead of pausing the task as if the runner were down.
func (b *KubernetesBackend) waitPodReady(ctx context.Context, name string) error {
	ctx, cancel := context.WithTimeout(ctx, b.cfg.PodReadyTimeout)
	defer cancel()
	var last *kubePod
	for {
		p, err := b.getPod(ctx, name)
		if err != nil && !isKubeStatus(err, http.StatusNotFound) {
			if ctx.Err() == nil || last == nil {
				return err
			}
			p = nil // the deadline hit the request: decide on the last state seen
		}
		if p != nil {
			last = p
			if p.Status.Phase == "Failed" || p.Status.Phase == "Succeeded" {
				return fmt.Errorf("pod %s ended in phase %s", name, p.Status.Phase)
			}
			ready := p.Status.Phase == "Running" && len(p.Status.ContainerStatuses) > 0
			for _, cs := range p.Status.ContainerStatuses {
				if w := cs.State.Waiting; w != nil {
					switch w.Reason {
					case "ErrImagePull", "ImagePullBackOff", "InvalidImageName", "CreateContainerConfigError", "CreateContainerError":
						return fmt.Errorf("pod %s: %s: %s", name, w.Reason, w.Message)
					}
				}
				if !cs.Ready {
					ready = false
				}
			}
			if ready {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			if last != nil {
				if msg, ok := last.unschedulable(); ok {
					return fmt.Errorf("%w: pod %s found no node with room for it within %s (%s); on an autoscaled cluster raise sandbox.podReadyTimeout above the node provisioning time",
						ErrCapacity, name, b.cfg.PodReadyTimeout, msg)
				}
			}
			return fmt.Errorf("pod %s not ready after %s: %w", name, b.cfg.PodReadyTimeout, ctx.Err())
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (b *KubernetesBackend) podAlive(ctx context.Context, name string) bool {
	if name == "" {
		return false
	}
	p, err := b.getPod(ctx, name)
	if err != nil || p.Metadata.Deletion != nil {
		return false
	}
	if p.Status.Phase != "Running" {
		return false
	}
	for _, cs := range p.Status.ContainerStatuses {
		if !cs.Ready {
			return false
		}
	}
	return true
}

// reusablePod reports whether name is this task's pod (by label, and for the
// proxy with the wanted scope) that can serve the task without being replaced:
// running with every container ready, or still coming up (phase Pending, not
// being deleted, no container in a state that waiting cannot fix).
func (b *KubernetesBackend) reusablePod(ctx context.Context, name string, kt *kubeTask, component, scopeHash string) bool {
	if name == "" {
		return false
	}
	p, err := b.getPod(ctx, name)
	if err != nil || p.Metadata.Deletion != nil || (p.Status.Phase != "Pending" && p.Status.Phase != "Running") {
		return false
	}
	l := p.Metadata.Labels
	if l[LabelManagedBy] != ManagedByRunner || l[LabelTaskHash] != kt.hash || l[LabelComponent] != component {
		return false
	}
	if component == ComponentProxy && p.Metadata.Annotations[AnnotationScope] != scopeHash {
		return false
	}
	for _, cs := range p.Status.ContainerStatuses {
		if w := cs.State.Waiting; w != nil {
			switch w.Reason {
			case "ErrImagePull", "ImagePullBackOff", "InvalidImageName", "CreateContainerConfigError", "CreateContainerError":
				return false
			}
		}
		if cs.State.Terminated != nil || (p.Status.Phase == "Running" && !cs.Ready) {
			return false
		}
	}
	return p.Status.Phase == "Pending" || len(p.Status.ContainerStatuses) > 0
}

// deletePod removes a pod immediately and waits until it is gone, so a pod with the
// same name can be created again.
func (b *KubernetesBackend) deletePodAndWait(ctx context.Context, name string) error {
	zero := 0
	if err := b.deleteObj(ctx, "pods", name, &zero); err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	for {
		_, err := b.getPod(wctx, name)
		if isKubeStatus(err, http.StatusNotFound) {
			return nil
		}
		select {
		case <-wctx.Done():
			return fmt.Errorf("pod %s still present after delete: %w", name, wctx.Err())
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func (b *KubernetesBackend) taskLock(taskID string) *sync.Mutex {
	b.mu.Lock()
	defer b.mu.Unlock()
	l := b.locks[taskID]
	if l == nil {
		l = &sync.Mutex{}
		b.locks[taskID] = l
	}
	return l
}

// ensureTask returns the task with a ready worker and proxy, creating or
// recreating pods as needed. A task without pods (new, or scaled to zero) first
// takes a capacity slot.
func (b *KubernetesBackend) ensureTask(ctx context.Context, taskID string, st *kubeScaleState, scopeDomains, scopeCIDRs []string) (*kubeTask, error) {
	l := b.taskLock(taskID)
	l.Lock()
	defer l.Unlock()

	b.mu.Lock()
	if st.deleted {
		b.mu.Unlock()
		return nil, fmt.Errorf("%w: task %s was deleted", ErrNotFound, taskID)
	}
	kt := b.tasks[taskID]
	wasActive := st.active
	b.mu.Unlock()
	known := kt != nil
	if known {
		cp := *kt
		kt = &cp
	}

	sh := kubeTaskHash(scopeFingerprint(scopeDomains, scopeCIDRs))[:8]
	if kt == nil {
		kt = &kubeTask{taskID: taskID, hash: kubeTaskHash(taskID)}
	}
	if kt.scopeHash == sh && kt.proxyIP != "" && b.podAlive(ctx, kt.proxyPod) && b.podAlive(ctx, kt.workerPod) {
		return kt, nil
	}

	reason := ScaleReasonRecreate
	var queued time.Duration
	if !wasActive {
		reason = ScaleReasonResume
		if !known {
			reason = ScaleReasonFirstExec
		}
		var err error
		if queued, err = b.acquireSlot(ctx, taskID, st); err != nil {
			return nil, err
		}
	}
	b.mu.Lock()
	st.starting = true
	b.mu.Unlock()
	start := b.now()
	created, err := b.startTask(ctx, kt, sh, scopeDomains, scopeCIDRs)
	if err != nil {
		b.failStart(ctx, taskID, st, kt, known, reason, b.now().Sub(start), queued, created, err)
		return nil, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	st.starting = false
	b.tasks[taskID] = kt
	b.recordEventLocked(ScaleEvent{
		Time: b.now().UTC().Format(time.RFC3339Nano), TaskID: taskID, Kind: ScaleKindUp, Reason: reason,
		DurationMS: b.now().Sub(start).Milliseconds(), QueueMS: queued.Milliseconds(),
	})
	return kt, nil
}

// kubeEventErrMax bounds the error text kept in a scale_up_failed event.
const kubeEventErrMax = 300

// failStart undoes a scale-up that failed (image pull error, pods never ready,
// network never ready, API error): it deletes whatever pods the attempt left and
// gives the capacity slot back, then records a scale_up_failed event. The task
// keeps its Service and NetworkPolicies, so it is tracked as scaled to zero when
// the Service exists and the next exec simply tries again. If the pods cannot be
// removed the task keeps its slot and the idle reaper or Delete retries.
//
// A start that failed with ErrCapacity (a pod still unschedulable at the ready
// timeout, typically waiting for a node the cluster autoscaler is adding) keeps
// its pods and its slot: the pods will use that node, and the next exec waits on
// them (startTask reuses pending pods) instead of restarting the wait. If no exec
// comes, the idle reaper removes them like the pods of any idle task. The caller
// holds the task's lock.
func (b *KubernetesBackend) failStart(ctx context.Context, taskID string, st *kubeScaleState, kt *kubeTask, known bool, reason string, took, queued time.Duration, created bool, cause error) {
	keep := errors.Is(cause, ErrCapacity)
	var cleanupErr error
	if !keep {
		// The request may be gone (client disconnect): clean up regardless.
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
		defer cancel()
		for _, pod := range []string{"artex-w-" + kt.hash, "artex-p-" + kt.hash} {
			if err := b.deletePodAndWait(cctx, pod); err != nil {
				cleanupErr = errors.Join(cleanupErr, err)
			}
		}
	}
	msg := cause.Error()
	if len(msg) > kubeEventErrMax {
		msg = msg[:kubeEventErrMax] + "…"
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	st.starting = false
	switch {
	case keep:
		log.Printf("[runner] task %s: start failed (%v); its pending pods and slot are kept for the next exec", taskID, cause)
	case cleanupErr != nil:
		log.Printf("[runner] task %s: start failed (%v) and its pods could not be removed: %v", taskID, cause, cleanupErr)
	default:
		st.active = false
		cp := *kt
		cp.workerPod, cp.proxyPod = "", ""
		// Keep the task when it was known or its Service exists: it is then
		// scaled to zero, and Delete and Recover see the same objects.
		if known || cp.proxyIP != "" {
			b.tasks[taskID] = &cp
		}
	}
	b.recordEventLocked(ScaleEvent{
		Time: b.now().UTC().Format(time.RFC3339Nano), TaskID: taskID, Kind: ScaleKindUpFailed, Reason: reason,
		DurationMS: took.Milliseconds(), QueueMS: queued.Milliseconds(), Error: msg,
	})
	b.wakeHeadLocked()
	log.Printf("[runner] task %s: scale-up (%s) failed, created=%v: %v", taskID, reason, created, cause)
}

// startTask applies the task's policies and Service, (re)creates the pods that
// are missing, dead or out of scope, and waits until they are ready and their
// network paths are open. created reports whether a pod was created.
func (b *KubernetesBackend) startTask(ctx context.Context, kt *kubeTask, sh string, scopeDomains, scopeCIDRs []string) (created bool, err error) {
	b.prepareDirs(kt.taskID)

	workerPolicy := "artex-w-" + kt.hash
	proxyPolicy := "artex-p-" + kt.hash
	svcName := "artex-p-" + kt.hash
	proxyPod := "artex-p-" + kt.hash
	workerPod := "artex-w-" + kt.hash

	// Policies first: a pod must never run before its isolation exists.
	if err := b.applyPolicy(ctx, b.workerPolicyObj(workerPolicy, kt)); err != nil {
		return false, fmt.Errorf("worker network policy: %w", err)
	}
	if err := b.applyPolicy(ctx, b.proxyPolicyObj(proxyPolicy, kt, scopeDomains, scopeCIDRs)); err != nil {
		return false, fmt.Errorf("proxy network policy: %w", err)
	}
	// The policy now carries this scope; status reports it while no proxy pod runs.
	kt.scopeDomains = append([]string{}, scopeDomains...)
	kt.scopeCIDRs = append([]string{}, scopeCIDRs...)
	kt.scopeKnown = true

	if kt.proxyIP == "" {
		err := b.create(ctx, "services", b.proxyServiceObj(svcName, kt))
		if err != nil && !isKubeStatus(err, http.StatusConflict) {
			return false, fmt.Errorf("proxy service: %w", err)
		}
		var svc struct {
			Metadata kubeObjectMeta `json:"metadata"`
			Spec     struct {
				ClusterIP string `json:"clusterIP"`
			} `json:"spec"`
		}
		if err := b.do(ctx, http.MethodGet, b.nsPath("services")+"/"+url.PathEscape(svcName), nil, &svc); err != nil {
			return false, fmt.Errorf("proxy service: %w", err)
		}
		if svc.Metadata.Labels[LabelManagedBy] != ManagedByRunner || svc.Metadata.Labels[LabelTaskHash] != kt.hash {
			return false, fmt.Errorf("existing service %s has untrusted labels %v (refusing to route worker through it)", svcName, svc.Metadata.Labels)
		}
		if ip := net.ParseIP(svc.Spec.ClusterIP); ip == nil {
			return false, fmt.Errorf("proxy service %s has no ClusterIP (%q)", svcName, svc.Spec.ClusterIP)
		}
		kt.proxyIP = svc.Spec.ClusterIP
	}

	// Pods of an earlier start that failed on the ready timeout are kept, whether
	// they are still coming up (typically waiting for a node the cluster
	// autoscaler is adding) or became ready since: replacing them would start that
	// wait over and make the autoscaler see new pending pods. Such pods count as
	// created: they hold node resources like new ones.
	proxyOK := kt.scopeHash == sh && b.podAlive(ctx, kt.proxyPod)
	if !proxyOK && b.reusablePod(ctx, proxyPod, kt, ComponentProxy, sh) {
		kt.scopeHash, kt.proxyPod = sh, proxyPod
		proxyOK, created = true, true
	}
	workerOK := b.podAlive(ctx, kt.workerPod)
	if !workerOK && b.reusablePod(ctx, workerPod, kt, ComponentWorker, "") {
		kt.workerPod = workerPod
		workerOK, created = true, true
	}

	// (Re)create the proxy when missing, dead, or the scope changed.
	if !proxyOK {
		if err := b.deletePodAndWait(ctx, proxyPod); err != nil {
			return created, err
		}
		kt.scopeHash = sh
		if err := b.create(ctx, "pods", b.proxyPodObj(proxyPod, kt, scopeDomains, scopeCIDRs)); err != nil {
			return created, fmt.Errorf("create proxy pod: %w", err)
		}
		created = true
		kt.proxyPod = proxyPod
	}
	if !workerOK {
		if err := b.deletePodAndWait(ctx, workerPod); err != nil {
			return created, err
		}
		if err := b.create(ctx, "pods", b.workerPodObj(workerPod, kt)); err != nil {
			return created, fmt.Errorf("create worker pod: %w", err)
		}
		created = true
		kt.workerPod = workerPod
	}
	if err := b.waitPodReady(ctx, kt.proxyPod); err != nil {
		return created, err
	}
	if err := b.waitPodReady(ctx, kt.workerPod); err != nil {
		return created, err
	}
	return created, b.waitNetworkReady(ctx, kt)
}

// waitNetworkReady blocks until the task's NetworkPolicies are in effect for its
// current pods. A pod becomes Ready before the CNI has programmed policy for its
// new IP (seconds on k3s/kube-router), and until then the worker cannot reach its
// proxy and the proxy cannot reach DNS. Running the first command in that window
// would fail spuriously, so probe both paths first.
func (b *KubernetesBackend) waitNetworkReady(ctx context.Context, kt *kubeTask) error {
	ctx, cancel := context.WithTimeout(ctx, b.cfg.PodReadyTimeout)
	defer cancel()
	workerProbe := []string{"/usr/local/bin/artex-exec-wrap", "3000", "--", "bash", "-c",
		fmt.Sprintf("exec 3<>/dev/tcp/%s/%d", kt.proxyIP, DefaultProxyPort)}
	proxyProbe := []string{"getent", "hosts", "kubernetes.default.svc"}
	for _, p := range []struct {
		pod, container string
		argv           []string
		what           string
	}{
		{kt.workerPod, kubeWorkerName, workerProbe, "worker to proxy"},
		{kt.proxyPod, kubeProxyName, proxyProbe, "proxy to cluster DNS"},
	} {
		var last string
		for {
			pctx, pcancel := context.WithTimeout(ctx, 10*time.Second)
			_, serr, _, code, err := b.containerExec(pctx, p.pod, p.container, p.argv, 4096)
			pcancel()
			if err == nil && code == 0 {
				break
			}
			last = fmt.Sprintf("exit %d err %v %s", code, err, strings.TrimSpace(serr))
			select {
			case <-ctx.Done():
				return fmt.Errorf("network path %s not open after %s (network policy not applied? last: %s)", p.what, b.cfg.PodReadyTimeout, last)
			case <-time.After(500 * time.Millisecond):
			}
		}
	}
	return nil
}

// kubeExecStatus is the metav1.Status sent on the exec error channel.
type kubeExecStatus struct {
	Status  string `json:"status"`
	Message string `json:"message"`
	Reason  string `json:"reason"`
	Details struct {
		Causes []struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"causes"`
	} `json:"details"`
}

// cappedBuffer keeps the first max bytes written and records truncation.
type cappedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) {
	rem := c.max - c.buf.Len()
	if rem <= 0 {
		if len(p) > 0 {
			c.truncated = true
		}
		return
	}
	if len(p) > rem {
		p = p[:rem]
		c.truncated = true
	}
	c.buf.Write(p)
}

// podExec runs argv in the pod's worker container over the Kubernetes exec
// WebSocket (channel.k8s.io v5/v4) and returns stdout, stderr and the exit code.
func (b *KubernetesBackend) podExec(ctx context.Context, pod string, argv []string, maxBytes int) (stdout, stderr string, truncated bool, exitCode int, err error) {
	return b.containerExec(ctx, pod, kubeWorkerName, argv, maxBytes)
}

func (b *KubernetesBackend) containerExec(ctx context.Context, pod, container string, argv []string, maxBytes int) (stdout, stderr string, truncated bool, exitCode int, err error) {
	q := url.Values{}
	q.Set("container", container)
	q.Set("stdout", "true")
	q.Set("stderr", "true")
	for _, a := range argv {
		q.Add("command", a)
	}
	u, err := url.Parse(b.cfg.APIServer + b.nsPath("pods") + "/" + url.PathEscape(pod) + "/exec?" + q.Encode())
	if err != nil {
		return "", "", false, -1, err
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	}
	tok, err := b.token()
	if err != nil {
		return "", "", false, -1, err
	}
	dialer := websocket.Dialer{
		Proxy:            nil,
		TLSClientConfig:  b.tls,
		HandshakeTimeout: 30 * time.Second,
		Subprotocols:     []string{"v5.channel.k8s.io", "v4.channel.k8s.io"},
	}
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+tok)
	conn, resp, err := dialer.DialContext(ctx, u.String(), hdr)
	if err != nil {
		if resp != nil {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode == http.StatusNotFound {
				return "", "", false, -1, fmt.Errorf("%w: pod %s", ErrNotFound, pod)
			}
			return "", "", false, -1, &kubeAPIError{Code: resp.StatusCode, Body: strings.TrimSpace(string(raw))}
		}
		return "", "", false, -1, fmt.Errorf("%w: exec dial: %v", ErrDockerUnavailable, err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	out := &cappedBuffer{max: maxBytes}
	errb := &cappedBuffer{max: maxBytes}
	exitCode = -1
	var status *kubeExecStatus
	for {
		_, msg, rerr := conn.ReadMessage()
		if rerr != nil {
			if ctx.Err() != nil {
				return out.buf.String(), errb.buf.String(), out.truncated || errb.truncated, -1, ctx.Err()
			}
			break
		}
		if len(msg) == 0 {
			continue
		}
		switch msg[0] {
		case 1:
			out.Write(msg[1:])
		case 2:
			errb.Write(msg[1:])
		case 3:
			var st kubeExecStatus
			if json.Unmarshal(msg[1:], &st) == nil {
				status = &st
			}
		}
	}
	if status == nil {
		return out.buf.String(), errb.buf.String(), out.truncated || errb.truncated, -1, errors.New("exec stream ended without a status")
	}
	switch {
	case status.Status == "Success":
		exitCode = 0
	case status.Reason == "NonZeroExitCode":
		for _, c := range status.Details.Causes {
			if c.Reason == "ExitCode" {
				if n, perr := strconv.Atoi(c.Message); perr == nil {
					exitCode = n
				}
			}
		}
	default:
		return out.buf.String(), errb.buf.String(), out.truncated || errb.truncated, -1, fmt.Errorf("exec failed: %s", status.Message)
	}
	return out.buf.String(), errb.buf.String(), out.truncated || errb.truncated, exitCode, nil
}

// kubeExecArgv builds the exec argv. Kubernetes exec has no working-directory or
// environment options, so env(1) applies both before handing off to
// artex-exec-wrap. It starts from an empty environment (-i): kubelet injects
// KUBERNETES_SERVICE_* into every container whatever enableServiceLinks says, and
// the command must see exactly what DockerBackend gives it — the worker base env
// plus the request's variables. Env names are validated by ValidateEnv (no '='),
// workdir by ValidateExecRequest (inside /workspace), and nothing passes through a
// shell.
func kubeExecArgv(req ExecRequest, proxyIP string) []string {
	envList := make([]string, 0, len(req.Env))
	for k, v := range req.Env {
		envList = append(envList, k+"="+v)
	}
	sort.Strings(envList)
	workdir := req.Workdir
	if workdir == "" {
		workdir = "/workspace"
	}
	base := workerBaseEnv(proxyIP)
	out := make([]string, 0, len(base)+len(envList)+len(req.Argv)+8)
	out = append(out, "/usr/bin/env", "-i", "-C", workdir)
	for _, kv := range base {
		out = append(out, kv[0]+"="+kv[1])
	}
	out = append(out, envList...)
	out = append(out, "/usr/local/bin/artex-exec-wrap", strconv.Itoa(req.TimeoutMS), "--")
	return append(out, req.Argv...)
}

// Exec runs req.Argv inside the task's worker pod through artex-exec-wrap.
func (b *KubernetesBackend) Exec(ctx context.Context, taskID string, req ExecRequest) (ExecResponse, error) {
	start := time.Now()
	st := b.beginExec(taskID)
	defer b.endExec(taskID, st)
	kt, err := b.ensureTask(ctx, taskID, st, req.ScopeDomains, req.ScopeCIDRs)
	if err != nil {
		return ExecResponse{}, err
	}
	execCtx, cancel := context.WithTimeout(ctx, time.Duration(req.TimeoutMS)*time.Millisecond+12*time.Second)
	defer cancel()
	stdout, stderr, truncated, code, err := b.podExec(execCtx, kt.workerPod, kubeExecArgv(req, kt.proxyIP), MaxOutputBytes)
	if err != nil {
		if ctx.Err() != nil || execCtx.Err() != nil {
			_ = b.Kill(context.Background(), taskID)
		}
		return ExecResponse{}, err
	}
	return ExecResponse{
		ExitCode:   code,
		Stdout:     stdout,
		Stderr:     stderr,
		Truncated:  truncated,
		TimedOut:   code == 124,
		DurationMS: time.Since(start).Milliseconds(),
	}, nil
}

// Kill terminates every worker-uid process in the task's worker pod (PID 1 excluded)
// with artex-exec-wrap --kill-uid. If that fails, the worker pod is deleted so no
// process survives; /workspace stays on the volume for the next exec.
func (b *KubernetesBackend) Kill(ctx context.Context, taskID string) error {
	b.mu.Lock()
	var worker string
	if kt := b.tasks[taskID]; kt != nil {
		worker = kt.workerPod
	}
	b.mu.Unlock()
	// No worker pod (unknown task, or scaled to zero): nothing is running.
	if worker == "" {
		return fmt.Errorf("%w: task %s", ErrNotFound, taskID)
	}
	kctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, _, _, code, err := b.podExec(kctx, worker, []string{"/usr/local/bin/artex-exec-wrap", "--kill-uid", strconv.Itoa(WorkerUID)}, 4096)
	if err == nil && code == 0 {
		return nil
	}
	log.Printf("[runner] kill-uid for task %s failed (code=%d err=%v); deleting worker pod", taskID, code, err)
	zero := 0
	if derr := b.deleteObj(context.Background(), "pods", worker, &zero); derr != nil {
		return derr
	}
	b.mu.Lock()
	if cur := b.tasks[taskID]; cur != nil {
		cp := *cur
		cp.workerPod = ""
		b.tasks[taskID] = &cp
	}
	b.mu.Unlock()
	return nil
}

// Delete removes the task's pods, proxy service and network policies, keeping the
// workspace directory on the volume. Policies go last so no pod outlives them.
// The task's capacity slot stays taken until its pods are gone, so a queued
// scale-up never runs while the deleted pods still use the node.
func (b *KubernetesBackend) Delete(ctx context.Context, taskID string) error {
	// Mark the task deleted before waiting for its lock: an exec queued for a
	// capacity slot holds that lock and gives up on this signal. A slot it holds
	// moves to draining so it stays counted.
	b.mu.Lock()
	st := b.scale[taskID]
	held := false
	if st != nil {
		st.deleted = true
		close(st.cancel)
		delete(b.scale, taskID)
		if st.active {
			st.active = false
			b.draining++
			held = true
		}
	}
	b.mu.Unlock()
	l := b.taskLock(taskID)
	l.Lock()
	defer l.Unlock()
	b.mu.Lock()
	kt := b.tasks[taskID]
	delete(b.tasks, taskID)
	// No start can take a slot after the mark: acquireSlot checks deleted under
	// the same lock it sets active with.
	b.mu.Unlock()
	if held {
		defer func() {
			b.mu.Lock()
			b.draining--
			b.recordEventLocked(ScaleEvent{Time: b.now().UTC().Format(time.RFC3339Nano), TaskID: taskID, Kind: ScaleKindDown, Reason: ScaleReasonDeleted})
			b.wakeHeadLocked()
			b.mu.Unlock()
		}()
	}
	// Untracked but holding a slot: pods of a start that could not be cleaned up.
	if kt == nil && !held {
		return fmt.Errorf("%w: task %s", ErrNotFound, taskID)
	}
	hash := kubeTaskHash(taskID)
	var errs []error
	// Wait for the pods to be gone before the slot is released (deferred above).
	for _, pod := range []string{"artex-w-" + hash, "artex-p-" + hash} {
		if err := b.deletePodAndWait(ctx, pod); err != nil {
			errs = append(errs, err)
		}
	}
	if err := b.deleteObj(ctx, "services", "artex-p-"+hash, nil); err != nil {
		errs = append(errs, err)
	}
	for _, name := range []string{"artex-w-" + hash, "artex-p-" + hash} {
		if err := b.deleteObj(ctx, "networkpolicies", name, nil); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
