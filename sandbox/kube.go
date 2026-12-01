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
	LabelTaskHash      = "artex.task_hash"
	AnnotationTaskID   = "artex.task"
	AnnotationScope    = "artex.scope_hash"
	kubeSATokenPath    = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	kubeSACAPath       = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	kubeSANSPath       = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
	kubeWorkerName     = "worker"
	kubeProxyName      = "egress-proxy"
	kubeDefaultTimeout = 2 * time.Minute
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

	// Worker resources; defaults mirror DockerBackend (2 CPU, 2Gi).
	WorkerCPULimit    string
	WorkerMemoryLimit string
}

type kubeTask struct {
	taskID    string
	hash      string
	scopeHash string
	workerPod string
	proxyPod  string
	proxyIP   string // ClusterIP of the per-task proxy Service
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

	return newKubeConn(cfg)
}

// newKubeConn fills the API connection settings of cfg (API server, token, CA,
// namespace) from the in-cluster environment and returns a backend that can call
// the API. NewKubernetesBackend adds the task-pod settings on top.
func newKubeConn(cfg KubeConfig) (*KubernetesBackend, error) {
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
	return &KubernetesBackend{
		cfg:   cfg,
		tls:   tlsCfg,
		http:  &http.Client{Transport: &http.Transport{Proxy: nil, TLSClientConfig: tlsCfg}, Timeout: 30 * time.Second},
		tasks: map[string]*kubeTask{},
		locks: map[string]*sync.Mutex{},
	}, nil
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

		WorkerCPULimit:    get("ARTEX_KUBE_WORKER_CPU_LIMIT"),
		WorkerMemoryLimit: get("ARTEX_KUBE_WORKER_MEMORY_LIMIT"),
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

// WorkerCount returns the number of tracked tasks.
func (b *KubernetesBackend) WorkerCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.tasks)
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
		Phase             string `json:"phase"`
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

// Recover rebuilds task state from pods carrying artex.managed_by=artex-runner.
// Only pods that also carry a valid task annotation whose hash matches their label
// are adopted.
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
	b.mu.Lock()
	defer b.mu.Unlock()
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
			"requests": map[string]string{"cpu": "100m", "memory": "128Mi"},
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
func (b *KubernetesBackend) proxyPolicyObj(name string, kt *kubeTask, scopeCIDRs []string) map[string]any {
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
		"metadata":   b.meta(name, kt, ComponentProxy, nil),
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

// waitPodReady polls until every container of the pod is ready. It fails fast on
// image pull errors and terminated containers.
func (b *KubernetesBackend) waitPodReady(ctx context.Context, name string) error {
	ctx, cancel := context.WithTimeout(ctx, b.cfg.PodReadyTimeout)
	defer cancel()
	for {
		p, err := b.getPod(ctx, name)
		if err != nil && !isKubeStatus(err, http.StatusNotFound) {
			return err
		}
		if p != nil {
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

func (b *KubernetesBackend) ensureTask(ctx context.Context, taskID string, scopeDomains, scopeCIDRs []string) (*kubeTask, error) {
	l := b.taskLock(taskID)
	l.Lock()
	defer l.Unlock()

	b.mu.Lock()
	kt := b.tasks[taskID]
	b.mu.Unlock()
	if kt != nil {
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

	b.prepareDirs(taskID)

	workerPolicy := "artex-w-" + kt.hash
	proxyPolicy := "artex-p-" + kt.hash
	svcName := "artex-p-" + kt.hash
	proxyPod := "artex-p-" + kt.hash
	workerPod := "artex-w-" + kt.hash

	// Policies first: a pod must never run before its isolation exists.
	if err := b.applyPolicy(ctx, b.workerPolicyObj(workerPolicy, kt)); err != nil {
		return nil, fmt.Errorf("worker network policy: %w", err)
	}
	if err := b.applyPolicy(ctx, b.proxyPolicyObj(proxyPolicy, kt, scopeCIDRs)); err != nil {
		return nil, fmt.Errorf("proxy network policy: %w", err)
	}

	if kt.proxyIP == "" {
		err := b.create(ctx, "services", b.proxyServiceObj(svcName, kt))
		if err != nil && !isKubeStatus(err, http.StatusConflict) {
			return nil, fmt.Errorf("proxy service: %w", err)
		}
		var svc struct {
			Metadata kubeObjectMeta `json:"metadata"`
			Spec     struct {
				ClusterIP string `json:"clusterIP"`
			} `json:"spec"`
		}
		if err := b.do(ctx, http.MethodGet, b.nsPath("services")+"/"+url.PathEscape(svcName), nil, &svc); err != nil {
			return nil, fmt.Errorf("proxy service: %w", err)
		}
		if svc.Metadata.Labels[LabelManagedBy] != ManagedByRunner || svc.Metadata.Labels[LabelTaskHash] != kt.hash {
			return nil, fmt.Errorf("existing service %s has untrusted labels %v (refusing to route worker through it)", svcName, svc.Metadata.Labels)
		}
		if ip := net.ParseIP(svc.Spec.ClusterIP); ip == nil {
			return nil, fmt.Errorf("proxy service %s has no ClusterIP (%q)", svcName, svc.Spec.ClusterIP)
		}
		kt.proxyIP = svc.Spec.ClusterIP
	}

	// (Re)create the proxy when missing, dead, or the scope changed.
	if kt.scopeHash != sh || !b.podAlive(ctx, kt.proxyPod) {
		if err := b.deletePodAndWait(ctx, proxyPod); err != nil {
			return nil, err
		}
		kt.scopeHash = sh
		if err := b.create(ctx, "pods", b.proxyPodObj(proxyPod, kt, scopeDomains, scopeCIDRs)); err != nil {
			return nil, fmt.Errorf("create proxy pod: %w", err)
		}
		kt.proxyPod = proxyPod
	}
	if !b.podAlive(ctx, kt.workerPod) {
		if err := b.deletePodAndWait(ctx, workerPod); err != nil {
			return nil, err
		}
		if err := b.create(ctx, "pods", b.workerPodObj(workerPod, kt)); err != nil {
			return nil, fmt.Errorf("create worker pod: %w", err)
		}
		kt.workerPod = workerPod
	}
	if err := b.waitPodReady(ctx, kt.proxyPod); err != nil {
		return nil, err
	}
	if err := b.waitPodReady(ctx, kt.workerPod); err != nil {
		return nil, err
	}
	if err := b.waitNetworkReady(ctx, kt); err != nil {
		return nil, err
	}

	b.mu.Lock()
	b.tasks[taskID] = kt
	b.mu.Unlock()
	return kt, nil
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
	kt, err := b.ensureTask(ctx, taskID, req.ScopeDomains, req.ScopeCIDRs)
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
	kt := b.tasks[taskID]
	b.mu.Unlock()
	if kt == nil || kt.workerPod == "" {
		return fmt.Errorf("%w: task %s", ErrNotFound, taskID)
	}
	kctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, _, _, code, err := b.podExec(kctx, kt.workerPod, []string{"/usr/local/bin/artex-exec-wrap", "--kill-uid", strconv.Itoa(WorkerUID)}, 4096)
	if err == nil && code == 0 {
		return nil
	}
	log.Printf("[runner] kill-uid for task %s failed (code=%d err=%v); deleting worker pod", taskID, code, err)
	zero := 0
	if derr := b.deleteObj(context.Background(), "pods", kt.workerPod, &zero); derr != nil {
		return derr
	}
	b.mu.Lock()
	if cur := b.tasks[taskID]; cur != nil {
		cur.workerPod = ""
	}
	b.mu.Unlock()
	return nil
}

// Delete removes the task's pods, proxy service and network policies, keeping the
// workspace directory on the volume. Policies go last so no pod outlives them.
func (b *KubernetesBackend) Delete(ctx context.Context, taskID string) error {
	l := b.taskLock(taskID)
	l.Lock()
	defer l.Unlock()
	b.mu.Lock()
	kt := b.tasks[taskID]
	delete(b.tasks, taskID)
	b.mu.Unlock()
	if kt == nil {
		return fmt.Errorf("%w: task %s", ErrNotFound, taskID)
	}
	zero := 0
	var errs []error
	for _, obj := range [][2]string{
		{"pods", "artex-w-" + kt.hash},
		{"pods", "artex-p-" + kt.hash},
		{"services", "artex-p-" + kt.hash},
	} {
		g := &zero
		if obj[0] != "pods" {
			g = nil
		}
		if err := b.deleteObj(ctx, obj[0], obj[1], g); err != nil {
			errs = append(errs, err)
		}
	}
	for _, name := range []string{"artex-w-" + kt.hash, "artex-p-" + kt.hash} {
		if err := b.deleteObj(ctx, "networkpolicies", name, nil); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
