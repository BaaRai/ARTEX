package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Stdio MCP on the Kubernetes backend. As Docker runs a task's MCP server in a
// container of its own, this backend runs it in a pod of its own per task and
// profile: the worker's pod security, the task's /workspace, and a
// NetworkPolicy that lets it reach only the task's egress proxy
// (proxyClientPolicyObj), whose policy admits it. Calls are pods/exec of
// artex-mcp-bridge --call, as Docker's are docker exec.

const (
	// kubeMCPName is the container of an MCP pod.
	kubeMCPName = "mcp"
	// kubeMCPStartFile releases the bridge: the pod's command waits for it,
	// and the runner creates it (kubeMCPStart) only once the pod's network
	// probes passed, so the MCP server never runs before its policy holds.
	// bash stays the container's first process: it reaps orphaned children of
	// the server, as Docker's init does, and passes SIGTERM on to the bridge,
	// so a deleted pod stops within its grace period.
	kubeMCPStartFile = "/tmp/artex-mcp-start"
	// kubeMCPMaxCall caps an encoded call. pods/exec carries the command in
	// its URL, which the API server and the kubelet read with the request
	// headers into at most 1 MiB.
	kubeMCPMaxCall = 512 << 10
)

var (
	kubeMCPWait = "trap 'exit 143' TERM; until [ -e " + kubeMCPStartFile + " ]; do sleep 0.2; done; " +
		"\"$0\" \"$@\" & c=$!; trap 'kill -TERM $c' TERM; while kill -0 $c 2>/dev/null; do wait $c; done"
	kubeMCPStart = []string{"touch", kubeMCPStartFile}
)

var _ MCPRunner = (*KubernetesBackend)(nil)

// kubeMCPTask is a task's MCP state. Kill and Delete advance epoch and close
// stop before they take the task lock. A call that started before that sets
// up neither the task nor a pod afterwards, does not release a pod, and does
// not send its request; the pod start, release and request it has under way
// are cancelled, and Kill or Delete then deletes the pod. (A request the
// kubelet already started may run until then.)
type kubeMCPTask struct {
	epoch    uint64              // guarded by KubernetesBackend.mu
	stop     chan struct{}       // closed when epoch advances; guarded by KubernetesBackend.mu
	sessions map[string]*kubeMCP // guarded by KubernetesBackend.mu
}

// kubeMCP is the session of one server in a task. Its pod fields are guarded
// by the task lock.
type kubeMCP struct {
	gate                         chan struct{} // one in-flight call per stateful MCP session
	pod, uid, fingerprint, proxy string
	capture                      string // SHA-256 of the capture CA the pod started with; empty: capture was off
	started                      bool   // the bridge was released
}

func (s *kubeMCP) forget() {
	s.pod, s.uid, s.fingerprint, s.proxy, s.capture, s.started = "", "", "", "", "", false
}

// mcpCurrent reports whether no Kill or Delete came since a call of the
// session captured epoch.
func (b *KubernetesBackend) mcpCurrent(taskID string, mt *kubeMCPTask, epoch uint64, name string, s *kubeMCP) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.mcps[taskID] == mt && mt.epoch == epoch && mt.sessions[name] == s
}

func mcpSelector(hash string) string {
	return "?labelSelector=" + url.QueryEscape(LabelManagedBy+"="+ManagedByRunner+","+LabelTaskHash+"="+hash+","+LabelComponent+"="+componentMCP)
}

// MCP runs one request of an administrator's stdio MCP server in the task's
// MCP pod for that server, which it starts on first use.
func (b *KubernetesBackend) MCP(ctx context.Context, taskID string, req MCPRequest) (out MCPResponse, err error) {
	if err := kubeTaskID(taskID); err != nil {
		return out, err
	}
	profile, ok := b.cfg.MCPProfiles[req.Server]
	if !ok {
		return out, fmt.Errorf("%w: stdio MCP %q has no administrator runtime profile", ErrBadRequest, req.Server)
	}
	if (req.Method != "list" && req.Method != "call") || req.TimeoutMS < 1 || req.TimeoutMS > MaxTimeoutMS-10000 {
		return out, fmt.Errorf("%w: invalid MCP request", ErrBadRequest)
	}
	scope := ExecRequest{Argv: []string{"true"}, ScopeDomains: req.ScopeDomains, ScopeCIDRs: req.ScopeCIDRs, DenyRules: req.DenyRules, Capture: req.Capture}
	if err := ValidateExecRequest(&scope); err != nil {
		return out, err
	}
	// The scope, the block rules and the capture state (with its token) are the
	// proxy's: the bridge has no use for them, and the call travels in the exec
	// URL.
	call := req
	call.ScopeDomains, call.ScopeCIDRs, call.DenyRules, call.Capture = nil, nil, nil, nil
	raw, _ := json.Marshal(call)
	if len(raw) > kubeMCPMaxCall {
		return MCPResponse{Error: fmt.Sprintf("MCP request exceeds %d KiB, the most a Kubernetes exec carries", kubeMCPMaxCall>>10)}, nil
	}
	// Bound setup and queueing as well as execution.
	ctx, cancel := context.WithTimeout(ctx, time.Duration(req.TimeoutMS)*time.Millisecond)
	defer cancel()
	defer func() {
		if err != nil && ctx.Err() != nil {
			err = errors.Join(ctx.Err(), err)
		}
	}()
	b.mu.Lock()
	mt := b.mcps[taskID]
	if mt == nil {
		mt = &kubeMCPTask{stop: make(chan struct{}), sessions: map[string]*kubeMCP{}}
		b.mcps[taskID] = mt
	}
	epoch, stop := mt.epoch, mt.stop
	s := mt.sessions[req.Server]
	if s == nil {
		s = &kubeMCP{gate: make(chan struct{}, 1)}
		mt.sessions[req.Server] = s
	}
	b.mu.Unlock()
	current := func() bool { return b.mcpCurrent(taskID, mt, epoch, req.Server, s) }
	// The task's proxy as an exec of the task builds it: a call without the
	// block rules or the capture state would replace it by one without them.
	capture := &captureRequest{on: scope.Capture != nil}
	if capture.on {
		capture.token = scope.Capture.Token
		if b.cfg.CaptureUpstream != "" {
			if err := b.writeCaptureCA(taskID, scope.Capture.CACertPEM); err != nil {
				return out, fmt.Errorf("write capture CA: %w", err)
			}
		}
	}
	if _, err := b.ensureTaskCapture(ctx, taskID, scope.ScopeDomains, b.scopeForCluster(scope.ScopeCIDRs), scope.DenyRules, capture, current); err != nil {
		return out, err
	}
	select {
	case s.gate <- struct{}{}:
	case <-ctx.Done():
		return out, ctx.Err()
	}
	defer func() { <-s.gate }()
	// A Kill or Delete cancels the start of the pod and the request.
	sctx, scancel := context.WithCancel(ctx)
	defer scancel()
	go func() {
		select {
		case <-stop:
			scancel()
		case <-sctx.Done():
		}
	}()
	pod, err := b.ensureMCP(sctx, taskID, current, req.Server, s, profile)
	if err != nil {
		return out, err
	}
	stopped := fmt.Errorf("%w: MCP task was stopped or deleted", ErrNotFound)
	if !current() {
		return out, stopped
	}
	// As Docker: the wrapper without a policy flag, which the bridge images
	// are built for, and a timeout past the bridge's own.
	argv := wrappedExecArgv(ExecRequest{Argv: append([]string{MCPBridge, "--call"}, mcpPayloadArgs(raw)...), TimeoutMS: req.TimeoutMS + 10000}, "")
	stdout, _, truncated, code, err := b.containerExec(sctx, pod, kubeMCPName, argv, MCPMaxBytes)
	if err != nil {
		// The call may still run (cancelled, stream broken): end the session.
		cerr := b.resetMCP(ctx, taskID, s, pod)
		out.Reset = cerr == nil
		if ctx.Err() == nil && !current() {
			err = stopped
		}
		return out, errors.Join(err, cerr)
	}
	if code != 0 || truncated || json.Unmarshal([]byte(stdout), &out) != nil {
		out = MCPResponse{Error: fmt.Sprintf("MCP session failed (exit=%d, timeout=%v, truncated=%v); session was reset", code, code == 124, truncated), Reset: true}
	}
	if out.Reset {
		if err := b.resetMCP(ctx, taskID, s, pod); err != nil {
			return MCPResponse{}, err
		}
	}
	return out, nil
}

// ensureMCP returns the session's pod, started. A pod of another profile,
// proxy address or capture CA (or started with capture on when it is off now,
// or the reverse), one that is not ready or was never released, is replaced, and
// so is any pod of this server the session does not know (a create whose
// response was lost, or one of an earlier runner): no session is adopted. The
// pod is created under the task lock and released under it again, while the
// call is still current; its readiness and probes run without the lock, so
// neither the task's commands nor Kill and Delete wait for a slow start (they
// cancel ctx).
func (b *KubernetesBackend) ensureMCP(ctx context.Context, taskID string, current func() bool, name string, s *kubeMCP, p MCPProfile) (string, error) {
	unlock, _ := b.lockTask(taskID)
	kt, pod, ready, err := b.createMCP(ctx, taskID, current, name, s, p)
	unlock()
	if err != nil || ready {
		return pod, err
	}
	err = b.probeMCP(ctx, kt, pod)
	unlock, _ = b.lockTask(taskID)
	defer unlock()
	if !current() || s.pod != pod {
		err = fmt.Errorf("%w: MCP task was stopped or deleted", ErrNotFound)
	}
	if err == nil {
		sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		var code int
		if _, _, _, code, err = b.containerExec(sctx, pod, kubeMCPName, kubeMCPStart, 4096); err == nil && code != 0 {
			err = fmt.Errorf("start MCP server in pod %s: exit %d", pod, code)
		}
	}
	if err != nil {
		if s.pod == pod {
			err = errors.Join(err, b.dropMCP(ctx, s))
		}
		return "", err
	}
	s.started = true
	return pod, nil
}

// createMCP returns the session's pod when it can be reused (ready), or
// creates a new one after its policy. The caller holds the task lock.
func (b *KubernetesBackend) createMCP(ctx context.Context, taskID string, current func() bool, name string, s *kubeMCP, p MCPProfile) (*kubeTask, string, bool, error) {
	kt := b.getTask(taskID)
	if !current() || kt == nil || kt.proxyIP == "" {
		return nil, "", false, fmt.Errorf("%w: MCP task was stopped or deleted", ErrNotFound)
	}
	if err := ctx.Err(); err != nil {
		return nil, "", false, err
	}
	config, _ := json.Marshal(p)
	fingerprint := sha256Hex(string(config))
	capture, err := b.mcpCapture(kt, p)
	if err != nil {
		return nil, "", false, err
	}
	if s.pod != "" && s.started {
		alive, err := b.podAlive(ctx, s.pod, s.uid)
		if err != nil {
			return nil, "", false, err
		}
		if alive && s.fingerprint == fingerprint && s.proxy == kt.proxyIP && s.capture == capture {
			return kt, s.pod, true, nil
		}
	}
	var pods struct {
		Items []kubePod `json:"items"`
	}
	if err := b.do(ctx, http.MethodGet, b.nsPath("pods")+mcpSelector(kt.hash), nil, &pods); err != nil {
		return nil, "", false, err
	}
	for _, o := range pods.Items {
		if o.Metadata.Annotations[labelMCPName] == name {
			if _, err := b.deletePodAndWait(ctx, o.Metadata.Name, o.Metadata.UID); err != nil {
				return nil, "", false, err
			}
		}
	}
	s.forget()
	// The policy first: a pod must never run before its isolation exists.
	if err := b.applyPolicy(ctx, b.proxyClientPolicyObj("artex-m-"+kt.hash, kt, componentMCP)); err != nil {
		return nil, "", false, fmt.Errorf("MCP network policy: %w", err)
	}
	n := kubePodName("artex-m-", kt.hash, "")
	var created kubePod
	if err := b.create(ctx, "pods", b.mcpPodObj(n, kt, name, fingerprint, p, config), &created); err != nil {
		return nil, "", false, fmt.Errorf("create MCP pod: %w", err)
	}
	s.pod, s.uid, s.fingerprint, s.proxy, s.capture = n, created.Metadata.UID, fingerprint, kt.proxyIP, capture
	return kt, n, false, nil
}

// mcpCapture returns the SHA-256 of the task's capture CA while its proxy is
// chained to the recording proxy, and "" otherwise. For a Playwright profile
// it also writes the browser's CA pin next to the CA, as Docker does.
func (b *KubernetesBackend) mcpCapture(kt *kubeTask, p MCPProfile) (string, error) {
	if !kt.capture {
		return "", nil
	}
	ca, err := os.ReadFile(filepath.Join(b.localCaptureDir(kt.taskID), captureCAFile))
	if err != nil {
		return "", fmt.Errorf("read capture CA: %w", err)
	}
	if isPlaywrightMCPProfile(p) {
		spki, err := captureCASPki(ca)
		if err != nil {
			return "", fmt.Errorf("parse capture CA: %w", err)
		}
		config, err := playwrightCaptureConfig(spki)
		if err != nil {
			return "", err
		}
		if err := b.writeCaptureFile(kt.taskID, capturePlaywrightConfigFile, string(config)); err != nil {
			return "", fmt.Errorf("write Playwright capture config: %w", err)
		}
	}
	return sha256Hex(string(ca)), nil
}

// probeMCP waits for the pod and proves its policy is in effect as
// waitNetworkReady does for a new worker: it reaches the proxy, and neither
// the API server nor a public address directly.
func (b *KubernetesBackend) probeMCP(ctx context.Context, kt *kubeTask, pod string) error {
	if err := b.waitPodReady(ctx, pod); err != nil {
		return err
	}
	return b.runProbes(ctx, kt.taskID, []kubeProbe{
		{pod, kubeMCPName, []string{"bash", "-c", fmt.Sprintf("exec 3<>/dev/tcp/%s/%d", kt.proxyIP, DefaultProxyPort)}, "MCP server to proxy"},
		{pod, kubeMCPName, []string{"bash", "-c", kubeDenyProbe(kubeProbePublicAddr)}, "MCP server egress deny"},
	})
}

// mcpPodObj is an MCP pod: the worker's pod and container security, the task's
// /workspace, Docker's MCP environment with the proxy Service address, and the
// profile's memory with Docker's 2 CPUs. While the task's traffic is captured
// it also gets the capture CA, read-only, and the variables that name it, as
// Docker's: the recording proxy answers its HTTPS requests with that CA.
func (b *KubernetesBackend) mcpPodObj(name string, kt *kubeTask, server, fingerprint string, p MCPProfile, config []byte) map[string]any {
	_, ctrSec := b.podSecurity()
	host := kt.proxyIP
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	env := []any{}
	for _, kv := range mcpContainerEnv(host) {
		k, v, _ := strings.Cut(kv, "=")
		env = append(env, map[string]any{"name": k, "value": v})
	}
	mounts := []any{
		map[string]any{"name": "data", "mountPath": "/workspace", "subPath": path.Join(b.cfg.TasksSubPath, kt.taskID)},
		map[string]any{"name": "tmp", "mountPath": "/tmp"},
		map[string]any{"name": "home", "mountPath": "/home/exec"},
	}
	if kt.capture {
		for _, k := range captureEnvNames {
			env = append(env, map[string]any{"name": k, "value": WorkerCaptureDir + "/" + captureCAFile})
		}
		if isPlaywrightMCPProfile(p) {
			env = append(env, map[string]any{"name": "PLAYWRIGHT_MCP_CONFIG", "value": WorkerCaptureDir + "/" + capturePlaywrightConfigFile})
		}
		mounts = append(mounts, map[string]any{
			"name": "data", "mountPath": WorkerCaptureDir, "readOnly": true,
			"subPath": path.Join(b.cfg.AuditSubPath, "_capture-ca", kt.taskID),
		})
	}
	spec := b.basePodSpec()
	// As the worker's: no cluster DNS, the proxy by address.
	spec["dnsPolicy"] = "None"
	spec["dnsConfig"] = map[string]any{"nameservers": []string{"127.0.0.1"}}
	spec["containers"] = []any{map[string]any{
		"name":            kubeMCPName,
		"image":           p.Image,
		"imagePullPolicy": b.cfg.ImagePullPolicy,
		"command":         append([]string{"bash", "-c", kubeMCPWait, MCPBridge, "--serve", server}, mcpPayloadArgs(config)...),
		"workingDir":      "/workspace",
		"env":             env,
		"securityContext": ctrSec,
		"resources": map[string]any{
			"requests": map[string]string{"cpu": "100m", "memory": "128Mi"},
			"limits":   map[string]string{"cpu": "2", "memory": strconv.FormatInt(p.MemoryMiB, 10) + "Mi", "ephemeral-storage": "1Gi"},
		},
		"volumeMounts": mounts,
	}}
	spec["volumes"] = []any{
		map[string]any{"name": "data", "persistentVolumeClaim": map[string]any{"claimName": b.cfg.DataClaim}},
		map[string]any{"name": "tmp", "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": "128Mi"}},
		map[string]any{"name": "home", "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": "128Mi"}},
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   b.meta(name, kt, componentMCP, map[string]string{labelMCPName: server, labelMCPConfig: fingerprint}),
		"spec":       spec,
	}
}

// dropMCP deletes the session's pod and forgets it once it is gone, even when
// ctx is cancelled. The caller holds the task lock.
func (b *KubernetesBackend) dropMCP(ctx context.Context, s *kubeMCP) error {
	if s.pod == "" {
		return nil
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
	defer cancel()
	// 409: the UID precondition failed, another pod has the name.
	if _, err := b.deletePodAndWait(cctx, s.pod, s.uid); err != nil && !isKubeStatus(err, http.StatusConflict) {
		return err
	}
	s.forget()
	return nil
}

// resetMCP ends a session after a failed call, unless its pod was replaced
// or removed meanwhile.
func (b *KubernetesBackend) resetMCP(ctx context.Context, taskID string, s *kubeMCP, pod string) error {
	unlock, _ := b.lockTask(taskID)
	defer unlock()
	if s.pod != pod {
		return nil
	}
	return b.dropMCP(ctx, s)
}

// stopMCPs makes the task's MCP calls in progress fail before they set up the
// task or start a pod, and cancels the pod starts they wait for.
func (b *KubernetesBackend) stopMCPs(taskID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if mt := b.mcps[taskID]; mt != nil {
		mt.epoch++
		close(mt.stop)
		mt.stop = make(chan struct{})
	}
}

// removeMCPs deletes every MCP pod of the task, found by label, and forgets
// the sessions once they are gone (Kill).
func (b *KubernetesBackend) removeMCPs(ctx context.Context, taskID string) error {
	b.stopMCPs(taskID)
	unlock, _ := b.lockTask(taskID)
	defer unlock()
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
	defer cancel()
	var pods struct {
		Items []kubePod `json:"items"`
	}
	if err := b.do(cctx, http.MethodGet, b.nsPath("pods")+mcpSelector(kubeTaskHash(taskID)), nil, &pods); err != nil {
		return err
	}
	var errs []error
	for _, p := range pods.Items {
		if _, err := b.deletePodAndWait(cctx, p.Metadata.Name, p.Metadata.UID); err != nil && !isKubeStatus(err, http.StatusConflict) {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("delete MCP pods: %w", err)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if mt := b.mcps[taskID]; mt != nil {
		for _, s := range mt.sessions {
			s.forget()
		}
	}
	return nil
}
