package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Stdio MCP on the Kubernetes backend: a pod per task and profile, as Docker has
// a container, with the worker's pod security, the task's /workspace, and a
// NetworkPolicy that lets it reach only the task's egress proxy. Calls are
// pods/exec of artex-mcp-bridge --call, as Docker's are docker exec.

const (
	// kubeMCPName is the container of an MCP pod.
	kubeMCPName = "mcp"
	// kubeMCPStartFile releases the bridge: the pod's command waits for it,
	// and the runner creates it (kubeMCPStart) only once the pod's network
	// probes passed, so the MCP server never runs before its policy holds.
	// bash stays the first process: it reaps orphans, as Docker's init does,
	// and passes SIGTERM on, so a deleted pod stops within its grace period.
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

var errMCPStopped = fmt.Errorf("%w: MCP task was stopped or deleted", ErrNotFound)

// kubeMCPTask is a task's MCP state. Kill and Delete drop it (stopMCPs) before
// they take the task lock: a call that holds it is no longer current, sets up
// neither the task nor a pod, releases no pod and sends no request, and the
// setup, pod start, release or request it has under way is cancelled. Kill or
// Delete then deletes the pods. (A request the kubelet already started may run
// until then.)
type kubeMCPTask struct {
	stop     chan struct{}       // closed by stopMCPs
	sessions map[string]*kubeMCP // guarded by KubernetesBackend.mu
}

// kubeMCP is the session of one server in a task. Whoever holds gate, one call
// at a time, owns the other fields.
type kubeMCP struct {
	gate chan struct{}
	// The pod of the session, "" without one, and what it was started with;
	// capture is the capture CA's SHA-256, "" while capture was off.
	pod, uid, fingerprint, proxy, capture string
	lost                                  bool // the pod ended between two calls, not reported yet
}

func (s *kubeMCP) forget() {
	s.pod, s.uid, s.fingerprint, s.proxy, s.capture = "", "", "", "", ""
}

// mcpCurrent reports whether no Kill or Delete came since a call got mt.
func (b *KubernetesBackend) mcpCurrent(taskID string, mt *kubeMCPTask) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.mcps[taskID] == mt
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
	// The scope, block rules and capture state (with its token) are the proxy's,
	// not the bridge's, and the call travels in the exec URL.
	call := req
	call.ScopeDomains, call.ScopeCIDRs, call.DenyRules, call.Capture = nil, nil, nil, nil
	raw, _ := json.Marshal(call)
	if len(raw) > kubeMCPMaxCall {
		return MCPResponse{Error: fmt.Sprintf("MCP request exceeds %d KiB, the most a Kubernetes exec carries", kubeMCPMaxCall>>10)}, nil
	}
	// Bound setup and queueing as well as execution.
	ctx, cancel := context.WithTimeout(ctx, time.Duration(req.TimeoutMS)*time.Millisecond)
	defer cancel()
	b.mu.Lock()
	mt := b.mcps[taskID]
	if mt == nil {
		mt = &kubeMCPTask{stop: make(chan struct{}), sessions: map[string]*kubeMCP{}}
		b.mcps[taskID] = mt
	}
	s := mt.sessions[req.Server]
	if s == nil {
		s = &kubeMCP{gate: make(chan struct{}, 1)}
		mt.sessions[req.Server] = s
	}
	b.mu.Unlock()
	current := func() bool { return b.mcpCurrent(taskID, mt) }
	// A Kill or Delete cancels whatever the call is doing.
	sctx, scancel := context.WithCancel(ctx)
	defer scancel()
	go func() {
		select {
		case <-mt.stop:
			scancel()
		case <-sctx.Done():
		}
	}()
	defer func() {
		if err != nil && ctx.Err() != nil {
			err = errors.Join(ctx.Err(), err)
		} else if err != nil && !current() {
			err = errMCPStopped
		}
	}()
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
	if _, err := b.ensureTaskCapture(sctx, taskID, scope.ScopeDomains, b.scopeForCluster(scope.ScopeCIDRs), scope.DenyRules, capture, current); err != nil {
		return out, err
	}
	select {
	case s.gate <- struct{}{}:
	case <-sctx.Done():
		return out, sctx.Err()
	}
	defer func() { <-s.gate }()
	pod, err := b.ensureMCP(sctx, taskID, current, req.Server, s, profile)
	if err != nil {
		return out, err
	}
	if !current() {
		return out, errMCPStopped
	}
	if req.Method == "call" && s.lost {
		s.lost = false
		return MCPResponse{Error: "MCP server ended after the last call; session was reset and this call was not sent", Reset: true}, nil
	}
	// As Docker: no policy flag, and a timeout past the bridge's own.
	argv := wrappedExecArgv(ExecRequest{Argv: append([]string{MCPBridge, "--call"}, mcpPayloadArgs(raw)...), TimeoutMS: req.TimeoutMS + 10000}, "")
	stdout, _, truncated, code, err := b.containerExec(sctx, pod, kubeMCPName, argv, MCPMaxBytes)
	if err != nil {
		// The request may still run (cancelled, stream broken).
		out.Reset = true
		return out, errors.Join(err, b.endMCP(ctx, s, current))
	}
	if code != 0 || truncated || json.Unmarshal([]byte(stdout), &out) != nil {
		out = MCPResponse{Error: fmt.Sprintf("MCP session failed (exit=%d, timeout=%v, truncated=%v); session was reset", code, code == 124, truncated), Reset: true}
	}
	if out.Reset {
		if err := b.endMCP(ctx, s, current); err != nil {
			log.Printf("[runner] task %s: MCP pod %s of a failed session: %v", taskID, pod, err)
		}
	}
	return out, nil
}

// ensureMCP returns the session's pod, started. It replaces a pod that ended or
// has another profile, proxy address or capture CA, and any pod of this server
// the session does not know (of a failed session or an earlier runner, or a
// create whose response was lost). The pod is created and released under the
// task lock while the call is current; its readiness and probes run without the
// lock, so that nothing else in the task waits for a slow start.
func (b *KubernetesBackend) ensureMCP(ctx context.Context, taskID string, current func() bool, name string, s *kubeMCP, p MCPProfile) (string, error) {
	unlock, _ := b.lockTask(taskID)
	kt, pod, ready, err := b.createMCP(ctx, taskID, current, name, s, p)
	unlock()
	if err != nil || ready {
		return pod, err
	}
	if err = b.probeMCP(ctx, kt, pod); err == nil {
		err = b.releaseMCP(ctx, taskID, current, pod)
	}
	if err != nil {
		return "", errors.Join(err, b.endMCP(ctx, s, current))
	}
	return pod, nil
}

// releaseMCP starts the MCP server in its probed pod.
func (b *KubernetesBackend) releaseMCP(ctx context.Context, taskID string, current func() bool, pod string) error {
	unlock, _ := b.lockTask(taskID)
	defer unlock()
	if !current() {
		return errMCPStopped
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, _, _, code, err := b.containerExec(ctx, pod, kubeMCPName, kubeMCPStart, 4096)
	if err == nil && code != 0 {
		err = fmt.Errorf("start MCP server in pod %s: exit %d", pod, code)
	}
	return err
}

// createMCP returns the session's pod when it can be reused (ready), or
// creates a new one after its policy. The caller holds the task lock.
func (b *KubernetesBackend) createMCP(ctx context.Context, taskID string, current func() bool, name string, s *kubeMCP, p MCPProfile) (*kubeTask, string, bool, error) {
	kt := b.getTask(taskID)
	if !current() || kt == nil || kt.proxyIP == "" {
		return nil, "", false, errMCPStopped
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
	if s.pod != "" {
		alive, err := b.podAlive(ctx, s.pod, s.uid)
		if err != nil {
			return nil, "", false, err
		}
		if alive && s.fingerprint == fingerprint && s.proxy == kt.proxyIP && s.capture == capture {
			return kt, s.pod, true, nil
		}
		s.lost = s.lost || !alive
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
// waitNetworkReady does for a new worker.
func (b *KubernetesBackend) probeMCP(ctx context.Context, kt *kubeTask, pod string) error {
	if err := b.waitPodReady(ctx, pod); err != nil {
		return err
	}
	return b.runProbes(ctx, kt.taskID, []kubeProbe{
		{pod, kubeMCPName, []string{"bash", "-c", fmt.Sprintf("exec 3<>/dev/tcp/%s/%d", kt.proxyIP, DefaultProxyPort)}, "MCP server to proxy"},
		{pod, kubeMCPName, []string{"bash", "-c", kubeDenyProbe(kubeProbePublicAddr)}, "MCP server egress deny"},
	})
}

// mcpPodObj is an MCP pod: the worker's pod and container security, and what
// Docker gives an MCP container (environment, 2 CPUs, the profile's memory, and
// the capture CA while the task's traffic is captured).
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
	// A restarted container would find kubeMCPStartFile in the pod's /tmp and
	// start the server unprobed: the next call replaces a pod that ended.
	spec["restartPolicy"] = "Never"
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

// endMCP ends the session after a failure and deletes its pod, even when ctx
// is cancelled (Kill or Delete does when the call is no longer current). It
// forgets the pod first: if the delete fails, the next call still starts a new
// one. It runs without the task lock, so that a stuck pod holds up no Kill.
func (b *KubernetesBackend) endMCP(ctx context.Context, s *kubeMCP, current func() bool) error {
	pod, uid := s.pod, s.uid
	s.forget()
	if !current() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
	defer cancel()
	_, err := b.deletePodAndWait(ctx, pod, uid)
	return err
}

// stopMCPs drops the task's MCP state (kubeMCPTask).
func (b *KubernetesBackend) stopMCPs(taskID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if mt := b.mcps[taskID]; mt != nil {
		close(mt.stop)
		delete(b.mcps, taskID)
	}
}

// removeMCPs deletes every MCP pod of the task, found by label, even when ctx
// is cancelled (Kill). The caller holds the task lock.
func (b *KubernetesBackend) removeMCPs(ctx context.Context, taskID string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
	defer cancel()
	var pods struct {
		Items []kubePod `json:"items"`
	}
	err := b.do(ctx, http.MethodGet, b.nsPath("pods")+mcpSelector(kubeTaskHash(taskID)), nil, &pods)
	if err == nil {
		_, err = b.deletePods(ctx, pods.Items)
	}
	if err != nil {
		return fmt.Errorf("delete MCP pods: %w", err)
	}
	return nil
}
