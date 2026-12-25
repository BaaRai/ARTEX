package sandbox

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var kubeTestMCPProfile = MCPProfile{Image: "artex-mcp:test", Command: "/usr/bin/python3", Args: []string{"/workspace/fixture.py"},
	Env: map[string]string{"FIXTURE_MODE": "a&b"}, MemoryMiB: 1024}

const kubeTestMCPTools = `{"tools":[{"name":"mcp__fixture__step","description":"step","schema":{"type":"object"}}]}`

// newMCPKube is a backend with the fixture profile whose bridge answers calls
// with kubeTestMCPTools.
func newMCPKube(t *testing.T) (*fakeKubeAPI, *KubernetesBackend) {
	t.Helper()
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) {
		c.MCPProfiles = map[string]MCPProfile{"fixture": kubeTestMCPProfile}
	})
	f.execFn = mcpBridgeExec(kubeTestMCPTools, 0)
	return f, b
}

// mcpBridgeExec answers the bridge's calls with out and exit, and every other
// command (probes, start) with exit 0.
func mcpBridgeExec(out string, exit int) func(string, []string) (string, string, int) {
	return func(_ string, argv []string) (string, string, int) {
		if slices.Contains(argv, "--call") {
			return out, "", exit
		}
		return "", "", 0
	}
}

func (f *fakeKubeAPI) setExec(fn func(string, []string) (string, string, int)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.execFn = fn
}

// mcpExecs are the commands run in MCP containers, in order.
func (f *fakeKubeAPI) mcpExecs() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out [][]string
	for i, c := range f.execContainers {
		if c == kubeMCPName {
			out = append(out, f.execs[i])
		}
	}
	return out
}

func (f *fakeKubeAPI) podNames(prefix string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for n := range f.objs["pods"] {
		if strings.HasPrefix(n, prefix) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

func mcpList(b *KubernetesBackend, task string) (MCPResponse, error) {
	return b.MCP(context.Background(), task, MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 30000})
}

func decodePayload(t *testing.T, chunks []string, out any) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.Join(chunks, ""))
	if err == nil {
		err = json.Unmarshal(raw, out)
	}
	if err != nil {
		t.Fatalf("payload: %v", err)
	}
}

func TestKubeMCPRunsInItsOwnIsolatedPod(t *testing.T) {
	f, b := newMCPKube(t)
	h := kubeTaskHash("t1")
	out, err := mcpList(b, "t1")
	if err != nil || out.Error != "" || len(out.Tools) != 1 || out.Tools[0].Name != "mcp__fixture__step" {
		t.Fatalf("list = %+v, %v", out, err)
	}
	ops := f.opsSnapshot()
	policy := slices.Index(ops, "create networkpolicies/artex-m-"+h)
	pod := slices.IndexFunc(ops, func(op string) bool { return strings.HasPrefix(op, "create pods/artex-m-"+h+"-") })
	if policy < 0 || pod < policy {
		t.Fatalf("the MCP policy must exist before its pod: %v", ops)
	}
	pods := f.podNames("artex-m-" + h + "-")
	if len(pods) != 1 || !kubePodNameRE.MatchString(strings.Replace(pods[0], "artex-m-", "artex-w-", 1)) {
		t.Fatalf("MCP pods = %v", pods)
	}
	mp, w := f.obj("pods", pods[0]), f.pod("artex-w-"+h)
	clusterIP := dig(f.obj("services", "artex-p-"+h), "spec", "clusterIP").(string)

	// The worker's pod and container security, DNS and scheduling.
	for _, k := range []string{"securityContext", "automountServiceAccountToken", "enableServiceLinks", "hostNetwork", "hostPID", "hostIPC",
		"shareProcessNamespace", "dnsPolicy", "dnsConfig", "serviceAccountName", "runtimeClassName", "affinity", "restartPolicy", "terminationGracePeriodSeconds"} {
		if !reflect.DeepEqual(dig(mp, "spec", k), dig(w, "spec", k)) {
			t.Errorf("MCP pod spec.%s = %v, the worker's is %v", k, dig(mp, "spec", k), dig(w, "spec", k))
		}
	}
	c := dig(mp, "spec", "containers", 0)
	if !reflect.DeepEqual(dig(c, "securityContext"), dig(w, "spec", "containers", 0, "securityContext")) || len(dig(mp, "spec", "containers").([]any)) != 1 {
		t.Errorf("MCP container securityContext = %v", dig(c, "securityContext"))
	}
	cmd := []string{}
	for _, a := range dig(c, "command").([]any) {
		cmd = append(cmd, a.(string))
	}
	head := []string{"bash", "-c", `trap 'exit 143' TERM; until [ -e /tmp/artex-mcp-start ]; do sleep 0.2; done; "$0" "$@" & c=$!; trap 'kill -TERM $c' TERM; while kill -0 $c 2>/dev/null; do wait $c; done`,
		"/usr/local/bin/artex-mcp-bridge", "--serve", "fixture"}
	if dig(c, "name") != "mcp" || dig(c, "image") != "artex-mcp:test" || len(cmd) < 7 || !slices.Equal(cmd[:6], head) || dig(c, "args") != nil {
		t.Fatalf("MCP container = %v %v %v", dig(c, "name"), dig(c, "image"), cmd)
	}
	var served MCPProfile
	decodePayload(t, cmd[6:], &served)
	if !reflect.DeepEqual(served, kubeTestMCPProfile) {
		t.Errorf("served profile = %+v", served)
	}
	env := envOf(c)
	if len(env) != 12 || env["HTTP_PROXY"] != "http://"+clusterIP+":3128" || env["https_proxy"] != "http://"+clusterIP+":3128" ||
		env["NO_PROXY"] != "localhost,127.0.0.1" || env["HOME"] != "/home/exec" || env["ALL_PROXY"] != "" {
		t.Errorf("MCP env = %v", env)
	}
	if dig(c, "resources", "limits", "memory") != "1024Mi" || dig(c, "resources", "limits", "cpu") != "2" || dig(c, "resources", "limits", "ephemeral-storage") != "1Gi" {
		t.Errorf("MCP resources = %v", dig(c, "resources"))
	}
	if dig(c, "volumeMounts", 0, "subPath") != "tasks/t1" || dig(c, "volumeMounts", 0, "mountPath") != "/workspace" ||
		dig(c, "volumeMounts", 1, "mountPath") != "/tmp" || dig(c, "volumeMounts", 2, "mountPath") != "/home/exec" || len(dig(c, "volumeMounts").([]any)) != 3 {
		t.Errorf("MCP mounts = %v", dig(c, "volumeMounts"))
	}
	if dig(mp, "spec", "volumes", 1, "emptyDir", "medium") != "Memory" || dig(mp, "spec", "volumes", 2, "emptyDir", "sizeLimit") != "128Mi" {
		t.Errorf("MCP volumes = %v", dig(mp, "spec", "volumes"))
	}
	config, _ := json.Marshal(kubeTestMCPProfile)
	if ann := dig(mp, "metadata", "annotations").(map[string]any); len(ann) != 3 || ann[AnnotationTaskID] != "t1" || ann["artex.mcp"] != "fixture" || ann["artex.mcp_config"] != sha256Hex(string(config)) {
		t.Errorf("MCP annotations = %v", ann)
	}
	if dig(mp, "metadata", "labels", LabelComponent) != "mcp" || dig(mp, "metadata", "labels", LabelTaskHash) != h {
		t.Errorf("MCP labels = %v", dig(mp, "metadata", "labels"))
	}

	// Its policy: no ingress, egress only to the task's proxy; the proxy admits it.
	np := f.obj("networkpolicies", "artex-m-"+h)
	if dig(np, "spec", "podSelector", "matchLabels", LabelComponent) != "mcp" || dig(np, "spec", "podSelector", "matchLabels", LabelTaskHash) != h ||
		len(dig(np, "spec", "ingress").([]any)) != 0 || len(dig(np, "spec", "egress").([]any)) != 1 ||
		dig(np, "spec", "egress", 0, "to", 0, "podSelector", "matchLabels", LabelComponent) != ComponentProxy ||
		len(dig(np, "spec", "egress", 0, "to").([]any)) != 1 || len(dig(np, "spec", "egress", 0, "ports").([]any)) != 2 {
		t.Errorf("MCP policy = %v", dig(np, "spec"))
	}
	pp := f.obj("networkpolicies", "artex-p-"+h)
	if from := dig(pp, "spec", "ingress", 0, "from").([]any); len(from) != 2 || dig(from[1], "podSelector", "matchLabels", LabelComponent) != "mcp" ||
		dig(from[1], "podSelector", "matchLabels", LabelTaskHash) != h {
		t.Errorf("proxy policy ingress = %v", from)
	}

	// The probes, then the bridge is released, then the call.
	execs := f.mcpExecs()
	if len(execs) != 4 || !slices.Equal(execs[0], []string{"bash", "-c", "exec 3<>/dev/tcp/" + clusterIP + "/3128"}) ||
		!slices.Equal(execs[1], []string{"bash", "-c", kubeDenyProbe("1.1.1.1/443")}) || !slices.Equal(execs[2], []string{"touch", "/tmp/artex-mcp-start"}) ||
		!slices.Equal(execs[3][:5], []string{"/usr/local/bin/artex-exec-wrap", "40000", "--", "/usr/local/bin/artex-mcp-bridge", "--call"}) {
		t.Fatalf("MCP execs = %q", execs)
	}
	var sent MCPRequest
	decodePayload(t, execs[3][5:], &sent)
	if !reflect.DeepEqual(sent, MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 30000}) {
		t.Errorf("call = %+v", sent)
	}

	// The next call reuses the session: no pod, no probe.
	if out, err := mcpList(b, "t1"); err != nil || len(out.Tools) != 1 {
		t.Fatalf("second list = %+v, %v", out, err)
	}
	if got := f.podNames("artex-m-"); !slices.Equal(got, pods) || len(f.mcpExecs()) != 5 {
		t.Fatalf("second call: pods %v, execs %q", got, f.mcpExecs())
	}
}

func TestKubeMCPRefusesWithoutProfileOrWithOversizedCall(t *testing.T) {
	f, b := newMCPKube(t)
	ctx := context.Background()
	_, err := b.MCP(ctx, "t1", MCPRequest{Server: "other", Method: "list", TimeoutMS: 30000})
	if !errors.Is(err, ErrBadRequest) || !strings.Contains(err.Error(), "has no administrator runtime profile") {
		t.Fatalf("unknown profile: %v", err)
	}
	for _, req := range []MCPRequest{{Server: "fixture", Method: "exec", TimeoutMS: 30000}, {Server: "fixture", Method: "list", TimeoutMS: MaxTimeoutMS}} {
		if _, err := b.MCP(ctx, "t1", req); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("%+v: %v", req, err)
		}
	}
	big := json.RawMessage(`"` + strings.Repeat("x", kubeMCPMaxCall) + `"`)
	out, err := b.MCP(ctx, "t1", MCPRequest{Server: "fixture", Method: "call", Name: "mcp__fixture__step", Input: big, TimeoutMS: 30000})
	if err != nil || !strings.Contains(out.Error, "exceeds 512 KiB") || out.Reset {
		t.Fatalf("oversized call = %+v, %v", out, err)
	}
	if n := f.count("pods") + f.count("networkpolicies"); n != 0 {
		t.Fatalf("refused calls created %d objects: %v", n, f.opsSnapshot())
	}
	// The largest call that fits is sent whole.
	fits := json.RawMessage(`"` + strings.Repeat("x", kubeMCPMaxCall-200) + `"`)
	if out, err := b.MCP(ctx, "t1", MCPRequest{Server: "fixture", Method: "call", Name: "mcp__fixture__step", Input: fits, TimeoutMS: 30000}); err != nil || out.Error != "" {
		t.Fatalf("largest call = %+v, %v", out, err)
	}
}

func TestKubeMCPReplacesPodOnProfileOrProxyChange(t *testing.T) {
	f, b := newMCPKube(t)
	if _, err := mcpList(b, "t1"); err != nil {
		t.Fatal(err)
	}
	first := f.podNames("artex-m-")
	changed := kubeTestMCPProfile
	changed.MemoryMiB = 2048
	b.cfg.MCPProfiles["fixture"] = changed
	if _, err := mcpList(b, "t1"); err != nil {
		t.Fatal(err)
	}
	second := f.podNames("artex-m-")
	if len(second) != 1 || second[0] == first[0] || dig(f.obj("pods", second[0]), "spec", "containers", 0, "resources", "limits", "memory") != "2048Mi" {
		t.Fatalf("after a profile change: %v -> %v", first, second)
	}
	// A new proxy Service address (the task was set up again) replaces it too.
	b.mu.Lock()
	cp := *b.tasks["t1"]
	cp.proxyIP = "fd00:10:43::a"
	b.tasks["t1"] = &cp
	b.mu.Unlock()
	if _, err := mcpList(b, "t1"); err != nil {
		t.Fatal(err)
	}
	third := f.podNames("artex-m-")
	if len(third) != 1 || third[0] == second[0] || envOf(dig(f.obj("pods", third[0]), "spec", "containers", 0))["HTTP_PROXY"] != "http://[fd00:10:43::a]:3128" {
		t.Fatalf("after a proxy change: %v -> %v", second, third)
	}
	// A pod whose bridge was never released (its removal failed) is replaced.
	b.mu.Lock()
	b.mcps["t1"].sessions["fixture"].started = false
	b.mu.Unlock()
	if _, err := mcpList(b, "t1"); err != nil {
		t.Fatal(err)
	}
	if fourth := f.podNames("artex-m-"); len(fourth) != 1 || fourth[0] == third[0] {
		t.Fatalf("a pod never released was reused: %v -> %v", third, fourth)
	}
}

func TestKubeMCPFailedCallsResetOnlyTheSession(t *testing.T) {
	f, b := newMCPKube(t)
	h := kubeTaskHash("t1")
	if _, err := mcpList(b, "t1"); err != nil {
		t.Fatal(err)
	}
	worker := f.podNames("artex-w-")
	for _, c := range []struct {
		name, out string
		exit      int
	}{
		{"exit 1", kubeTestMCPTools, 1},
		{"not JSON", "MCP bridge failed", 0},
		{"reset by the bridge", `{"error":"MCP connection or call failed; session was reset","reset":true}`, 0},
	} {
		f.setExec(mcpBridgeExec(c.out, c.exit))
		out, err := mcpList(b, "t1")
		if err != nil || !out.Reset || !strings.Contains(out.Error, "session was reset") {
			t.Fatalf("%s: %+v, %v", c.name, out, err)
		}
		if got := f.podNames("artex-m-"); len(got) != 0 {
			t.Fatalf("%s: MCP pod kept: %v", c.name, got)
		}
		f.setExec(mcpBridgeExec(kubeTestMCPTools, 0))
		if _, err := mcpList(b, "t1"); err != nil || len(f.podNames("artex-m-")) != 1 {
			t.Fatalf("%s: no new session: %v", c.name, err)
		}
	}
	// A broken exec stream: the call may still run, so the session goes.
	f.setExec(mcpBridgeExec("", -1))
	out, err := mcpList(b, "t1")
	if err == nil || !out.Reset || len(f.podNames("artex-m-")) != 0 {
		t.Fatalf("broken stream: %+v, %v, pods %v", out, err, f.podNames("artex-m-"))
	}
	// The worker, the proxy and the policies stay.
	if !slices.Equal(f.podNames("artex-w-"), worker) || f.obj("networkpolicies", "artex-m-"+h) == nil || f.count("services") != 1 {
		t.Fatalf("an MCP reset touched the task: %v", f.opsSnapshot())
	}
}

func TestKubeMCPKillAndDeleteRemoveItsPods(t *testing.T) {
	f, b := newMCPKube(t)
	ctx := context.Background()
	h := kubeTaskHash("t1")
	if _, err := mcpList(b, "t1"); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	mt, s := b.mcps["t1"], b.mcps["t1"].sessions["fixture"]
	epoch := mt.epoch
	b.mu.Unlock()
	stale := func(epoch uint64) func() bool {
		return func() bool { return b.mcpCurrent("t1", mt, epoch, "fixture", s) }
	}
	if err := b.Kill(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	if got := f.podNames("artex-m-"); len(got) != 0 || len(f.podNames("artex-w-")) != 1 || !slices.Contains(f.lastExec(), "--kill-uid") {
		t.Fatalf("Kill: MCP pods %v, ops %v", got, f.opsSnapshot())
	}
	// A call that started before Kill starts no pod after it.
	if _, err := b.ensureMCP(ctx, "t1", stale(epoch), "fixture", s, kubeTestMCPProfile); !errors.Is(err, ErrNotFound) || len(f.podNames("artex-m-")) != 0 {
		t.Fatalf("stale call after Kill: %v, pods %v", err, f.podNames("artex-m-"))
	}
	// A new call starts a new session.
	if _, err := mcpList(b, "t1"); err != nil || len(f.podNames("artex-m-")) != 1 {
		t.Fatalf("after Kill: %v", err)
	}
	// A Delete that fails half-way stops the calls that started before it too.
	b.mu.Lock()
	epoch = mt.epoch
	b.mu.Unlock()
	f.mu.Lock()
	f.failDelete["artex-p-"+h] = true
	f.mu.Unlock()
	if err := b.Delete(ctx, "t1"); err == nil {
		t.Fatal("Delete succeeded without deleting the proxy Service")
	}
	if _, err := b.ensureMCP(ctx, "t1", stale(epoch), "fixture", s, kubeTestMCPProfile); !errors.Is(err, ErrNotFound) || len(f.podNames("artex-m-")) != 0 {
		t.Fatalf("stale call after a failed Delete: %v, pods %v", err, f.podNames("artex-m-"))
	}
	f.mu.Lock()
	delete(f.failDelete, "artex-p-"+h)
	f.mu.Unlock()
	if err := b.Delete(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	if n := f.count("pods") + f.count("services") + f.count("networkpolicies"); n != 0 || f.obj("networkpolicies", "artex-m-"+h) != nil {
		t.Fatalf("Delete left %d objects: %v", n, f.opsSnapshot())
	}
	b.mu.Lock()
	left := b.mcps["t1"]
	b.mu.Unlock()
	if left != nil {
		t.Fatal("Delete kept the task's MCP sessions")
	}
	if _, err := b.ensureMCP(ctx, "t1", stale(mt.epoch), "fixture", s, kubeTestMCPProfile); !errors.Is(err, ErrNotFound) || f.count("pods") != 0 {
		t.Fatalf("stale call after Delete: %v", err)
	}
}

func TestKubeMCPProbeFailuresNeverStartTheServer(t *testing.T) {
	for _, c := range []struct {
		name string
		mod  func(*fakeKubeAPI)
		want string
	}{
		{"direct egress open", func(f *fakeKubeAPI) {
			f.denyFn = func(pod string, _ []string) (string, string, int) {
				if strings.HasPrefix(pod, "artex-m-") {
					return "artex-probe:open\n", "", 0
				}
				return kubeProbeBlocked + "\n", "", 0
			}
		}, "not in effect"},
		{"probe error", func(f *fakeKubeAPI) {
			f.denyFn = func(pod string, _ []string) (string, string, int) {
				if strings.HasPrefix(pod, "artex-m-") {
					return "artex-probe:error\n", "", 0
				}
				return kubeProbeBlocked + "\n", "", 0
			}
		}, "network probe MCP server egress deny failed"},
		{"no bash in the image", func(f *fakeKubeAPI) {
			f.execFn = func(pod string, argv []string) (string, string, int) {
				if strings.HasPrefix(pod, "artex-m-") {
					return "", `exec: "bash": executable file not found in $PATH`, 127
				}
				return "", "", 0
			}
		}, "needs bash and timeout"},
		{"image pull error", func(f *fakeKubeAPI) { f.podMode["artex-m-"+kubeTaskHash("t1")] = "pull-error" }, "ImagePullBackOff"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, b := newMCPKube(t)
			c.mod(f)
			_, err := mcpList(b, "t1")
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			for _, e := range f.mcpExecs() {
				if slices.Contains(e, "touch") || slices.Contains(e, "--call") {
					t.Fatalf("server started or called after a failed probe: %q", e)
				}
			}
			if got := f.podNames("artex-m-"); len(got) != 0 {
				t.Fatalf("MCP pod left: %v", got)
			}
		})
	}
}

func TestKubeMCPDeletesUnknownPodsOfItsServer(t *testing.T) {
	f, b := newMCPKube(t)
	h := kubeTaskHash("t1")
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	// Pods of an earlier runner, or of a create whose response was lost.
	stray := func(name, server string) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.objs["pods"][name] = map[string]any{"metadata": map[string]any{"name": name, "uid": "uid-" + name,
			"labels":      map[string]any{LabelManagedBy: ManagedByRunner, LabelTaskHash: h, LabelComponent: "mcp"},
			"annotations": map[string]any{AnnotationTaskID: "t1", "artex.mcp": server}},
			"status": map[string]any{"phase": "Running"}}
	}
	stray("artex-m-"+h+"-aaaaaa", "fixture")
	stray("artex-m-"+h+"-bbbbbb", "other")
	if _, err := mcpList(b, "t1"); err != nil {
		t.Fatal(err)
	}
	got := f.podNames("artex-m-")
	if len(got) != 2 || slices.Contains(got, "artex-m-"+h+"-aaaaaa") || !slices.Contains(got, "artex-m-"+h+"-bbbbbb") {
		t.Fatalf("MCP pods = %v", got)
	}
	// Kill removes every MCP pod of the task, known or not.
	if err := b.Kill(context.Background(), "t1"); err != nil || len(f.podNames("artex-m-")) != 0 {
		t.Fatalf("Kill: %v, %v", err, f.podNames("artex-m-"))
	}
}

func TestKubeMCPKeepsPodWhenTheTaskIsSetUpAgain(t *testing.T) {
	f, b := newMCPKube(t)
	if _, err := mcpList(b, "t1"); err != nil {
		t.Fatal(err)
	}
	mcp, worker := f.podNames("artex-m-"), f.podNames("artex-w-")
	// A scope change replaces the worker and the proxy behind the same Service.
	req := execReq("true")
	req.ScopeCIDRs = []string{"198.51.100.0/24"}
	if _, err := b.Exec(context.Background(), "t1", req); err != nil {
		t.Fatal(err)
	}
	if got := f.podNames("artex-w-"); slices.Equal(got, worker) {
		t.Fatalf("worker not replaced: %v", got)
	}
	out, err := b.MCP(context.Background(), "t1", MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 30000, ScopeCIDRs: req.ScopeCIDRs})
	if err != nil || len(out.Tools) != 1 || !slices.Equal(f.podNames("artex-m-"), mcp) {
		t.Fatalf("MCP session lost: %v, %v -> %v", err, mcp, f.podNames("artex-m-"))
	}
}

func TestKubeMCPConcurrentCallsShareOneSession(t *testing.T) {
	f, b := newMCPKube(t)
	// A stateful session takes one call at a time.
	var inflight, most atomic.Int32
	f.setExec(func(_ string, argv []string) (string, string, int) {
		if !slices.Contains(argv, "--call") {
			return "", "", 0
		}
		n := inflight.Add(1)
		defer inflight.Add(-1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		time.Sleep(50 * time.Millisecond)
		return kubeTestMCPTools, "", 0
	})
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := mcpList(b, "t1")
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	created := 0
	for _, op := range f.opsSnapshot() {
		if strings.HasPrefix(op, "create pods/artex-m-") {
			created++
		}
	}
	if created != 1 || most.Load() != 1 {
		t.Fatalf("%d MCP pods created, at most %d calls at once: %v", created, most.Load(), f.opsSnapshot())
	}
}

func TestKubeConfigFromEnvLoadsMCPProfiles(t *testing.T) {
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "ARTEX_") {
			t.Setenv(k, "")
		}
	}
	file := filepath.Join(t.TempDir(), "mcp-profiles.json")
	raw, _ := json.Marshal(map[string]MCPProfile{"fixture": kubeTestMCPProfile})
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_MCP_PROFILES_FILE", file)
	cfg, err := KubeConfigFromEnv()
	if err != nil || !reflect.DeepEqual(cfg.MCPProfiles, map[string]MCPProfile{"fixture": kubeTestMCPProfile}) {
		t.Fatalf("profiles = %+v, %v", cfg.MCPProfiles, err)
	}
	if err := os.WriteFile(file, []byte(`{"fixture":{"image":"x","command":"python3","memory_mib":1024}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := KubeConfigFromEnv(); err == nil {
		t.Fatal("invalid profile accepted")
	}
	t.Setenv("ARTEX_MCP_PROFILES_FILE", "")
	if cfg, err := KubeConfigFromEnv(); err != nil || cfg.MCPProfiles != nil {
		t.Fatalf("no file: %+v, %v", cfg.MCPProfiles, err)
	}
}

// A Kill does not wait for an MCP pod that is starting, and the pod is never
// released after it: while the pod is not ready, and while it is probed.
func TestKubeMCPKillDoesNotWaitForAStartingPod(t *testing.T) {
	for _, c := range []string{"not ready", "probed"} {
		t.Run(c, func(t *testing.T) {
			f, srv := newFakeKubeAPI(t)
			b := newTestKubeBackend(t, f, srv, func(cfg *KubeConfig) {
				cfg.MCPProfiles = map[string]MCPProfile{"fixture": kubeTestMCPProfile}
				cfg.PodReadyTimeout = 20 * time.Second
			})
			f.execFn = mcpBridgeExec(kubeTestMCPTools, 0)
			if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
				t.Fatal(err)
			}
			probing, once := make(chan struct{}), sync.Once{}
			if c == "not ready" {
				f.podMode["artex-m-"+kubeTaskHash("t1")] = "pending"
			} else {
				f.denyFn = func(pod string, _ []string) (string, string, int) {
					if strings.HasPrefix(pod, "artex-m-") {
						once.Do(func() { close(probing) })
						// Until the Kill deletes the pod: a start that held the
						// task lock across its probes would keep the exec and
						// the Kill waiting.
						for end := time.Now().Add(15 * time.Second); f.obj("pods", pod) != nil && time.Now().Before(end); {
							time.Sleep(20 * time.Millisecond)
						}
					}
					return kubeProbeBlocked + "\n", "", 0
				}
			}
			done := make(chan error, 1)
			start := time.Now()
			go func() { _, err := mcpList(b, "t1"); done <- err }()
			if c == "not ready" {
				for len(f.podNames("artex-m-")) == 0 {
					time.Sleep(10 * time.Millisecond)
				}
				time.Sleep(200 * time.Millisecond) // in waitPodReady
			} else {
				<-probing
			}
			// The task's commands do not wait either.
			if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil || time.Since(start) > 5*time.Second {
				t.Fatalf("exec during an MCP start: %v after %s", err, time.Since(start))
			}
			kill := time.Now()
			if err := b.Kill(context.Background(), "t1"); err != nil || time.Since(kill) > 3*time.Second {
				t.Fatalf("Kill: %v after %s", err, time.Since(kill))
			}
			if err := <-done; !errors.Is(err, ErrNotFound) {
				t.Fatalf("the MCP call after Kill: %v", err)
			}
			if time.Since(start) > 10*time.Second {
				t.Fatalf("the start was not cancelled: %s", time.Since(start))
			}
			for _, e := range f.mcpExecs() {
				if slices.Contains(e, "touch") || slices.Contains(e, "--call") {
					t.Fatalf("an MCP pod was released after Kill: %q", e)
				}
			}
			if got := f.podNames("artex-m-"); len(got) != 0 {
				t.Fatalf("MCP pods after Kill: %v", got)
			}
		})
	}
}

// An MCP call that started before a Delete does not set the task up again
// after it.
func TestKubeMCPCallFromBeforeDeleteSetsUpNothing(t *testing.T) {
	f, b := newMCPKube(t)
	if _, err := mcpList(b, "t1"); err != nil {
		t.Fatal(err)
	}
	unlock, _ := b.lockTask("t1")
	done := make(chan error, 1)
	go func() { _, err := mcpList(b, "t1"); done <- err }()
	for {
		b.mu.Lock()
		waiting := b.locks["t1"].refs == 2 // the call waits in ensureTask
		b.mu.Unlock()
		if waiting {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	// What a Delete does before and under the lock.
	b.stopMCPs("t1")
	if _, err := b.cleanupTask(context.Background(), kubeTaskHash("t1")); err != nil {
		t.Fatal(err)
	}
	b.setTask("t1", nil)
	unlock()
	if err := <-done; !errors.Is(err, ErrNotFound) {
		t.Fatalf("call from before the Delete: %v", err)
	}
	if n := f.count("pods") + f.count("services") + f.count("networkpolicies"); n != 0 {
		t.Fatalf("it set up %d objects again: %v", n, f.opsSnapshot())
	}
}

// The bridge is released only while no Kill or Delete came since the call
// started, also when the start has not seen the cancellation yet.
func TestKubeMCPReleasesOnlyACurrentCall(t *testing.T) {
	f, b := newMCPKube(t)
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	f.denyFn = func(pod string, _ []string) (string, string, int) {
		if strings.HasPrefix(pod, "artex-m-") {
			b.mu.Lock()
			b.mcps["t1"].epoch++ // what stopMCPs does before it closes stop
			b.mu.Unlock()
		}
		return kubeProbeBlocked + "\n", "", 0
	}
	if _, err := mcpList(b, "t1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("call that is no longer current: %v", err)
	}
	for _, e := range f.mcpExecs() {
		if slices.Contains(e, "touch") || slices.Contains(e, "--call") {
			t.Fatalf("released or called: %q", e)
		}
	}
	if got := f.podNames("artex-m-"); len(got) != 0 {
		t.Fatalf("MCP pods left: %v", got)
	}
}

// Once a Kill has begun, a call sends no request, and a request under way is
// cancelled.
func TestKubeMCPNoRequestOnceKillBegan(t *testing.T) {
	t.Run("before the request", func(t *testing.T) {
		f, b := newMCPKube(t)
		f.execFn = func(_ string, argv []string) (string, string, int) {
			if slices.Contains(argv, "touch") {
				// The release succeeds; the Kill's cancellation comes too
				// late for it.
				b.mu.Lock()
				b.mcps["t1"].epoch++
				b.mu.Unlock()
			}
			return kubeTestMCPTools, "", 0
		}
		if _, err := mcpList(b, "t1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("call after the Kill began: %v", err)
		}
		for _, e := range f.mcpExecs() {
			if slices.Contains(e, "--call") {
				t.Fatalf("request sent after the Kill began: %q", e)
			}
		}
	})
	t.Run("during the request", func(t *testing.T) {
		f, b := newMCPKube(t)
		killed := make(chan error, 1)
		f.execFn = func(pod string, argv []string) (string, string, int) {
			if !slices.Contains(argv, "--call") {
				return "", "", 0
			}
			go func() { killed <- b.Kill(context.Background(), "t1") }()
			for end := time.Now().Add(15 * time.Second); f.obj("pods", pod) != nil && time.Now().Before(end); {
				time.Sleep(20 * time.Millisecond)
			}
			return kubeTestMCPTools, "", 0 // the answer of a request that ran on
		}
		out, err := mcpList(b, "t1")
		if !errors.Is(err, ErrNotFound) || !out.Reset || len(out.Tools) != 0 {
			t.Fatalf("request under way when the Kill began: %+v, %v", out, err)
		}
		if err := <-killed; err != nil {
			t.Fatal(err)
		}
		if got := f.podNames("artex-m-"); len(got) != 0 {
			t.Fatalf("MCP pods after Kill: %v", got)
		}
	})
}

// While capture is on, an MCP call sets up the chained proxy itself, its pod
// trusts the capture CA, and neither the CA nor the token reaches the bridge.
func TestKubeMCPCapture(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) {
		c.CaptureUpstream, c.CapturePodLabels = "rel-artex-panel:8788", map[string]string{"app": "panel"}
		c.MCPProfiles = map[string]MCPProfile{"fixture": kubeTestMCPProfile,
			"browser": {Image: "artex-mcp:test", Command: "/usr/local/bin/playwright-mcp", MemoryMiB: 256}}
	})
	f.setExec(mcpBridgeExec(kubeTestMCPTools, 0))
	ca, _ := testCert(t, true)
	call := func(server string, capture *ExecCapture) string {
		t.Helper()
		out, err := b.MCP(context.Background(), "t1", MCPRequest{Server: server, Method: "list", TimeoutMS: 30000, Capture: capture})
		if err != nil || out.Error != "" {
			t.Fatalf("%s: %+v, %v", server, out, err)
		}
		for _, n := range f.podNames("artex-m-") {
			if dig(f.obj("pods", n), "metadata", "annotations", labelMCPName) == server {
				return n
			}
		}
		t.Fatalf("no pod of %s", server)
		return ""
	}
	check := func(pod string, captured bool, pin string) {
		t.Helper()
		c := dig(f.obj("pods", pod), "spec", "containers", 0)
		env, mounts := envOf(c), dig(c, "volumeMounts").([]any)
		for _, k := range captureEnvNames {
			if want := map[bool]string{true: "/etc/artex-capture/ca.pem"}[captured]; env[k] != want {
				t.Errorf("%s: %s = %q, want %q", pod, k, env[k], want)
			}
		}
		if env["PLAYWRIGHT_MCP_CONFIG"] != pin {
			t.Errorf("%s: PLAYWRIGHT_MCP_CONFIG = %q, want %q", pod, env["PLAYWRIGHT_MCP_CONFIG"], pin)
		}
		last := mounts[len(mounts)-1]
		if captured != (len(mounts) == 4) || captured && (dig(last, "subPath") != "egress-audit/_capture-ca/t1" || dig(last, "mountPath") != "/etc/artex-capture" || dig(last, "readOnly") != true) {
			t.Errorf("%s: mounts = %v", pod, mounts)
		}
	}
	upstream := func() string {
		return kubePodEnvMap(f.pod("artex-p-" + kubeTaskHash("t1")))[EnvCaptureUpstream]
	}

	on := &ExecCapture{CACertPEM: ca, Token: "tok-secret"}
	first := call("fixture", on)
	check(first, true, "")
	if upstream() != "rel-artex-panel:8788" {
		t.Errorf("the first MCP call did not chain the proxy: %q", upstream())
	}
	browser := call("browser", on)
	check(browser, true, "/etc/artex-capture/playwright-mcp.json")
	spki, err := captureCASPki([]byte(ca))
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(filepath.Join(b.localCaptureDir("t1"), "playwright-mcp.json")); err != nil || !strings.Contains(string(raw), "spki-list="+spki) {
		t.Errorf("Playwright config = %s, %v", raw, err)
	}
	for _, argv := range f.mcpExecs() {
		i := slices.Index(argv, "--call")
		if i < 0 {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(strings.Join(argv[i+1:], ""))
		if err != nil || strings.Contains(string(raw), "apture") || strings.Contains(string(raw), "tok-secret") {
			t.Errorf("the bridge got the capture state: %s, %v", raw, err)
		}
	}

	// An exec with the same capture state replaces nothing; a new token
	// replaces the proxy behind its Service and keeps the session.
	worker, proxy := f.podNames("artex-w-"), f.podNames("artex-p-")
	req := execReq("true")
	req.Capture = on
	if _, err := b.Exec(context.Background(), "t1", req); err != nil || !slices.Equal(worker, f.podNames("artex-w-")) || !slices.Equal(proxy, f.podNames("artex-p-")) {
		t.Fatalf("exec after an MCP call replaced the pods: %v", err)
	}
	if got := call("fixture", &ExecCapture{CACertPEM: ca, Token: "tok-2"}); got != first || slices.Equal(proxy, f.podNames("artex-p-")) {
		t.Errorf("new token: session %s -> %s, proxy %v", first, got, f.podNames("artex-p-"))
	}
	// A new CA, and capture turned off, each start a new session.
	ca2, _ := testCert(t, true)
	second := call("fixture", &ExecCapture{CACertPEM: ca2, Token: "tok-2"})
	check(second, true, "")
	off := call("fixture", nil)
	check(off, false, "")
	if second == first || off == second || upstream() != "" {
		t.Errorf("sessions %s, %s, %s, upstream %q", first, second, off, upstream())
	}
	if on := call("fixture", on); on == off {
		t.Error("capture turned on kept a pod without the CA")
	}
}

// Capture without a recording proxy in the cluster changes nothing.
func TestKubeMCPCaptureWithoutUpstream(t *testing.T) {
	f, b := newMCPKube(t)
	ca, _ := testCert(t, true)
	if _, err := b.MCP(context.Background(), "t1", MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 30000, Capture: &ExecCapture{CACertPEM: ca, Token: "tok"}}); err != nil {
		t.Fatal(err)
	}
	c := dig(f.obj("pods", f.podNames("artex-m-")[0]), "spec", "containers", 0)
	if len(envOf(c)) != 12 || len(dig(c, "volumeMounts").([]any)) != 3 {
		t.Errorf("MCP container = %v", c)
	}
	if _, err := os.Stat(b.localCaptureDir("t1")); err == nil {
		t.Error("capture directory created")
	}
}

// The idle cleanup of a worker that was replaced meanwhile ends no MCP call;
// the current generation's ends it and removes the MCP pods with the task.
func TestKubeMCPIdleDelete(t *testing.T) {
	f, b := newMCPKube(t)
	entered, release := make(chan struct{}), make(chan struct{})
	f.setExec(func(_ string, argv []string) (string, string, int) {
		if slices.Contains(argv, "--call") {
			entered <- struct{}{}
			<-release
			return kubeTestMCPTools, "", 0
		}
		return "", "", 0
	})
	done := make(chan error)
	call := func() { _, err := mcpList(b, "t1"); done <- err }
	go call()
	<-entered
	if err := b.deleteTask(context.Background(), "t1", "worker-old"); !errors.Is(err, ErrNotFound) {
		t.Errorf("stale idle delete: %v", err)
	}
	release <- struct{}{}
	if err := <-done; err != nil {
		t.Fatalf("a stale idle delete ended the call: %v", err)
	}
	go call()
	<-entered
	defer close(release)
	_, generations, _ := b.taskInventory()
	if err := b.deleteTask(context.Background(), "t1", generations["t1"]); err != nil || len(f.podNames("artex-")) != 0 {
		t.Fatalf("idle delete: %v, pods %v", err, f.podNames("artex-"))
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("call under way at the idle delete: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("the idle delete left the call running")
	}
}

// A delete interrupted before its last object, the MCP policy, is finished
// after a runner restart: Recover lists the task.
func TestKubeMCPRecoverTracksAResidualPolicy(t *testing.T) {
	f, b := newMCPKube(t)
	if _, err := mcpList(b, "t1"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	clear(f.objs["pods"])
	clear(f.objs["services"])
	for n := range f.objs["networkpolicies"] {
		if !strings.HasPrefix(n, "artex-m-") {
			delete(f.objs["networkpolicies"], n)
		}
	}
	f.mu.Unlock()
	b.setTask("t1", nil)
	if n, err := b.Recover(context.Background()); err != nil || n != 1 || !slices.Equal(b.TaskIDs(), []string{"t1"}) {
		t.Fatalf("Recover = %d, %v, tasks %v", n, err, b.TaskIDs())
	}
	if err := b.Delete(context.Background(), "t1"); err != nil || f.obj("networkpolicies", "artex-m-"+kubeTaskHash("t1")) != nil {
		t.Fatalf("Delete: %v", err)
	}
}
