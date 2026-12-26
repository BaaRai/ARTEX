package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

var kubeTestMCPProfile = MCPProfile{Image: "artex-mcp:test", Command: "/usr/bin/python3", Args: []string{"/workspace/fixture.py"},
	Env: map[string]string{"FIXTURE_MODE": "a&b"}, MemoryMiB: 1024}

const kubeTestMCPTools = `{"tools":[{"name":"mcp__fixture__step","description":"step","schema":{"type":"object"}}]}`

// newMCPKube is a backend with the fixture profile and a bridge that lists it.
func newMCPKube(t *testing.T, mod ...func(*KubeConfig)) (*fakeKubeAPI, *KubernetesBackend) {
	t.Helper()
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv, append([]func(*KubeConfig){func(c *KubeConfig) {
		c.MCPProfiles = map[string]MCPProfile{"fixture": kubeTestMCPProfile}
	}}, mod...)...)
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

// mcpCalls are the requests the bridge got on stdin, in order.
func (f *fakeKubeAPI) mcpCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for i, argv := range f.execs {
		if slices.Contains(argv, "--call") {
			out = append(out, f.execStdins[i])
		}
	}
	return out
}

// mcpRan reports whether an MCP container ran a command with the argument.
func (f *fakeKubeAPI) mcpRan(arg string) bool {
	return slices.ContainsFunc(f.mcpExecs(), func(argv []string) bool { return slices.Contains(argv, arg) })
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

// startMCP starts the fixture's session in t1, or uses it.
func startMCP(t *testing.T, b *KubernetesBackend) {
	t.Helper()
	if _, err := mcpList(b, "t1"); err != nil {
		t.Fatal(err)
	}
}

// writeMCPProfiles writes an ARTEX_MCP_PROFILES_FILE.
func writeMCPProfiles(t *testing.T, raw string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "mcp-profiles.json")
	if err := os.WriteFile(file, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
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
		"shareProcessNamespace", "dnsPolicy", "dnsConfig", "serviceAccountName", "runtimeClassName", "affinity", "terminationGracePeriodSeconds"} {
		if !reflect.DeepEqual(dig(mp, "spec", k), dig(w, "spec", k)) {
			t.Errorf("MCP pod spec.%s = %v, the worker's is %v", k, dig(mp, "spec", k), dig(w, "spec", k))
		}
	}
	if dig(mp, "spec", "restartPolicy") != "Never" {
		t.Errorf("MCP pod restartPolicy = %v", dig(mp, "spec", "restartPolicy"))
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

	// Its policy, and the proxy's.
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
		!slices.Equal(execs[3], []string{"/usr/local/bin/artex-exec-wrap", "40000", "--", "/usr/local/bin/artex-mcp-bridge", "--call"}) {
		t.Fatalf("MCP execs = %q", execs)
	}
	var sent MCPRequest
	if err := json.Unmarshal([]byte(f.mcpCalls()[0]), &sent); err != nil || !reflect.DeepEqual(sent, MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 30000}) {
		t.Errorf("call = %+v, %v", sent, err)
	}

	// The next call reuses the session: no pod, no probe.
	startMCP(t, b)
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
	big := json.RawMessage(`"` + strings.Repeat("x", MCPMaxBytes) + `"`)
	out, err := b.MCP(ctx, "t1", MCPRequest{Server: "fixture", Method: "call", Name: "mcp__fixture__step", Input: big, TimeoutMS: 30000})
	if err != nil || !strings.Contains(out.Error, "exceeds 900 KiB") || out.Reset {
		t.Fatalf("oversized call = %+v, %v", out, err)
	}
	if n := f.count("pods") + f.count("networkpolicies"); n != 0 {
		t.Fatalf("refused calls created %d objects: %v", n, f.opsSnapshot())
	}
	// The largest call that fits is sent whole.
	fits := json.RawMessage(`"` + strings.Repeat("x", MCPMaxBytes-200) + `"`)
	if out, err := b.MCP(ctx, "t1", MCPRequest{Server: "fixture", Method: "call", Name: "mcp__fixture__step", Input: fits, TimeoutMS: 30000}); err != nil || out.Error != "" {
		t.Fatalf("largest call = %+v, %v", out, err)
	}
	if calls := f.mcpCalls(); len(calls) != 1 || !strings.Contains(calls[0], string(fits)) {
		t.Fatalf("largest call not sent whole: %d calls", len(calls))
	}
}

// API server audit logs can record request URLs: a call's tool name and input
// reach the bridge on stdin only, and no error quotes them.
func TestKubeMCPCallNeverInURL(t *testing.T) {
	const name, input = "mcp__fixture__marker_of_the_tool_name", "marker-of-the-tool-input"
	leaks := func(s string) bool {
		for _, m := range []string{name, input} {
			if strings.Contains(s, m) {
				return true
			}
			// Its base64 at each alignment, without the characters its neighbours change.
			for off := range 3 {
				enc := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("x", off) + m))
				if strings.Contains(s, enc[4:len(enc)-4]) {
					return true
				}
			}
		}
		return false
	}
	for _, proto := range []string{"v5.channel.k8s.io", "v4.channel.k8s.io"} {
		f, b := newMCPKube(t)
		f.subprotocols = []string{proto}
		req := MCPRequest{Server: "fixture", Method: "call", Name: name, Input: json.RawMessage(`{"k":"` + input + `"}`), TimeoutMS: 30000}
		if out, err := b.MCP(context.Background(), "t1", req); err != nil || out.Error != "" {
			t.Fatalf("%s: %+v, %v", proto, out, err)
		}
		calls := f.mcpCalls()
		var sent MCPRequest
		if len(calls) != 1 || strings.Count(calls[0], "\n") != 1 || json.Unmarshal([]byte(calls[0]), &sent) != nil || !reflect.DeepEqual(sent, req) {
			t.Fatalf("%s: the bridge got %q", proto, calls)
		}
		if !leaks(calls[0]) || !leaks(base64.RawURLEncoding.EncodeToString([]byte(calls[0]))) {
			t.Fatal("the check finds no marker in the call itself")
		}
		// A failed exec.
		f.setExec(mcpBridgeExec("", -1))
		out, err := b.MCP(context.Background(), "t1", req)
		if err == nil || leaks(err.Error()+out.Error) {
			t.Errorf("%s: failed exec: %+v, %v", proto, out, err)
		}
		f.mu.Lock()
		for _, u := range f.urls {
			if raw, err := url.QueryUnescape(u); err != nil || leaks(raw) {
				t.Errorf("%s: request URL carries the call: %s, %v", proto, u, err)
			}
		}
		f.mu.Unlock()
	}
}

// The API server reads one frame per message and drops the rest of a fragmented
// one: every message must be a single frame.
func TestKubeExecStdinUnfragmented(t *testing.T) {
	var got []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := websocket.Upgrader{Subprotocols: []string{"v5.channel.k8s.io"}}
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		in := bufio.NewReader(conn.NetConn())
		for {
			var head [2]byte
			if _, err := io.ReadFull(in, head[:]); err != nil {
				t.Errorf("read a frame: %v", err)
				return
			}
			if head[0] != 0x82 {
				t.Errorf("frame starts with %#x, want a final binary frame", head[0])
				return
			}
			n := uint64(head[1] & 0x7f)
			if ext := map[uint64]int{126: 2, 127: 8}[n]; ext > 0 {
				var size [8]byte
				if _, err := io.ReadFull(in, size[8-ext:]); err != nil {
					t.Error(err)
					return
				}
				n = binary.BigEndian.Uint64(size[:])
			}
			msg := make([]byte, 4+n) // the mask first
			if _, err := io.ReadFull(in, msg); err != nil {
				t.Error(err)
				return
			}
			for i := range msg[4:] {
				msg[4+i] ^= msg[i%4]
			}
			if msg = msg[4:]; msg[0] == 255 {
				break
			}
			got = append(got, msg[1:]...)
		}
		_ = conn.WriteMessage(websocket.BinaryMessage, append([]byte{3}, `{"status":"Success"}`...))
	}))
	defer srv.Close()
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := newKubeClient(srv.URL, token, "", "ns", true)
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat([]byte("0123456789a"), 10000)
	if _, _, _, code, err := c.containerExec(t.Context(), "pod", kubeMCPName, []string{"x"}, want, 4096); err != nil || code != 0 {
		t.Fatalf("exec = %d, %v", code, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%d of %d bytes arrived", len(got), len(want))
	}
}

// A server that does not take the stdin of an exec does not hold up its end.
func TestKubeExecStdinNotRead(t *testing.T) {
	f, b := newMCPKube(t)
	startMCP(t, b)
	release := make(chan struct{})
	defer close(release)
	f.mu.Lock()
	f.ignoreStdin = true
	f.mu.Unlock()
	f.setExec(func(string, []string) (string, string, int) { <-release; return "", "", 0 })
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, _, _, err := b.containerExec(ctx, f.podNames("artex-m-")[0], kubeMCPName, []string{"x"}, make([]byte, 64<<20), 4096)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 10*time.Second {
		t.Fatalf("exec ended after %s: %v", time.Since(start), err)
	}
}

func TestKubeMCPReplacesPodOnProfileOrProxyChange(t *testing.T) {
	f, b := newMCPKube(t)
	startMCP(t, b)
	first := f.podNames("artex-m-")
	changed := kubeTestMCPProfile
	changed.MemoryMiB = 2048
	b.cfg.MCPProfiles["fixture"] = changed
	startMCP(t, b)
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
	startMCP(t, b)
	third := f.podNames("artex-m-")
	if len(third) != 1 || third[0] == second[0] || envOf(dig(f.obj("pods", third[0]), "spec", "containers", 0))["HTTP_PROXY"] != "http://[fd00:10:43::a]:3128" {
		t.Fatalf("after a proxy change: %v -> %v", second, third)
	}
}

func TestKubeMCPFailedCallsResetOnlyTheSession(t *testing.T) {
	f, b := newMCPKube(t)
	h := kubeTaskHash("t1")
	startMCP(t, b)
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
		startMCP(t, b)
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
	startMCP(t, b)
	// ensure is a call that started now, continued later.
	ensure := func() func() error {
		b.mu.Lock()
		defer b.mu.Unlock()
		mt, s := b.mcps["t1"], b.mcps["t1"].sessions["fixture"]
		return func() error {
			_, err := b.ensureMCP(ctx, "t1", func() bool { return b.mcpCurrent("t1", mt) }, "fixture", s, kubeTestMCPProfile)
			return err
		}
	}
	stale := ensure()
	if err := b.Kill(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	if got := f.podNames("artex-m-"); len(got) != 0 || len(f.podNames("artex-w-")) != 1 || !slices.Contains(f.lastExec(), "--kill-uid") {
		t.Fatalf("Kill: MCP pods %v, ops %v", got, f.opsSnapshot())
	}
	// A call that started before Kill starts no pod after it.
	if err := stale(); !errors.Is(err, ErrNotFound) || len(f.podNames("artex-m-")) != 0 {
		t.Fatalf("stale call after Kill: %v, pods %v", err, f.podNames("artex-m-"))
	}
	// A new call starts a new session.
	if _, err := mcpList(b, "t1"); err != nil || len(f.podNames("artex-m-")) != 1 {
		t.Fatalf("after Kill: %v", err)
	}
	// A Delete that fails half-way stops the calls that started before it too.
	stale = ensure()
	f.mu.Lock()
	f.failDelete["artex-p-"+h] = true
	f.mu.Unlock()
	if err := b.Delete(ctx, "t1"); err == nil {
		t.Fatal("Delete succeeded without deleting the proxy Service")
	}
	if err := stale(); !errors.Is(err, ErrNotFound) || len(f.podNames("artex-m-")) != 0 {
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
	if err := stale(); !errors.Is(err, ErrNotFound) || f.count("pods") != 0 {
		t.Fatalf("stale call after Delete: %v", err)
	}
}

// While a worker command runs beside three MCP pods that stop slowly or not at
// all, Kill ends the command within the panel's deadline and keeps the worker.
func TestKubeMCPKillDoesNotWaitToKillTheWorker(t *testing.T) {
	for _, c := range []string{"slow", "stuck", "stuck without a worker"} {
		t.Run(c, func(t *testing.T) {
			f, b := newMCPKube(t)
			for _, name := range []string{"fixture", "two", "three"} {
				b.cfg.MCPProfiles[name] = kubeTestMCPProfile
				if _, err := b.MCP(context.Background(), "t1", MCPRequest{Server: name, Method: "list", TimeoutMS: 30000}); err != nil {
					t.Fatal(err)
				}
			}
			worker, stuck := f.podNames("artex-w-"), c != "slow"
			f.mu.Lock()
			f.podLinger = 3 // about a second for each pod
			for n := range f.objs["pods"] {
				f.failDelete[n] = stuck && strings.HasPrefix(n, "artex-m-")
			}
			f.mu.Unlock()
			if c == "stuck without a worker" {
				b.tasks["t1"].workerPod = ""
			}
			var beside atomic.Int32 // MCP pods still there at the worker's kill
			f.setExec(func(_ string, argv []string) (string, string, int) {
				if slices.Contains(argv, "--kill-uid") {
					beside.Store(int32(len(f.podNames("artex-m-"))))
				}
				return "", "", 0
			})
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			err := b.Kill(ctx, "t1")
			if (err != nil) != stuck || errors.Is(err, ErrNotFound) || ctx.Err() != nil {
				t.Errorf("Kill: %v, deadline %v", err, ctx.Err())
			}
			if n := beside.Load(); (n == 3) != (c != "stuck without a worker") || !slices.Equal(f.podNames("artex-w-"), worker) {
				t.Errorf("kill-uid ran beside %d MCP pods, worker %v -> %v", n, worker, f.podNames("artex-w-"))
			}
			if left := len(f.podNames("artex-m-")); left != map[bool]int{true: 3}[stuck] {
				t.Errorf("%d MCP pods left", left)
			}
		})
	}
}

// A Kill also cancels the task setup of an MCP call.
func TestKubeMCPKillCancelsTheSetupOfACall(t *testing.T) {
	f, b := newMCPKube(t, func(cfg *KubeConfig) { cfg.PodReadyTimeout = 20 * time.Second })
	f.podMode["artex-w-"+kubeTaskHash("t1")] = "pending"
	done := make(chan error, 1)
	go func() { _, err := mcpList(b, "t1"); done <- err }()
	for len(f.podNames("artex-w-")) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	if err := b.Kill(context.Background(), "t1"); !errors.Is(err, ErrNotFound) || time.Since(start) > 3*time.Second {
		t.Fatalf("Kill: %v after %s", err, time.Since(start))
	}
	if err := <-done; !errors.Is(err, ErrNotFound) || f.count("pods") != 0 {
		t.Fatalf("the MCP call after Kill: %v, pods %v", err, f.podNames(""))
	}
}

// A failed session is over even when its pod cannot be deleted; one whose pod
// ended between two calls is reported as reset, once.
func TestKubeMCPNeverReusesAFailedSession(t *testing.T) {
	f, b := newMCPKube(t)
	ctx := context.Background()
	call := func() (MCPResponse, error) {
		return b.MCP(ctx, "t1", MCPRequest{Server: "fixture", Method: "call", Name: "mcp__fixture__step", TimeoutMS: 30000})
	}
	for _, exit := range []int{1, -1} { // the bridge failed, the stream broke
		if _, err := call(); err != nil {
			t.Fatal(err)
		}
		pod := f.podNames("artex-m-")[0]
		f.failDelete[pod] = true
		f.setExec(mcpBridgeExec("", exit))
		if out, err := call(); !out.Reset || (err != nil) != (exit < 0) {
			t.Fatalf("exit %d: %+v, %v", exit, out, err)
		}
		f.setExec(mcpBridgeExec(kubeTestMCPTools, 0))
		before := len(f.mcpExecs())
		if out, err := call(); err == nil || len(f.mcpExecs()) != before {
			t.Fatalf("exit %d: the next call went to the old pod: %+v, %v", exit, out, err)
		}
		delete(f.failDelete, pod)
		if out, err := call(); err != nil || out.Reset || slices.Contains(f.podNames("artex-m-"), pod) {
			t.Fatalf("exit %d: no new session: %+v, %v", exit, out, err)
		}
	}
	first := f.podNames("artex-m-")
	f.setPodPhase(first[0], "Failed", false)
	if out, err := mcpList(b, "t1"); err != nil || len(out.Tools) != 1 { // lists, but the state is lost
		t.Fatalf("list after the pod ended: %+v, %v", out, err)
	}
	second := f.podNames("artex-m-")
	if out, err := call(); err != nil || !out.Reset || !strings.Contains(out.Error, "session was reset") {
		t.Fatalf("call after the pod ended: %+v, %v", out, err)
	}
	if out, err := call(); err != nil || out.Reset || len(second) != 1 || second[0] == first[0] || !slices.Equal(second, f.podNames("artex-m-")) {
		t.Fatalf("new session: %+v, %v, pods %v -> %v -> %v", out, err, first, second, f.podNames("artex-m-"))
	}
}

func TestKubeMCPProbeFailuresNeverStartTheServer(t *testing.T) {
	deny := func(answer string) func(*fakeKubeAPI) {
		return func(f *fakeKubeAPI) {
			f.denyFn = func(pod string, _ []string) (string, string, int) {
				if strings.HasPrefix(pod, "artex-m-") {
					return answer, "", 0
				}
				return kubeProbeBlocked + "\n", "", 0
			}
		}
	}
	for _, c := range []struct {
		name string
		mod  func(*fakeKubeAPI)
		want string
	}{
		{"direct egress open", deny("artex-probe:open\n"), "not in effect"},
		{"probe error", deny("artex-probe:error\n"), "network probe MCP server egress deny failed"},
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
			if f.mcpRan("touch") || f.mcpRan("--call") {
				t.Fatalf("server started or called after a failed probe: %q", f.mcpExecs())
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
	startMCP(t, b)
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
	startMCP(t, b)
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
	for range 4 {
		wg.Go(func() {
			if _, err := mcpList(b, "t1"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	created := strings.Count(strings.Join(f.opsSnapshot(), " "), "create pods/artex-m-")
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
	raw, _ := json.Marshal(map[string]MCPProfile{"fixture": kubeTestMCPProfile})
	t.Setenv("ARTEX_MCP_PROFILES_FILE", writeMCPProfiles(t, string(raw)))
	cfg, err := KubeConfigFromEnv()
	if err != nil || !reflect.DeepEqual(cfg.MCPProfiles, map[string]MCPProfile{"fixture": kubeTestMCPProfile}) {
		t.Fatalf("profiles = %+v, %v", cfg.MCPProfiles, err)
	}
	t.Setenv("ARTEX_MCP_PROFILES_FILE", writeMCPProfiles(t, `{"fixture":{"image":"x","command":"python3","memory_mib":1024}}`))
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
			f, b := newMCPKube(t, func(cfg *KubeConfig) { cfg.PodReadyTimeout = 20 * time.Second })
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
						// A start that held the task lock across its probes
						// would keep the exec and the Kill waiting.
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
			if f.mcpRan("touch") || f.mcpRan("--call") {
				t.Fatalf("an MCP pod was released after Kill: %q", f.mcpExecs())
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
	startMCP(t, b)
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

// The bridge is released only while no Kill or Delete came, also when the start
// has not seen the cancellation yet.
func TestKubeMCPReleasesOnlyACurrentCall(t *testing.T) {
	f, b := newMCPKube(t)
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	f.denyFn = func(pod string, _ []string) (string, string, int) {
		if strings.HasPrefix(pod, "artex-m-") {
			b.mu.Lock()
			delete(b.mcps, "t1") // stopMCPs, before its cancellation arrives
			b.mu.Unlock()
		}
		return kubeProbeBlocked + "\n", "", 0
	}
	if _, err := mcpList(b, "t1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("call that is no longer current: %v", err)
	}
	if f.mcpRan("touch") || f.mcpRan("--call") {
		t.Fatalf("released or called: %q", f.mcpExecs())
	}
	if err := b.Kill(context.Background(), "t1"); err != nil || len(f.podNames("artex-m-")) != 0 {
		t.Fatalf("Kill: %v, MCP pods left: %v", err, f.podNames("artex-m-"))
	}
}

// Once a Kill has begun, a call sends no request, and a request under way is
// cancelled.
func TestKubeMCPNoRequestOnceKillBegan(t *testing.T) {
	t.Run("before the request", func(t *testing.T) {
		f, b := newMCPKube(t)
		f.execFn = func(_ string, argv []string) (string, string, int) {
			if slices.Contains(argv, "touch") {
				// The Kill's cancellation comes too late for the release.
				b.mu.Lock()
				delete(b.mcps, "t1")
				b.mu.Unlock()
			}
			return kubeTestMCPTools, "", 0
		}
		if _, err := mcpList(b, "t1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("call after the Kill began: %v", err)
		}
		if f.mcpRan("--call") {
			t.Fatalf("request sent after the Kill began: %q", f.mcpExecs())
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
	f, b := newMCPKube(t, func(c *KubeConfig) {
		c.CaptureUpstream, c.CapturePodLabels = "rel-artex-panel:8788", map[string]string{"app": "panel"}
		c.MCPProfiles["browser"] = MCPProfile{Image: "artex-mcp:test", Command: "/usr/local/bin/playwright-mcp", MemoryMiB: 256}
	})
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
	for _, raw := range f.mcpCalls() {
		if raw == "" || strings.Contains(raw, "apture") || strings.Contains(raw, "tok-secret") {
			t.Errorf("the bridge got the capture state: %q", raw)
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
	startMCP(t, b)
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
