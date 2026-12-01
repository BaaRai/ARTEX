package sandbox

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestKubeSandboxE2E drives a real artex-runner deployed by the Helm chart with
// backend=kubernetes, through its HTTP API, and inspects the cluster with kubectl.
// scripts/k3d-e2e.sh sets everything up. Enable with:
//
//	ARTEX_SANDBOX_KUBE_E2E=1
//	ARTEX_RUNNER_TOKEN=...                   (the release's ARTEX_RUNNER_TOKEN)
//	ARTEX_E2E_NAMESPACE=artex
//	ARTEX_E2E_KUBECONTEXT=k3d-artex          (optional)
//	ARTEX_E2E_INTERNET=1                     (optional: test allowed egress to example.com)
//
// The scaling subtests read the idle timeout and the capacity cap from the
// runner's own status. Scale-to-zero needs an idle timeout of at most two
// minutes and the capacity tests a cap of at most three, as k3d-e2e.sh installs
// (sandbox.scaling.idleTimeout=30s, maxActive=2); otherwise they skip.
func TestKubeSandboxE2E(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_KUBE_E2E") != "1" {
		t.Skip("set ARTEX_SANDBOX_KUBE_E2E=1 (see scripts/k3d-e2e.sh)")
	}
	ns := envDefault("ARTEX_E2E_NAMESPACE", "artex")
	kctx := os.Getenv("ARTEX_E2E_KUBECONTEXT")
	kubectl := func(args ...string) (string, error) {
		full := []string{"-n", ns}
		if kctx != "" {
			full = append(full, "--context", kctx)
		}
		out, err := exec.Command("kubectl", append(full, args...)...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	// The test owns its port-forward: a forward to a Service is pinned to one pod
	// and dies when that pod does, which the runner-restart case causes.
	// kubectl picks a free local port and prints it: a fixed port could already
	// be a forward to another cluster's runner, which the test would then drive.
	var pf *exec.Cmd
	var c *Client
	startPF := func() {
		args := []string{"-n", ns, "port-forward", "--address", "127.0.0.1", "svc/" + envDefault("ARTEX_E2E_RUNNER_SVC", "artex-runner"), ":8789"}
		if kctx != "" {
			args = append([]string{"--context", kctx}, args...)
		}
		pf = exec.Command("kubectl", args...)
		out, err := pf.StdoutPipe()
		if err != nil {
			t.Fatalf("port-forward: %v", err)
		}
		if err := pf.Start(); err != nil {
			t.Fatalf("port-forward: %v", err)
		}
		port := make(chan string, 1)
		go func() {
			sc := bufio.NewScanner(out)
			re := regexp.MustCompile(`^Forwarding from 127\.0\.0\.1:(\d+) -> `)
			for sc.Scan() {
				if m := re.FindStringSubmatch(sc.Text()); m != nil {
					select {
					case port <- m[1]:
					default:
					}
				}
			}
		}()
		select {
		case p := <-port:
			c = NewClient("http://127.0.0.1:"+p, os.Getenv(EnvRunnerToken))
		case <-time.After(15 * time.Second):
			t.Fatal("port-forward did not come up")
		}
	}
	stopPF := func() {
		if pf != nil && pf.Process != nil {
			_ = pf.Process.Kill()
			_ = pf.Wait()
		}
	}
	startPF()
	t.Cleanup(stopPF)

	ctx := context.Background()

	health, err := c.Health(ctx)
	if err != nil || !health.OK {
		t.Fatalf("runner health = %+v, %v", health, err)
	}

	// A unique task per run; IDs with uppercase and '_' exercise the name hashing.
	taskID := fmt.Sprintf("E2E_task.%d", time.Now().UnixNano())
	h := kubeTaskHash(taskID)
	t.Cleanup(func() { _, _ = c.Delete(context.Background(), taskID) })

	run := func(t *testing.T, req ExecRequest) ExecResponse {
		t.Helper()
		if req.TimeoutMS == 0 {
			req.TimeoutMS = 60000
		}
		res, err := c.Exec(ctx, taskID, req)
		if err != nil {
			t.Fatalf("exec %v: %v", req.Argv, err)
		}
		return res
	}
	sh := func(t *testing.T, script string) ExecResponse {
		t.Helper()
		return run(t, ExecRequest{Argv: []string{"bash", "-c", script}})
	}

	t.Run("identity and hardening", func(t *testing.T) {
		res := sh(t, `id -u; id -g; cat /proc/self/status | grep -E '^(NoNewPrivs|CapEff)'`)
		if res.ExitCode != 0 {
			t.Fatalf("%+v", res)
		}
		lines := strings.Fields(res.Stdout)
		if lines[0] != "10001" || lines[1] != "10001" {
			t.Fatalf("uid/gid = %v", lines[:2])
		}
		if !regexpMatch(`NoNewPrivs:\s+1`, res.Stdout) {
			t.Errorf("no_new_privs not set: %q", res.Stdout)
		}
		if !regexpMatch(`CapEff:\s+0000000000000000`, res.Stdout) {
			t.Errorf("effective capabilities not empty: %q", res.Stdout)
		}
		if r := sh(t, `touch /etc/x 2>&1; echo rc=$?`); !strings.Contains(r.Stdout, "rc=1") {
			t.Errorf("root filesystem writable: %q", r.Stdout)
		}
		if r := sh(t, `ls /var/run/secrets/kubernetes.io/serviceaccount 2>&1; echo rc=$?`); strings.Contains(r.Stdout, "token") {
			t.Errorf("service account token mounted: %q", r.Stdout)
		}
		if r := sh(t, `env`); strings.Contains(r.Stdout, "KUBERNETES_") || strings.Contains(r.Stdout, "ARTEX_") || strings.Contains(r.Stdout, "ANTHROPIC") {
			t.Errorf("worker env leaks cluster or server values: %q", r.Stdout)
		}
	})

	t.Run("workspace persists and workdir and env apply", func(t *testing.T) {
		if r := sh(t, `mkdir -p sub && echo persisted > sub/f.txt`); r.ExitCode != 0 {
			t.Fatalf("%+v", r)
		}
		r := run(t, ExecRequest{Argv: []string{"bash", "-c", `pwd; cat f.txt; printf '%s' "$WEIRD"`}, Workdir: "/workspace/sub",
			Env: map[string]string{"WEIRD": `a b;$(id) "q"`}})
		if r.ExitCode != 0 || r.Stdout != "/workspace/sub\npersisted\na b;$(id) \"q\"" {
			t.Fatalf("%+v", r)
		}
	})

	t.Run("exit codes, timeout, truncation", func(t *testing.T) {
		if r := sh(t, `exit 7`); r.ExitCode != 7 || r.TimedOut {
			t.Fatalf("%+v", r)
		}
		r := run(t, ExecRequest{Argv: []string{"sleep", "60"}, TimeoutMS: 1500})
		if r.ExitCode != 124 || !r.TimedOut || r.DurationMS > 15000 {
			t.Fatalf("timeout: %+v", r)
		}
		r = sh(t, `head -c 3000000 /dev/zero | tr '\0' A`)
		if len(r.Stdout) != MaxOutputBytes || !r.Truncated {
			t.Fatalf("truncation: len=%d truncated=%v", len(r.Stdout), r.Truncated)
		}
	})

	t.Run("cluster objects", func(t *testing.T) {
		out, err := kubectl("get", "pods,svc,networkpolicy", "-l", LabelTaskHash+"="+h, "-o", "name")
		if err != nil {
			t.Fatal(out)
		}
		for _, want := range []string{"pod/artex-w-" + h, "pod/artex-p-" + h, "service/artex-p-" + h,
			"networkpolicy.networking.k8s.io/artex-w-" + h, "networkpolicy.networking.k8s.io/artex-p-" + h} {
			if !strings.Contains(out, want) {
				t.Errorf("missing %s in:\n%s", want, out)
			}
		}
		out, _ = kubectl("get", "pod", "artex-w-"+h, "-o", "jsonpath={.metadata.annotations.artex\\.task}")
		if out != taskID {
			t.Errorf("task annotation = %q", out)
		}
	})

	t.Run("scaling status", func(t *testing.T) {
		res, err := c.Tasks(ctx)
		if err != nil {
			t.Fatal(err)
		}
		sc := res.Scaling
		if sc == nil || !sc.Supported {
			t.Fatalf("runner reports no scaling support: %+v", sc)
		}
		t.Logf("runner scaling: idle timeout %ds, max active %d, queue timeout %ds", sc.IdleTimeoutSeconds, sc.MaxActive, sc.QueueTimeoutSeconds)
		ts := findTask(t, res, taskID)
		if ts.ScalingState != ScaleStateActive || ts.InFlight != 0 || ts.LastActivity == "" {
			t.Fatalf("task scaling fields = %+v", ts)
		}
		if (sc.IdleTimeoutSeconds > 0) != (ts.IdleExpiresAt != "") {
			t.Errorf("idle expiry %q with idle timeout %ds", ts.IdleExpiresAt, sc.IdleTimeoutSeconds)
		}
		ev := lastScaleEvent(sc, taskID, ScaleKindUp)
		if ev == nil || ev.Reason != ScaleReasonFirstExec || ev.DurationMS <= 0 {
			t.Fatalf("first scale-up event = %+v", ev)
		}
		if sc.ColdStart.Count < 1 || sc.ColdStart.P50MS <= 0 || sc.ColdStart.P95MS < sc.ColdStart.P50MS {
			t.Fatalf("cold start stats = %+v", sc.ColdStart)
		}
		if sc.MaxActive > 0 && sc.Active > sc.MaxActive {
			t.Errorf("%d active tasks with max active %d", sc.Active, sc.MaxActive)
		}
		t.Logf("first cold start: %d ms (create to open network paths)", ev.DurationMS)
	})

	t.Run("network isolation", func(t *testing.T) {
		lookup := func(args ...string) string {
			out, err := kubectl(args...)
			if err != nil {
				return ""
			}
			return out
		}
		apiIP := lookup("get", "svc", "kubernetes", "-n", "default", "-o", "jsonpath={.spec.clusterIP}")
		panelIP := lookup("get", "svc", "-l", "app.kubernetes.io/component=panel", "-o", "jsonpath={.items[0].spec.clusterIP}")
		pgPod := lookup("get", "pod", "-l", "app.kubernetes.io/component=postgres", "-o", "jsonpath={.items[0].status.podIP}")
		dnsIP := lookup("get", "svc", "kube-dns", "-n", "kube-system", "-o", "jsonpath={.spec.clusterIP}")
		targets := map[string]string{
			"internet": "1.1.1.1:443",
			"kube-api": apiIP + ":443",
			"panel":    panelIP + ":8787",
			"postgres": pgPod + ":5432",
			"kube-dns": dnsIP + ":53",
			"metadata": "169.254.169.254:80",
		}
		for name, addr := range targets {
			if strings.HasPrefix(addr, ":") {
				t.Logf("skip %s: address unknown", name)
				continue
			}
			host, port, _ := strings.Cut(addr, ":")
			// Direct TCP connect, bypassing the proxy: must fail.
			r := sh(t, fmt.Sprintf(`timeout 6 bash -c 'exec 3<>/dev/tcp/%s/%s' 2>/dev/null && echo OPEN || echo BLOCKED`, host, port))
			if !strings.Contains(r.Stdout, "BLOCKED") {
				t.Errorf("worker reached %s (%s) directly: %q", name, addr, r.Stdout)
			}
		}
		// Through the proxy: cluster addresses are refused BY THE PROXY (403), which
		// also proves the worker reaches its proxy (a connect failure would hide it).
		if panelIP != "" {
			r := sh(t, fmt.Sprintf(`curl -s -o /dev/null -w '%%{http_code}' --max-time 10 http://%s:8787/api/health`, panelIP))
			if r.Stdout != "403" {
				t.Errorf("panel via proxy: got %q, want the proxy's 403", r.Stdout)
			}
		}
		// Out-of-scope domain: the proxy answers the CONNECT with 403.
		r := sh(t, `curl -s -o /dev/null -w '%{http_connect}' --max-time 15 https://example.org`)
		if r.Stdout != "403" {
			t.Errorf("out-of-scope CONNECT: got %q, want the proxy's 403", r.Stdout)
		}
		// SOCKS5 path refuses too.
		r = sh(t, `curl -s -o /dev/null -w '%{http_code}' --max-time 15 --socks5-hostname "${ALL_PROXY#socks5h://}" https://example.org; echo " rc=$?"`)
		if strings.HasPrefix(r.Stdout, "200") {
			t.Errorf("out-of-scope host reachable over SOCKS5: %q", r.Stdout)
		}
	})

	t.Run("in-scope egress through proxy", func(t *testing.T) {
		if os.Getenv("ARTEX_E2E_INTERNET") != "1" {
			t.Skip("set ARTEX_E2E_INTERNET=1 to test egress to example.com")
		}
		r := run(t, ExecRequest{Argv: []string{"bash", "-c", `curl -s -o /dev/null -w '%{http_code}' --max-time 20 https://example.com`},
			ScopeDomains: []string{"example.com"}})
		if r.Stdout != "200" {
			t.Fatalf("in-scope request: %+v", r)
		}
		// The proxy logs the decision to the per-task audit file on the volume.
		audit, err := kubectl("logs", "artex-p-"+h)
		if err != nil || !strings.Contains(audit, "example.com") {
			t.Errorf("proxy decision not logged: %v %q", err, audit)
		}
		// Scope change replaced the proxy; the worker kept its workspace.
		if r := sh(t, `cat sub/f.txt`); r.Stdout != "persisted\n" {
			t.Errorf("workspace lost across scope change: %+v", r)
		}
	})

	t.Run("kill stops running commands", func(t *testing.T) {
		var wg sync.WaitGroup
		var res ExecResponse
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, _ = c.Exec(ctx, taskID, ExecRequest{Argv: []string{"sleep", "300"}, TimeoutMS: 600000})
		}()
		time.Sleep(3 * time.Second)
		start := time.Now()
		if _, err := c.Kill(ctx, taskID); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Fatal("exec still running 30s after Kill")
		}
		if res.ExitCode == 0 {
			t.Errorf("killed exec exit code 0: %+v", res)
		}
		t.Logf("kill returned the exec in %s (exit %d)", time.Since(start), res.ExitCode)
		if r := sh(t, `pgrep -u 10001 sleep || echo none`); !strings.Contains(r.Stdout, "none") {
			t.Errorf("sleep survived Kill: %q", r.Stdout)
		}
	})

	t.Run("runner restart recovers tasks", func(t *testing.T) {
		before, _ := kubectl("get", "pod", "artex-w-"+h, "-o", "jsonpath={.metadata.uid}")
		if out, err := kubectl("rollout", "restart", "deploy", "-l", "app.kubernetes.io/component=runner"); err != nil {
			t.Fatal(out)
		}
		if out, err := kubectl("rollout", "status", "deploy", "-l", "app.kubernetes.io/component=runner", "--timeout=120s"); err != nil {
			t.Fatal(out)
		}
		stopPF()
		startPF()
		var r ExecResponse
		var err error
		for i := 0; i < 30; i++ {
			r, err = c.Exec(ctx, taskID, ExecRequest{Argv: []string{"cat", "sub/f.txt"}, TimeoutMS: 30000})
			if err == nil {
				break
			}
			time.Sleep(2 * time.Second)
		}
		if err != nil || r.Stdout != "persisted\n" {
			t.Fatalf("exec after runner restart: %+v %v", r, err)
		}
		after, _ := kubectl("get", "pod", "artex-w-"+h, "-o", "jsonpath={.metadata.uid}")
		if before == "" || before != after {
			t.Errorf("worker pod replaced across runner restart (%s -> %s): recovery did not adopt it", before, after)
		}
	})

	scaling := func(t *testing.T) *ScalingStatus {
		t.Helper()
		res, err := c.Tasks(ctx)
		if err != nil || res.Scaling == nil {
			t.Fatalf("runner status: %+v %v", res.Scaling, err)
		}
		return res.Scaling
	}
	taskState := func(t *testing.T, id string) string {
		t.Helper()
		res, err := c.Tasks(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, ts := range res.Tasks {
			if ts.TaskID == id {
				return ts.ScalingState
			}
		}
		return ""
	}
	podsOf := func(id string) string {
		out, _ := kubectl("get", "pods", "-l", LabelTaskHash+"="+kubeTaskHash(id), "-o", "name")
		return out
	}
	waitState := func(t *testing.T, id, want string, within time.Duration) {
		t.Helper()
		deadline := time.Now().Add(within)
		for taskState(t, id) != want {
			if time.Now().After(deadline) {
				t.Fatalf("task %s is %q, not %q after %s", id, taskState(t, id), want, within)
			}
			time.Sleep(time.Second)
		}
	}
	// The isolation a resumed task must have again before its first command.
	assertIsolated := func(t *testing.T) {
		t.Helper()
		if r := sh(t, `timeout 6 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' 2>/dev/null && echo OPEN || echo BLOCKED`); !strings.Contains(r.Stdout, "BLOCKED") {
			t.Errorf("resumed worker reaches the internet directly: %q", r.Stdout)
		}
		if r := sh(t, `curl -s -o /dev/null -w '%{http_connect}' --max-time 15 https://example.org`); r.Stdout != "403" {
			t.Errorf("resumed worker does not reach its proxy (want the proxy's 403): %q", r.Stdout)
		}
	}

	t.Run("scale to zero on idle and resume", func(t *testing.T) {
		sc := scaling(t)
		if sc.IdleTimeoutSeconds == 0 || sc.IdleTimeoutSeconds > 120 {
			t.Skipf("runner idle timeout is %ds: install with sandbox.scaling.idleTimeout <= 2m to test scale-to-zero", sc.IdleTimeoutSeconds)
		}
		idle := time.Duration(sc.IdleTimeoutSeconds) * time.Second
		if r := sh(t, `echo survives > sub/scale.txt; echo gone > /tmp/scale.txt`); r.ExitCode != 0 {
			t.Fatalf("%+v", r)
		}
		uid, _ := kubectl("get", "pod", "artex-w-"+h, "-o", "jsonpath={.metadata.uid}")
		svcIP, _ := kubectl("get", "svc", "artex-p-"+h, "-o", "jsonpath={.spec.clusterIP}")
		idleFrom := time.Now()

		// A running command holds the task up past the idle timeout.
		hold := idle + 10*time.Second
		if r := run(t, ExecRequest{Argv: []string{"sleep", fmt.Sprint(int(hold.Seconds()))}, TimeoutMS: int((hold + 30*time.Second).Milliseconds())}); r.ExitCode != 0 {
			t.Fatalf("long command: %+v", r)
		}
		if now, _ := kubectl("get", "pod", "artex-w-"+h, "-o", "jsonpath={.metadata.uid}"); now != uid {
			t.Fatalf("worker replaced while a command ran for %s (idle timeout %s, idle since %s)", hold, idle, time.Since(idleFrom))
		}

		start := time.Now()
		waitState(t, taskID, ScaleStateZero, idle+90*time.Second)
		t.Logf("scaled to zero %s after the last command (idle timeout %s)", time.Since(start).Round(time.Second), idle)
		if time.Since(start) < idle-2*time.Second {
			t.Errorf("scaled down after %s, before the idle timeout %s", time.Since(start), idle)
		}
		if out := podsOf(taskID); out != "" && !strings.Contains(out, "No resources") {
			t.Fatalf("pods left after scale-to-zero:\n%s", out)
		}
		out, _ := kubectl("get", "svc,networkpolicy", "-l", LabelTaskHash+"="+h, "-o", "name")
		for _, want := range []string{"service/artex-p-" + h, "networkpolicy.networking.k8s.io/artex-w-" + h, "networkpolicy.networking.k8s.io/artex-p-" + h} {
			if !strings.Contains(out, want) {
				t.Errorf("scale-to-zero removed %s:\n%s", want, out)
			}
		}
		if ev := lastScaleEvent(scaling(t), taskID, ScaleKindDown); ev == nil || ev.Reason != ScaleReasonIdle {
			t.Fatalf("scale-down event = %+v", ev)
		}
		if _, err := c.Kill(ctx, taskID); err != nil && !strings.Contains(err.Error(), "not found") {
			t.Errorf("kill on a scaled-to-zero task: %v", err)
		}

		// Resume: the workspace is back, in-memory files are not, isolation holds.
		start = time.Now()
		r := sh(t, `cat sub/scale.txt; cat /tmp/scale.txt 2>/dev/null || echo tmp-reset`)
		took := time.Since(start)
		if r.Stdout != "survives\ntmp-reset\n" {
			t.Fatalf("after resume: %+v", r)
		}
		if now, _ := kubectl("get", "pod", "artex-w-"+h, "-o", "jsonpath={.metadata.uid}"); now == "" || now == uid {
			t.Errorf("worker pod uid %q -> %q: not a new pod", uid, now)
		}
		if ip, _ := kubectl("get", "svc", "artex-p-"+h, "-o", "jsonpath={.spec.clusterIP}"); ip != svcIP {
			t.Errorf("proxy ClusterIP changed across scale-to-zero: %s -> %s", svcIP, ip)
		}
		ev := lastScaleEvent(scaling(t), taskID, ScaleKindUp)
		if ev == nil || ev.Reason != ScaleReasonResume || ev.DurationMS <= 0 {
			t.Fatalf("resume event = %+v", ev)
		}
		t.Logf("resume: exec returned in %s, cold start %d ms", took.Round(time.Millisecond), ev.DurationMS)
		assertIsolated(t)
	})

	t.Run("capacity cap evicts and queues", func(t *testing.T) {
		sc := scaling(t)
		if sc.MaxActive == 0 || sc.MaxActive > 3 {
			t.Skipf("runner max active is %d: install with sandbox.scaling.maxActive between 1 and 3 to test the cap", sc.MaxActive)
		}
		n := sc.MaxActive
		extra := make([]string, n+1)
		for i := range extra {
			extra[i] = fmt.Sprintf("E2E_cap%d.%d", i, time.Now().UnixNano())
			id := extra[i]
			t.Cleanup(func() { _, _ = c.Delete(context.Background(), id) })
		}
		workers := func() int {
			out, _ := kubectl("get", "pods", "-l", LabelManagedBy+"="+ManagedByRunner+","+LabelComponent+"="+ComponentWorker,
				"--field-selector=status.phase=Running", "-o", "name")
			return len(strings.Fields(out))
		}
		sh(t, `echo before-eviction > sub/cap.txt`)

		// n new tasks used after ours: ours is the least recently used and goes.
		for _, id := range extra[:n] {
			if r, err := c.Exec(ctx, id, ExecRequest{Argv: []string{"true"}, TimeoutMS: 60000}); err != nil || r.ExitCode != 0 {
				t.Fatalf("exec on %s: %+v %v", id, r, err)
			}
			if w := workers(); w > n {
				t.Errorf("%d running worker pods with max active %d", w, n)
			}
		}
		if st := taskState(t, taskID); st != ScaleStateZero {
			t.Fatalf("our task is %q after %d newer tasks took the %d slot(s)", st, n, n)
		}
		if ev := lastScaleEvent(scaling(t), taskID, ScaleKindDown); ev == nil || ev.Reason != ScaleReasonEvicted {
			t.Fatalf("eviction event = %+v", ev)
		}
		if out := podsOf(taskID); out != "" && !strings.Contains(out, "No resources") {
			t.Fatalf("evicted task still has pods:\n%s", out)
		}
		if got := scaling(t); got.Active != n {
			t.Errorf("active = %d, want %d", got.Active, n)
		}

		// Every slot busy: one more task has to wait until a command ends.
		const busyFor = 15
		var wg sync.WaitGroup
		for _, id := range extra[:n] {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := c.Exec(ctx, id, ExecRequest{Argv: []string{"sleep", fmt.Sprint(busyFor)}, TimeoutMS: 60000}); err != nil {
					t.Errorf("busy exec on %s: %v", id, err)
				}
			}()
		}
		time.Sleep(3 * time.Second)
		waiter := extra[n]
		start := time.Now()
		done := make(chan error, 1)
		go func() {
			_, err := c.Exec(ctx, waiter, ExecRequest{Argv: []string{"true"}, TimeoutMS: 60000})
			done <- err
		}()
		waitState(t, waiter, ScaleStateQueued, 10*time.Second)
		if q := scaling(t).Queued; q != 1 {
			t.Errorf("queued = %d while one task waits", q)
		}
		if out := podsOf(waiter); out != "" && !strings.Contains(out, "No resources") {
			t.Errorf("a queued task has pods:\n%s", out)
		}
		err := <-done
		waited := time.Since(start)
		wg.Wait()
		if err != nil {
			t.Fatalf("queued exec: %v", err)
		}
		ev := lastScaleEvent(scaling(t), waiter, ScaleKindUp)
		if ev == nil || ev.QueueMS < 1000 {
			t.Fatalf("queued scale-up event = %+v", ev)
		}
		if waited < (busyFor-5)*time.Second {
			t.Errorf("queued exec returned after %s although every slot was busy for %ds", waited, busyFor)
		}
		t.Logf("queued exec: waited %d ms for a slot, cold start %d ms, returned after %s", ev.QueueMS, ev.DurationMS, waited.Round(time.Millisecond))
		if w := workers(); w > n {
			t.Errorf("%d running worker pods with max active %d", w, n)
		}

		// Our task comes back with its workspace by evicting someone else.
		if r := sh(t, `cat sub/cap.txt`); r.Stdout != "before-eviction\n" {
			t.Fatalf("workspace after eviction and resume: %+v", r)
		}
		assertIsolated(t)
		for _, id := range extra {
			if _, err := c.Delete(ctx, id); err != nil {
				t.Errorf("delete %s: %v", id, err)
			}
		}
	})

	t.Run("delete removes task objects", func(t *testing.T) {
		if _, err := c.Delete(ctx, taskID); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(60 * time.Second)
		for {
			out, _ := kubectl("get", "pods,svc,networkpolicy", "-l", LabelTaskHash+"="+h, "-o", "name")
			if out == "" || strings.Contains(out, "No resources") {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("objects left after delete:\n%s", out)
			}
			time.Sleep(2 * time.Second)
		}
	})
}

// lastScaleEvent returns the newest event of the given kind for a task.
func lastScaleEvent(sc *ScalingStatus, taskID, kind string) *ScaleEvent {
	for i := len(sc.Events) - 1; i >= 0; i-- {
		if e := sc.Events[i]; e.TaskID == taskID && e.Kind == kind {
			return &e
		}
	}
	return nil
}

func envDefault(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func regexpMatch(pattern, s string) bool {
	return regexp.MustCompile(pattern).MatchString(s)
}
