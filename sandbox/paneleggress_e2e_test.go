package sandbox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestPanelEgressOffModeE2E drives a release installed with sandbox.mode=off (and
// the default sandbox.offModeEgress.enabled=true) through the panel API and checks,
// as the agent uid 10001 inside the panel pod, which destinations are reachable.
// It needs a dedicated cluster (no other task may approve example.com/.org/.net)
// and internet access. scripts/k3d-e2e.sh (OFF_MODE=1) sets it up. Enable with:
//
//	ARTEX_PANEL_EGRESS_E2E=1
//	ARTEX_E2E_NAMESPACE=artex
//	ARTEX_E2E_RELEASE=artex
//	ARTEX_E2E_KUBECONTEXT=k3d-artex-off      (optional)
//	ARTEX_E2E_ADMIN_PASSWORD=...             (login; on a fresh install the test sets it
//	                                          with the setup token from the panel log)
//	ARTEX_E2E_LLM_HOST=api.anthropic.com     (optional: an LLM host that must stay reachable)
func TestPanelEgressOffModeE2E(t *testing.T) {
	if os.Getenv("ARTEX_PANEL_EGRESS_E2E") != "1" {
		t.Skip("set ARTEX_PANEL_EGRESS_E2E=1 (see scripts/k3d-e2e.sh OFF_MODE=1)")
	}
	ns := envDefault("ARTEX_E2E_NAMESPACE", "artex")
	rel := envDefault("ARTEX_E2E_RELEASE", "artex")
	kctx := os.Getenv("ARTEX_E2E_KUBECONTEXT")
	password := os.Getenv("ARTEX_E2E_ADMIN_PASSWORD")
	if password == "" {
		t.Fatal("ARTEX_E2E_ADMIN_PASSWORD is required")
	}
	kubectl := func(args ...string) (string, error) {
		full := []string{"-n", ns}
		if kctx != "" {
			full = append(full, "--context", kctx)
		}
		out, err := exec.Command("kubectl", append(full, args...)...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	mustKubectl := func(args ...string) string {
		t.Helper()
		out, err := kubectl(args...)
		if err != nil {
			t.Fatalf("kubectl %v: %v\n%s", args, err, out)
		}
		return out
	}
	panelDeploy := "deploy/" + rel + "-panel"
	ctrlDeploy := "deploy/" + rel + "-panel-egress"
	scopePolicy := rel + "-panel-egress-scope"

	// reach runs a probe in the panel container as the agent user.
	reach := func(script string) bool {
		_, err := kubectl("exec", panelDeploy, "-c", "artex", "--", "setpriv", "--reuid", "10001", "--regid", "10001", "--clear-groups", "sh", "-c", script)
		return err == nil
	}
	tcp := func(host string, port int) bool { return reach(fmt.Sprintf("nc -z -w 5 %s %d", host, port)) }
	nmapOpen := func(host string) bool {
		out, _ := kubectl("exec", panelDeploy, "-c", "artex", "--", "setpriv", "--reuid", "10001", "--regid", "10001", "--clear-groups",
			"nmap", "-sT", "-Pn", "-n", "--host-timeout", "20s", "-p443", host)
		return regexp.MustCompile(`(?m)^443/tcp\s+open`).MatchString(out)
	}
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(150 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(5 * time.Second)
		}
		t.Fatalf("timed out waiting for %s", what)
	}
	// stays checks cond holds for a whole window (fail closed: no new access).
	stays := func(what string, window time.Duration, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(window)
		for time.Now().Before(deadline) {
			if !cond() {
				t.Fatalf("%s did not hold", what)
			}
			time.Sleep(10 * time.Second)
		}
	}

	// The identity probes run as.
	if out := mustKubectl("exec", panelDeploy, "-c", "artex", "--", "setpriv", "--reuid", "10001", "--regid", "10001", "--clear-groups", "id", "-u"); out != "10001" {
		t.Fatalf("probe uid %q", out)
	}

	// Panel API through a port-forward.
	const pfPort = "18797"
	pfArgs := []string{"-n", ns, "port-forward", "svc/" + rel + "-panel", pfPort + ":8787"}
	if kctx != "" {
		pfArgs = append([]string{"--context", kctx}, pfArgs...)
	}
	pf := exec.Command("kubectl", pfArgs...)
	if err := pf.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pf.Process.Kill(); _ = pf.Wait() })
	for i := 0; i < 50; i++ {
		if c, err := net.DialTimeout("tcp", "127.0.0.1:"+pfPort, 200*time.Millisecond); err == nil {
			c.Close()
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	base := "http://127.0.0.1:" + pfPort
	var token string
	api := func(method, path string, body any, out any) int {
		t.Helper()
		var r io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			r = bytes.NewReader(raw)
		}
		req, _ := http.NewRequest(method, base+path, r)
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if out != nil {
			_ = json.Unmarshal(raw, out)
		}
		return resp.StatusCode
	}
	var login struct {
		Token string `json:"token"`
	}
	if code := api("POST", "/api/auth/login", map[string]string{"username": "ARTEX", "password": password}, &login); code == http.StatusForbidden {
		// Fresh install: set the password with the one-time setup token.
		logs := mustKubectl("logs", panelDeploy, "-c", "artex")
		m := regexp.MustCompile(`Setup token for the /setup page: (\S+)`).FindAllStringSubmatch(logs, -1)
		if len(m) == 0 {
			t.Fatal("no setup token in the panel log")
		}
		if code := api("POST", "/api/auth/init", map[string]string{"password": password, "setup_token": m[len(m)-1][1]}, nil); code != http.StatusOK {
			t.Fatalf("auth init = %d", code)
		}
		if code := api("POST", "/api/auth/login", map[string]string{"username": "ARTEX", "password": password}, &login); code != http.StatusOK {
			t.Fatalf("login after init = %d", code)
		}
	} else if code != http.StatusOK {
		t.Fatalf("login = %d", code)
	}
	token = login.Token

	health := func() map[string]any {
		var h map[string]any
		api("GET", "/api/health", nil, &h)
		se, _ := h["sandbox_egress"].(map[string]any)
		return se
	}
	waitFor("sandbox_egress enforced", func() bool { se := health(); return se != nil && se["state"] == PanelEgressEnforced })

	node := mustKubectl("get", "nodes", "-o", `jsonpath={.items[0].status.addresses[?(@.type=="InternalIP")].address}`)
	apiEP := mustKubectl("-n", "default", "get", "endpointslices", "-l", "kubernetes.io/service-name=kubernetes", "-o", "jsonpath={.items[0].endpoints[0].addresses[0]}")
	apiPort := mustKubectl("-n", "default", "get", "endpointslices", "-l", "kubernetes.io/service-name=kubernetes", "-o", "jsonpath={.items[0].ports[0].port}")
	dnsPod := mustKubectl("-n", "kube-system", "get", "pods", "-l", "k8s-app=kube-dns", "-o", "jsonpath={.items[0].status.podIP}")

	blockedAlways := func(t *testing.T) {
		t.Helper()
		for name, ok := range map[string]bool{
			"kubernetes.default.svc:443":            tcp("kubernetes.default.svc", 443),
			"API endpoint " + apiEP + ":" + apiPort: reach(fmt.Sprintf("nc -z -w 5 %s %s", apiEP, apiPort)),
			"node " + node + ":10250":               tcp(node, 10250),
			"kube-dns pod metrics :9153":            tcp(dnsPod, 9153),
			"metadata 169.254.169.254:80":           tcp("169.254.169.254", 80),
			"example.org:443 (out of scope)":        tcp("example.org", 443),
		} {
			if ok {
				t.Errorf("%s reachable from the panel as uid 10001", name)
			}
		}
	}
	t.Run("baseline", func(t *testing.T) {
		blockedAlways(t)
		if tcp("example.com", 443) {
			t.Fatal("example.com reachable before any task approves it (is another task scoped to it?)")
		}
		if !tcp(rel+"-postgres", 5432) {
			t.Error("database unreachable")
		}
		if !reach("dig +short +time=3 +tries=1 example.org A | grep -q .") {
			t.Error("cluster DNS unreachable")
		}
		if h := os.Getenv("ARTEX_E2E_LLM_HOST"); h != "" && !tcp(h, 443) {
			t.Errorf("LLM host %s unreachable", h)
		}
	})

	// A task scoped to example.com. Paused right away: the test needs its scope,
	// not its agent (status paused still counts as live).
	var task struct {
		ID any `json:"id"`
	}
	if code := api("POST", "/api/tasks", map[string]any{"name": "panel-egress-e2e", "description": "panel egress e2e: no work",
		"goal":            "[targetless] Automated network egress test fixture: this task only holds operator scope. Run no command, call no tool, and stop at once.",
		"timeout_seconds": 600}, &task); code != http.StatusCreated {
		t.Fatalf("create task = %d", code)
	}
	taskID := fmt.Sprint(task.ID)
	api("POST", "/api/tasks/control/batch", map[string]any{"task_ids": []string{taskID}, "action": "pause"}, nil)
	t.Cleanup(func() { api("DELETE", "/api/tasks/"+taskID, nil, nil) })
	addScope := func(value string) string {
		t.Helper()
		if code := api("POST", "/api/tasks/"+taskID+"/scope", map[string]string{"kind": "root_domain", "value": value, "reason": "e2e"}, nil); code/100 != 2 {
			t.Fatalf("add scope %s = %d", value, code)
		}
		// The add response does not carry the row id: look it up.
		var list struct {
			Scope []struct {
				ID     any    `json:"id"`
				Domain string `json:"domain"`
			} `json:"scope"`
		}
		api("GET", "/api/tasks/"+taskID+"/scope", nil, &list)
		for _, sc := range list.Scope {
			if sc.Domain == value {
				return fmt.Sprint(sc.ID)
			}
		}
		t.Fatalf("scope %s not listed", value)
		return ""
	}

	var scopeID string
	t.Run("in-scope reachable, direct scan works", func(t *testing.T) {
		scopeID = addScope("example.com")
		waitFor("example.com reachable", func() bool { return tcp("example.com", 443) })
		if !nmapOpen("example.com") {
			t.Error("nmap -sT -Pn -p443 example.com: port not open")
		}
		if !reach("curl -fsS -m 10 -o /dev/null https://example.com/") {
			t.Error("curl https://example.com failed")
		}
		blockedAlways(t)
		if nmapOpen("example.org") {
			t.Error("nmap reports example.org:443 open (out of scope)")
		}
		se := health()
		if se["state"] != PanelEgressEnforced || se["ip_blocks"].(float64) < 1 {
			t.Errorf("health sandbox_egress = %v", se)
		}
		pol := mustKubectl("get", "networkpolicy", scopePolicy, "-o", "jsonpath={.spec.egress[*].to[*].ipBlock.cidr}")
		if pol == "" {
			t.Errorf("scope policy has no ipBlocks")
		}
	})

	t.Run("revoke removes access", func(t *testing.T) {
		if code := api("DELETE", "/api/tasks/"+taskID+"/scope/"+scopeID, nil, nil); code/100 != 2 {
			t.Fatalf("delete scope = %d", code)
		}
		waitFor("example.com blocked after revoke", func() bool { return !tcp("example.com", 443) })
	})

	t.Run("controller down fails closed", func(t *testing.T) {
		addScope("example.com")
		waitFor("example.com reachable again", func() bool { return tcp("example.com", 443) })
		mustKubectl("scale", ctrlDeploy, "--replicas=0")
		t.Cleanup(func() { _, _ = kubectl("scale", ctrlDeploy, "--replicas=1") })
		mustKubectl("wait", "--for=delete", "pod", "-l", "app.kubernetes.io/component=panel-egress", "--timeout=120s")
		addScope("example.net")
		waitFor("panel reports the push failure", func() bool { return health()["state"] == "error" })
		// The last policy stays: existing scope still works, the new scope does not.
		stays("existing scope kept, new scope blocked", 60*time.Second, func() bool {
			return tcp("example.com", 443) && !tcp("example.net", 443)
		})
		blockedAlways(t)
		mustKubectl("scale", ctrlDeploy, "--replicas=1")
		mustKubectl("rollout", "status", ctrlDeploy, "--timeout=180s")
		waitFor("example.net reachable once the controller is back", func() bool { return tcp("example.net", 443) })
		waitFor("sandbox_egress enforced again", func() bool { return health()["state"] == PanelEgressEnforced })
	})

	t.Run("task deleted removes its scope", func(t *testing.T) {
		if code := api("DELETE", "/api/tasks/"+taskID, nil, nil); code/100 != 2 {
			t.Fatalf("delete task = %d", code)
		}
		waitFor("example.com and example.net blocked", func() bool { return !tcp("example.com", 443) && !tcp("example.net", 443) })
		blockedAlways(t)
	})
}
