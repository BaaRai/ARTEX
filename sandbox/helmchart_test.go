package sandbox

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// These tests render deploy/helm/artex with `helm template` and check the security
// and wiring invariants the KubernetesBackend depends on. They skip when helm is not
// installed.

const chartDir = "../deploy/helm/artex"

type k8sObj = map[string]any

func renderChart(t *testing.T, set ...string) []k8sObj {
	t.Helper()
	helm := helmOrSkip(t)
	args := []string{"template", "rel", chartDir, "--namespace", "artex-ns"}
	for _, s := range set {
		args = append(args, "--set", s)
	}
	cmd := exec.Command(helm, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("helm template %v: %v\n%s", set, err, stderr.String())
	}
	var objs []k8sObj
	dec := yaml.NewDecoder(bytes.NewReader(out))
	for {
		var o k8sObj
		err := dec.Decode(&o)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("decode rendered chart: %v", err)
		}
		if o != nil {
			objs = append(objs, o)
		}
	}
	return objs
}

func findObj(objs []k8sObj, kind, name string) k8sObj {
	for _, o := range objs {
		if o["kind"] == kind && dig(o, "metadata", "name") == name {
			return o
		}
	}
	return nil
}

func objsOfKind(objs []k8sObj, kind string) []k8sObj {
	var out []k8sObj
	for _, o := range objs {
		if o["kind"] == kind {
			out = append(out, o)
		}
	}
	return out
}

// podSpecOf returns the pod spec of a workload or a bare Pod.
func podSpecOf(o k8sObj) any {
	if o["kind"] == "Pod" {
		return o["spec"]
	}
	return dig(o, "spec", "template", "spec")
}

func containerEnv(c any) (plain map[string]string, refs map[string]any) {
	plain, refs = map[string]string{}, map[string]any{}
	env, _ := dig(c, "env").([]any)
	for _, e := range env {
		name := dig(e, "name").(string)
		if v, ok := dig(e, "value").(string); ok {
			plain[name] = v
		} else {
			refs[name] = dig(e, "valueFrom")
		}
	}
	return plain, refs
}

func strList(v any) []string {
	var out []string
	s, _ := v.([]any)
	for _, x := range s {
		out = append(out, x.(string))
	}
	return out
}

func TestHelmChartPodSecurityBaseline(t *testing.T) {
	objs := renderChart(t)
	workloads := append(append(objsOfKind(objs, "Deployment"), objsOfKind(objs, "StatefulSet")...), objsOfKind(objs, "Pod")...)
	if len(workloads) != 4 { // panel, runner, postgres, helm test pod
		t.Fatalf("workloads = %d", len(workloads))
	}
	for _, w := range workloads {
		name := dig(w, "metadata", "name").(string)
		spec := podSpecOf(w)
		if dig(spec, "securityContext", "seccompProfile", "type") != "RuntimeDefault" {
			t.Errorf("%s: pod seccompProfile = %v", name, dig(spec, "securityContext", "seccompProfile"))
		}
		for _, k := range []string{"hostNetwork", "hostPID", "hostIPC"} {
			if dig(spec, k) == true {
				t.Errorf("%s: %s=true", name, k)
			}
		}
		vols, _ := dig(spec, "volumes").([]any)
		for _, v := range vols {
			if dig(v, "hostPath") != nil {
				t.Errorf("%s: hostPath volume %v", name, v)
			}
		}
		isRunner := strings.HasSuffix(name, "-runner")
		if dig(spec, "automountServiceAccountToken") != false && !isRunner {
			t.Errorf("%s: service account token mounted", name)
		}
		if !isRunner && dig(w, "kind") != "Pod" && dig(spec, "enableServiceLinks") != false {
			t.Errorf("%s: enableServiceLinks not false", name)
		}
		all := dig(spec, "containers").([]any)
		if ics, ok := dig(spec, "initContainers").([]any); ok {
			all = append(all, ics...)
		}
		for _, c := range all {
			sc := dig(c, "securityContext")
			if dig(sc, "allowPrivilegeEscalation") != false {
				t.Errorf("%s: allowPrivilegeEscalation = %v", name, dig(sc, "allowPrivilegeEscalation"))
			}
			if dig(sc, "privileged") == true {
				t.Errorf("%s: privileged", name)
			}
			if d := strList(dig(sc, "capabilities", "drop")); !slices.Equal(d, []string{"ALL"}) {
				t.Errorf("%s: capabilities.drop = %v", name, d)
			}
			for _, cap := range strList(dig(sc, "capabilities", "add")) {
				if slices.Contains([]string{"SYS_ADMIN", "NET_ADMIN", "NET_RAW", "SYS_PTRACE", "SYS_MODULE", "ALL"}, cap) {
					t.Errorf("%s: dangerous capability %s", name, cap)
				}
			}
		}
	}

	panel := findObj(objs, "Deployment", "rel-artex-panel")
	pc := dig(podSpecOf(panel), "containers", 0)
	if got := strList(dig(pc, "securityContext", "capabilities", "add")); !slices.Equal(got, []string{"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "KILL"}) {
		t.Errorf("panel capabilities = %v", got)
	}
	// Init container restores root ownership of the volume roots (issue #620).
	ic := dig(podSpecOf(panel), "initContainers", 0)
	script := strings.Join(strList(dig(ic, "command")), " ")
	for _, want := range []string{"chown 0:0 /app/data /app/keys", "chmod 0755 /app/data", "chmod 0700 /app/keys"} {
		if !strings.Contains(script, want) {
			t.Errorf("panel init container missing %q: %s", want, script)
		}
	}
	if got := strList(dig(ic, "securityContext", "capabilities", "add")); !slices.Equal(got, []string{"CHOWN", "FOWNER"}) {
		t.Errorf("init container capabilities = %v", got)
	}
	runner := findObj(objs, "Deployment", "rel-artex-runner")
	rc := dig(podSpecOf(runner), "containers", 0)
	if got := strList(dig(rc, "securityContext", "capabilities", "add")); !slices.Equal(got, []string{"CHOWN"}) {
		t.Errorf("runner capabilities = %v", got)
	}
	if dig(rc, "securityContext", "readOnlyRootFilesystem") != true {
		t.Error("runner root filesystem writable")
	}
	// The runner never mounts a container runtime socket.
	for _, m := range dig(rc, "volumeMounts").([]any) {
		if strings.Contains(dig(m, "mountPath").(string), ".sock") {
			t.Errorf("runner mounts a socket: %v", m)
		}
	}
	for _, o := range objs {
		if o["kind"] == "Deployment" && dig(o, "spec", "strategy", "type") != "Recreate" {
			t.Errorf("%s: strategy %v (single-writer volumes need Recreate)", dig(o, "metadata", "name"), dig(o, "spec", "strategy", "type"))
		}
	}
}

func TestHelmChartRunnerEnvMatchesBackend(t *testing.T) {
	objs := renderChart(t)
	runner := findObj(objs, "Deployment", "rel-artex-runner")
	rc := dig(podSpecOf(runner), "containers", 0)
	plain, refs := containerEnv(rc)

	if plain[EnvRunnerBackend] != BackendKubernetes {
		t.Fatalf("runner backend env = %q", plain[EnvRunnerBackend])
	}
	// Every ARTEX_KUBE_* name the chart sets must be one the backend reads.
	src, err := os.ReadFile("kube.go")
	if err != nil {
		t.Fatal(err)
	}
	for name := range plain {
		if strings.HasPrefix(name, "ARTEX_KUBE_") && !bytes.Contains(src, []byte(`"`+name+`"`)) {
			t.Errorf("chart sets %s but kube.go never reads it", name)
		}
	}
	for name := range refs {
		if strings.HasPrefix(name, "ARTEX_KUBE_") && !bytes.Contains(src, []byte(`"`+name+`"`)) {
			t.Errorf("chart sets %s but kube.go never reads it", name)
		}
	}
	// The rendered plain values parse with the backend's own config reader.
	for k, v := range plain {
		t.Setenv(k, v)
	}
	t.Setenv("ARTEX_KUBE_NAMESPACE", "artex-ns")
	cfg, err := KubeConfigFromEnv()
	if err != nil {
		t.Fatalf("KubeConfigFromEnv on rendered env: %v", err)
	}
	if cfg.DataClaim != "rel-artex-data" || findObj(objs, "PersistentVolumeClaim", cfg.DataClaim) == nil {
		t.Errorf("data claim %q not rendered", cfg.DataClaim)
	}
	if cfg.DNSPodLabels["k8s-app"] != "kube-dns" || cfg.DNSNamespace != "kube-system" {
		t.Errorf("dns = %s %v", cfg.DNSNamespace, cfg.DNSPodLabels)
	}
	if cfg.ServiceAccount != "rel-artex-task" {
		t.Errorf("task service account = %q", cfg.ServiceAccount)
	}
	taskSA := findObj(objs, "ServiceAccount", cfg.ServiceAccount)
	if taskSA == nil || taskSA["automountServiceAccountToken"] != false {
		t.Errorf("task service account %v", taskSA)
	}
	if plain[EnvWorkerImage] != "ghcr.io/baarai/artex-worker:"+chartAppVersion(t) || plain[EnvProxyImage] != "ghcr.io/baarai/artex-egress-proxy:"+chartAppVersion(t) {
		t.Errorf("images = %s %s", plain[EnvWorkerImage], plain[EnvProxyImage])
	}
	// Runner mounts exactly the sub paths the backend hands to task pods.
	mounts := map[string]string{}
	for _, m := range dig(rc, "volumeMounts").([]any) {
		mounts[dig(m, "mountPath").(string)] = dig(m, "subPath").(string)
	}
	if mounts[plain[EnvWorkspaceRoot]] != "tasks" || mounts[plain[EnvAuditRoot]] != "egress-audit" {
		t.Errorf("runner mounts %v vs roots %s %s", mounts, plain[EnvWorkspaceRoot], plain[EnvAuditRoot])
	}
	// Scaling history lives in its own sub path of the data volume.
	if cfg.StateDir == "" || mounts[cfg.StateDir] != "runner-state" {
		t.Errorf("state dir %q not mounted from runner-state (mounts %v)", cfg.StateDir, mounts)
	}
	if dig(refs["ARTEX_KUBE_NAMESPACE"], "fieldRef", "fieldPath") != "metadata.namespace" {
		t.Errorf("namespace env = %v", refs["ARTEX_KUBE_NAMESPACE"])
	}

	// Panel talks to the runner service with the same secret key.
	panel := findObj(objs, "Deployment", "rel-artex-panel")
	pplain, prefs := containerEnv(dig(podSpecOf(panel), "containers", 0))
	if pplain[EnvSandboxMode] != ModeRequired {
		t.Errorf("panel sandbox mode = %q", pplain[EnvSandboxMode])
	}
	svc := findObj(objs, "Service", "rel-artex-runner")
	if svc == nil || pplain[EnvRunnerURL] != "http://rel-artex-runner:8789" {
		t.Errorf("runner URL %q / service %v", pplain[EnvRunnerURL], svc != nil)
	}
	if dig(prefs[EnvRunnerToken], "secretKeyRef", "key") != dig(refs[EnvRunnerToken], "secretKeyRef", "key") {
		t.Error("panel and runner read different token keys")
	}
	// The panel never carries Kubernetes credentials or the runner backend's settings.
	for k := range pplain {
		if strings.HasPrefix(k, "ARTEX_KUBE_") {
			t.Errorf("panel env has %s", k)
		}
	}
}

// The chart's scaling values reach the runner as the env the backend parses, and
// its defaults are a backend that scales to zero and is capped.
func TestHelmChartScalingValues(t *testing.T) {
	runnerCfg := func(t *testing.T, set ...string) (map[string]string, KubeConfig) {
		t.Helper()
		objs := renderChart(t, set...)
		plain, _ := containerEnv(dig(podSpecOf(findObj(objs, "Deployment", "rel-artex-runner")), "containers", 0))
		for _, k := range []string{"ARTEX_KUBE_IDLE_TIMEOUT", "ARTEX_KUBE_MAX_ACTIVE", "ARTEX_KUBE_QUEUE_TIMEOUT", "ARTEX_KUBE_WORKER_CPU_REQUEST", "ARTEX_KUBE_WORKER_MEMORY_REQUEST"} {
			t.Setenv(k, "")
		}
		for k, v := range plain {
			t.Setenv(k, v)
		}
		cfg, err := KubeConfigFromEnv()
		if err != nil {
			t.Fatalf("KubeConfigFromEnv on rendered env (%v): %v", set, err)
		}
		// The backend accepts the combination (request against limit included).
		cfg.APIServer, cfg.Namespace = "http://127.0.0.1:1", "ns"
		if _, err := NewKubernetesBackend(cfg); err != nil {
			t.Fatalf("NewKubernetesBackend on rendered env (%v): %v", set, err)
		}
		return plain, cfg
	}

	t.Run("defaults", func(t *testing.T) {
		plain, cfg := runnerCfg(t)
		if cfg.IdleTimeout != 15*time.Minute || cfg.MaxActive != 10 || cfg.QueueTimeout != 0 {
			t.Fatalf("default scaling = idle %s, max %d, queue %s", cfg.IdleTimeout, cfg.MaxActive, cfg.QueueTimeout)
		}
		if _, set := plain["ARTEX_KUBE_QUEUE_TIMEOUT"]; set {
			t.Error("empty queueTimeout rendered: the backend default (pod ready timeout) must apply")
		}
		if cfg.WorkerCPURequest != "100m" || cfg.WorkerMemoryRequest != "128Mi" {
			t.Fatalf("default worker requests = %s %s", cfg.WorkerCPURequest, cfg.WorkerMemoryRequest)
		}
	})
	t.Run("overrides", func(t *testing.T) {
		_, cfg := runnerCfg(t, "sandbox.scaling.idleTimeout=45s", "sandbox.scaling.maxActive=1", "sandbox.scaling.queueTimeout=30s",
			"sandbox.worker.cpuRequest=500m", "sandbox.worker.memoryRequest=1Gi")
		if cfg.IdleTimeout != 45*time.Second || cfg.MaxActive != 1 || cfg.QueueTimeout != 30*time.Second || cfg.WorkerCPURequest != "500m" || cfg.WorkerMemoryRequest != "1Gi" {
			t.Fatalf("cfg = %+v", cfg)
		}
	})
	// --set turns bare numbers into integers; they must still render as strings.
	t.Run("disabled and numeric", func(t *testing.T) {
		plain, cfg := runnerCfg(t, "sandbox.scaling.idleTimeout=0", "sandbox.scaling.maxActive=0", "sandbox.worker.cpuRequest=1")
		if cfg.IdleTimeout != 0 || cfg.MaxActive != 0 || cfg.WorkerCPURequest != "1" {
			t.Fatalf("cfg = %+v", cfg)
		}
		if plain["ARTEX_KUBE_IDLE_TIMEOUT"] != "0" || plain["ARTEX_KUBE_MAX_ACTIVE"] != "0" {
			t.Fatalf("env = %q %q", plain["ARTEX_KUBE_IDLE_TIMEOUT"], plain["ARTEX_KUBE_MAX_ACTIVE"])
		}
	})
	// "helm upgrade --reuse-values" from a release that predates these values
	// renders without them: the template must fall back to the same defaults.
	t.Run("values missing as after reuse-values", func(t *testing.T) {
		_, cfg := runnerCfg(t, "sandbox.scaling=null", "sandbox.worker.cpuRequest=null", "sandbox.worker.memoryRequest=null")
		if cfg.IdleTimeout != 15*time.Minute || cfg.MaxActive != 10 || cfg.QueueTimeout != 0 || cfg.WorkerCPURequest != "100m" || cfg.WorkerMemoryRequest != "128Mi" {
			t.Fatalf("cfg = %+v", cfg)
		}
	})
	// No HPA and a single runner: the scaling state lives in that one process.
	objs := renderChart(t)
	if n := len(objsOfKind(objs, "HorizontalPodAutoscaler")); n != 0 {
		t.Errorf("chart renders %d HorizontalPodAutoscaler(s)", n)
	}
	if got := dig(findObj(objs, "Deployment", "rel-artex-runner"), "spec", "replicas"); got != 1 && got != 1.0 {
		t.Errorf("runner replicas = %v", got)
	}
}

func chartAppVersion(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(chartDir, "Chart.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^appVersion:\s*"?([^"\n]+)"?`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("no appVersion in Chart.yaml")
	}
	return string(m[1])
}

func TestHelmChartImageOverrides(t *testing.T) {
	objs := renderChart(t, "images.runner.repository=artex-runner", "images.runner.tag=local", "images.worker.tag=9.9.9")
	runner := dig(podSpecOf(findObj(objs, "Deployment", "rel-artex-runner")), "containers", 0)
	if dig(runner, "image") != "artex-runner:local" {
		t.Errorf("runner image = %v", dig(runner, "image"))
	}
	plain, _ := containerEnv(runner)
	if plain[EnvWorkerImage] != "ghcr.io/baarai/artex-worker:9.9.9" {
		t.Errorf("worker image = %v", plain[EnvWorkerImage])
	}
	panel := podSpecOf(findObj(objs, "Deployment", "rel-artex-panel"))
	if dig(panel, "containers", 0, "image") != dig(panel, "initContainers", 0, "image") {
		t.Error("panel init container uses a different image than the panel")
	}
}

func TestHelmChartSecretsWiring(t *testing.T) {
	objs := renderChart(t, "secrets.anthropicApiKey=sk-test")
	sec := findObj(objs, "Secret", "rel-artex-secrets")
	if sec == nil {
		t.Fatal("secret not rendered")
	}
	keys := sec["data"].(map[string]any)
	for _, k := range []string{"ARTEX_RUNNER_TOKEN", "POSTGRES_PASSWORD", "ANTHROPIC_API_KEY"} {
		if keys[k] == nil || keys[k] == "" {
			t.Errorf("secret missing %s", k)
		}
	}
	if keys["OPENAI_API_KEY"] != nil {
		t.Error("empty OpenAI key rendered")
	}
	// Every non-optional secretKeyRef resolves to a key the chart renders.
	for _, w := range append(objsOfKind(objs, "Deployment"), objsOfKind(objs, "StatefulSet")...) {
		for _, c := range dig(podSpecOf(w), "containers").([]any) {
			_, refs := containerEnv(c)
			for name, ref := range refs {
				sk := dig(ref, "secretKeyRef")
				if sk == nil {
					continue
				}
				if dig(sk, "name") != "rel-artex-secrets" {
					t.Errorf("%s reads secret %v", name, dig(sk, "name"))
				}
				if dig(sk, "optional") != true && keys[dig(sk, "key").(string)] == nil {
					t.Errorf("%s needs missing key %v", name, dig(sk, "key"))
				}
			}
		}
	}
	// No secret value ever appears as a plain env value.
	for _, w := range objsOfKind(objs, "Deployment") {
		for _, c := range dig(podSpecOf(w), "containers").([]any) {
			plain, _ := containerEnv(c)
			for k, v := range plain {
				if IsForbiddenEnvName(k) && strings.HasSuffix(k, "_TOKEN") || v == "sk-test" {
					t.Errorf("secret-looking env %s in plain text", k)
				}
			}
		}
	}

	existing := renderChart(t, "secrets.existingSecret=mine")
	if len(objsOfKind(existing, "Secret")) != 0 {
		t.Error("secret rendered despite existingSecret")
	}
	_, refs := containerEnv(dig(podSpecOf(findObj(existing, "Deployment", "rel-artex-runner")), "containers", 0))
	if dig(refs[EnvRunnerToken], "secretKeyRef", "name") != "mine" {
		t.Errorf("existingSecret not used: %v", refs[EnvRunnerToken])
	}
}

func TestHelmChartRunnerRBACIsMinimal(t *testing.T) {
	objs := renderChart(t)
	if len(objsOfKind(objs, "ClusterRole"))+len(objsOfKind(objs, "ClusterRoleBinding")) != 0 {
		t.Fatal("chart grants cluster-wide RBAC")
	}
	role := findObj(objs, "Role", "rel-artex-runner")
	want := map[string][]string{
		"/pods":                             {"get", "list", "create", "delete"},
		"/pods/exec":                        {"get", "create"},
		"/services":                         {"get", "list", "create", "delete"},
		"networking.k8s.io/networkpolicies": {"get", "list", "create", "update", "delete"},
	}
	got := map[string][]string{}
	for _, r := range role["rules"].([]any) {
		groups, res, verbs := strList(dig(r, "apiGroups")), strList(dig(r, "resources")), strList(dig(r, "verbs"))
		for _, g := range groups {
			for _, rs := range res {
				if g == "*" || rs == "*" || slices.Contains(verbs, "*") {
					t.Fatalf("wildcard rule %v", r)
				}
				if rs == "secrets" || rs == "pods/attach" || rs == "serviceaccounts/token" {
					t.Errorf("runner may access %s", rs)
				}
				got[g+"/"+rs] = verbs
			}
		}
	}
	for k, v := range want {
		if !slices.Equal(got[k], v) {
			t.Errorf("rule %s = %v, want %v", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("extra rules: %v", got)
	}
	rb := findObj(objs, "RoleBinding", "rel-artex-runner")
	if dig(rb, "subjects", 0, "name") != "rel-artex-runner" || dig(rb, "subjects", 0, "namespace") != "artex-ns" {
		t.Errorf("binding subjects = %v", dig(rb, "subjects"))
	}
	if dig(podSpecOf(findObj(objs, "Deployment", "rel-artex-runner")), "serviceAccountName") != "rel-artex-runner" {
		t.Error("runner not using its service account")
	}
}

func TestHelmChartNetworkPolicies(t *testing.T) {
	objs := renderChart(t)
	deny := findObj(objs, "NetworkPolicy", "rel-artex-sandbox-default-deny")
	if deny == nil {
		t.Fatal("sandbox default-deny missing")
	}
	sel := dig(deny, "spec", "podSelector", "matchLabels").(map[string]any)
	if len(sel) != 1 || sel[LabelManagedBy] != ManagedByRunner {
		t.Errorf("default-deny selector %v does not match runner-managed pods", sel)
	}
	if pt := strList(dig(deny, "spec", "policyTypes")); !slices.Equal(pt, []string{"Ingress", "Egress"}) {
		t.Errorf("default-deny policyTypes %v", pt)
	}
	if dig(deny, "spec", "ingress") != nil || dig(deny, "spec", "egress") != nil {
		t.Error("default-deny has allow rules")
	}
	runnerNP := findObj(objs, "NetworkPolicy", "rel-artex-runner")
	if dig(runnerNP, "spec", "ingress", 0, "from", 0, "podSelector", "matchLabels", "app.kubernetes.io/component") != "panel" {
		t.Errorf("runner ingress %v", dig(runnerNP, "spec", "ingress"))
	}
	pgNP := findObj(objs, "NetworkPolicy", "rel-artex-postgres")
	if dig(pgNP, "spec", "ingress", 0, "from", 0, "podSelector", "matchLabels", "app.kubernetes.io/component") != "panel" {
		t.Errorf("postgres ingress %v", dig(pgNP, "spec", "ingress"))
	}

	off := renderChart(t, "networkPolicy.enabled=false")
	if n := len(objsOfKind(off, "NetworkPolicy")); n != 0 {
		t.Errorf("networkPolicy.enabled=false rendered %d policies", n)
	}
}

func TestHelmChartAccessModePinning(t *testing.T) {
	// ReadWriteOnce: the panel follows the runner's node and task pods are pinned to
	// it, so a runner-only install (panel.replicas=0) still schedules.
	rwo := renderChart(t)
	runner := podSpecOf(findObj(rwo, "Deployment", "rel-artex-runner"))
	if dig(runner, "affinity") != nil {
		t.Errorf("runner has affinity %v: it would not schedule without a panel", dig(runner, "affinity"))
	}
	panel := podSpecOf(findObj(rwo, "Deployment", "rel-artex-panel"))
	if dig(panel, "affinity", "podAffinity", "requiredDuringSchedulingIgnoredDuringExecution", 0, "labelSelector", "matchLabels", "app.kubernetes.io/component") != "runner" {
		t.Errorf("RWO panel not co-located with runner: %v", dig(panel, "affinity"))
	}
	_, refs := containerEnv(dig(runner, "containers", 0))
	if dig(refs["ARTEX_KUBE_PIN_NODE"], "fieldRef", "fieldPath") != "spec.nodeName" {
		t.Errorf("RWO pin node env = %v", refs["ARTEX_KUBE_PIN_NODE"])
	}
	if am := strList(dig(findObj(rwo, "PersistentVolumeClaim", "rel-artex-data"), "spec", "accessModes")); !slices.Equal(am, []string{"ReadWriteOnce"}) {
		t.Errorf("data access modes %v", am)
	}

	rwx := renderChart(t, "persistence.data.accessMode=ReadWriteMany")
	runner = podSpecOf(findObj(rwx, "Deployment", "rel-artex-runner"))
	if a := dig(podSpecOf(findObj(rwx, "Deployment", "rel-artex-panel")), "affinity"); a != nil {
		t.Errorf("RWX panel pinned: %v", a)
	}
	// sandbox off has no runner to follow.
	if a := dig(podSpecOf(findObj(renderChart(t, "sandbox.mode=off"), "Deployment", "rel-artex-panel")), "affinity"); a != nil {
		t.Errorf("sandbox off panel has affinity %v", a)
	}
	_, refs = containerEnv(dig(runner, "containers", 0))
	if refs["ARTEX_KUBE_PIN_NODE"] != nil {
		t.Error("RWX still pins task pods")
	}
}

func TestHelmChartModesAndOptions(t *testing.T) {
	off := renderChart(t, "sandbox.mode=off")
	for _, kind := range []string{"Role", "RoleBinding", "ServiceAccount"} {
		if n := len(objsOfKind(off, kind)); n != 0 {
			t.Errorf("sandbox off renders %d %s", n, kind)
		}
	}
	if findObj(off, "Deployment", "rel-artex-runner") != nil {
		t.Error("sandbox off renders the runner")
	}
	pplain, prefs := containerEnv(dig(podSpecOf(findObj(off, "Deployment", "rel-artex-panel")), "containers", 0))
	if pplain[EnvSandboxMode] != ModeOff || pplain[EnvRunnerURL] != "" || prefs[EnvRunnerToken] != nil {
		t.Errorf("sandbox off panel env %v %v", pplain, prefs)
	}

	never := renderChart(t, "images.pullPolicy=Never")
	pg := dig(podSpecOf(findObj(never, "StatefulSet", "rel-artex-postgres")), "containers", 0)
	if dig(pg, "imagePullPolicy") != "IfNotPresent" {
		t.Errorf("postgres follows the side-loaded ARTEX pull policy: %v", dig(pg, "imagePullPolicy"))
	}

	ext := renderChart(t, "postgres.enabled=false", "postgres.external.host=db.example", "postgres.external.sslMode=verify-full")
	if len(objsOfKind(ext, "StatefulSet")) != 0 || findObj(ext, "NetworkPolicy", "rel-artex-postgres") != nil {
		t.Error("external postgres still renders the bundled database")
	}
	pplain, _ = containerEnv(dig(podSpecOf(findObj(ext, "Deployment", "rel-artex-panel")), "containers", 0))
	if pplain["ARTEX_PG_HOST"] != "db.example" || pplain["ARTEX_PG_SSLMODE"] != "verify-full" {
		t.Errorf("external pg env %v", pplain)
	}

	opts := renderChart(t, "sandbox.runtimeClassName=gvisor", "sandbox.proxyDeniedCIDRs={10.0.0.0/8,192.168.0.0/16}",
		"ingress.enabled=true", "ingress.host=artex.test", "panel.recordingProxy.enabled=true", "panel.env.ARTEX_LLM_MODEL=claude-opus-5-5")
	rplain, _ := containerEnv(dig(podSpecOf(findObj(opts, "Deployment", "rel-artex-runner")), "containers", 0))
	if rplain["ARTEX_KUBE_RUNTIME_CLASS"] != "gvisor" || rplain["ARTEX_KUBE_PROXY_DENIED_CIDRS"] != "10.0.0.0/8,192.168.0.0/16" {
		t.Errorf("runner options env %v", rplain)
	}
	if ing := findObj(opts, "Ingress", "rel-artex"); dig(ing, "spec", "rules", 0, "host") != "artex.test" {
		t.Errorf("ingress %v", ing)
	}
	panel := dig(podSpecOf(findObj(opts, "Deployment", "rel-artex-panel")), "containers", 0)
	pplain, _ = containerEnv(panel)
	if pplain["ARTEX_LLM_MODEL"] != "claude-opus-5-5" {
		t.Errorf("panel.env not applied: %v", pplain)
	}
	if args := strList(dig(panel, "args")); !slices.Equal(args, []string{"-addr", ":8787", "-proxy", ":8788"}) {
		t.Errorf("panel args %v", args)
	}
	defArgs := strList(dig(podSpecOf(findObj(renderChart(t), "Deployment", "rel-artex-panel")), "containers", 0, "args"))
	if !slices.Equal(defArgs, []string{"-addr", ":8787", "-proxy", ""}) {
		t.Errorf("default panel args %v (recording proxy must be off)", defArgs)
	}
}

// helmOrSkip returns the helm binary. Locally a missing helm skips the chart tests;
// in CI it fails them, so they can never pass by not running.
func helmOrSkip(t *testing.T) string {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatal("helm not installed in CI: the chart tests would silently skip")
		}
		t.Skip("helm not installed")
	}
	return helm
}

func TestHelmChartSchemaRejectsUnsafeValues(t *testing.T) {
	helm := helmOrSkip(t)
	for _, set := range []string{
		"sandbox.mode=permissive",
		"panel.env.MY_API_KEY=x",
		"panel.replicas=2",
		"runner.replicas=3",
		"persistence.data.accessMode=ReadWriteOncePod",
		"sandbox.proxyDeniedCIDRs={fc00::/7}",
		"images.pullPolicy=Sometimes",
		"postgres.enabled=false",
		"sandbox.scaling.idleTimeout=5",
		"sandbox.scaling.idleTimeout=soon",
		"sandbox.scaling.idleTimeout=-15m",
		"sandbox.scaling.maxActive=-1",
		"sandbox.scaling.maxActive=1.5",
		"sandbox.scaling.queueTimeout=0s",
		"sandbox.scaling.queueTimeout=never",
		"sandbox.scaling.minReplicas=1",
		"sandbox.worker.cpuRequest=lots",
		"sandbox.worker.cpuRequest=0",
		"sandbox.worker.memoryRequest=1GB",
	} {
		out, err := exec.Command(helm, "template", "rel", chartDir, "--set", set).CombinedOutput()
		if err == nil {
			t.Errorf("--set %s accepted", set)
		} else if !regexp.MustCompile(`schema|required`).Match(out) {
			t.Errorf("--set %s failed for an unexpected reason: %s", set, out)
		}
	}
}

func TestHelmChartLint(t *testing.T) {
	helm := helmOrSkip(t)
	abs, _ := filepath.Abs(chartDir)
	if out, err := exec.Command(helm, "lint", "--strict", abs).CombinedOutput(); err != nil {
		t.Fatalf("helm lint: %v\n%s", err, out)
	}
}
