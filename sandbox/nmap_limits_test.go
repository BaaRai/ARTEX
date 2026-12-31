package sandbox

import (
	"context"
	"strings"
	"testing"
)

func TestParseNmapLimits(t *testing.T) {
	if v, err := ParseNmapMaxProbes(""); err != nil || v != 0 {
		t.Fatalf("ParseNmapMaxProbes(empty) = %d, %v; want 0, nil", v, err)
	}
	if v, err := ParseNmapMaxProbes("2048"); err != nil || v != 2048 {
		t.Fatalf("ParseNmapMaxProbes(2048) = %d, %v; want 2048, nil", v, err)
	}
	for _, raw := range []string{"0", "65536", "-1", "abc", "1.5"} {
		if _, err := ParseNmapMaxProbes(raw); err == nil || !strings.Contains(err.Error(), EnvNmapMaxProbes) {
			t.Errorf("ParseNmapMaxProbes(%q) err = %v; want an error naming %s", raw, err, EnvNmapMaxProbes)
		}
	}
	if v, err := ParseNmapScanBudgetSeconds(""); err != nil || v != 0 {
		t.Fatalf("ParseNmapScanBudgetSeconds(empty) = %d, %v; want 0, nil", v, err)
	}
	if v, err := ParseNmapScanBudgetSeconds("900"); err != nil || v != 900 {
		t.Fatalf("ParseNmapScanBudgetSeconds(900) = %d, %v; want 900, nil", v, err)
	}
	for _, raw := range []string{"0", "86401", "-1", "soon"} {
		if _, err := ParseNmapScanBudgetSeconds(raw); err == nil || !strings.Contains(err.Error(), EnvNmapScanBudgetSeconds) {
			t.Errorf("ParseNmapScanBudgetSeconds(%q) err = %v; want an error naming %s", raw, err, EnvNmapScanBudgetSeconds)
		}
	}
}

func TestNmapWorkerEnv(t *testing.T) {
	if got := NmapWorkerEnv(0, 0); len(got) != 0 {
		t.Fatalf("NmapWorkerEnv(0, 0) = %v; want none", got)
	}
	got := map[string]string{}
	for _, kv := range NmapWorkerEnv(2048, 900) {
		got[kv[0]] = kv[1]
	}
	if got[EnvNmapMaxProbes] != "2048" || got[EnvNmapScanBudgetSeconds] != "900" {
		t.Fatalf("NmapWorkerEnv(2048, 900) = %v", got)
	}
}

func TestNmapWorkerEnvOverride(t *testing.T) {
	got := map[string]string{}
	for _, kv := range NmapWorkerEnvOverride(0, 0) {
		got[kv[0]] = kv[1]
	}
	if v, ok := got[EnvNmapMaxProbes]; !ok || v != "" {
		t.Fatalf("NmapWorkerEnvOverride(0, 0) max probes = %q, %v; want present empty", v, ok)
	}
	if v, ok := got[EnvNmapScanBudgetSeconds]; !ok || v != "" {
		t.Fatalf("NmapWorkerEnvOverride(0, 0) budget = %q, %v; want present empty", v, ok)
	}
	got = map[string]string{}
	for _, kv := range NmapWorkerEnvOverride(2048, 900) {
		got[kv[0]] = kv[1]
	}
	if got[EnvNmapMaxProbes] != "2048" || got[EnvNmapScanBudgetSeconds] != "900" {
		t.Fatalf("NmapWorkerEnvOverride(2048, 900) = %v", got)
	}
}

func envMap(list []string) map[string]string {
	m := map[string]string{}
	for _, kv := range list {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
	return m
}

func TestDockerWorkerGetsNmapLimits(t *testing.T) {
	ctx := context.Background()
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	kf, ksrv := newFakeKubeAPI(t)
	_ = ParseCSV(newTestKubeBackend(t, kf, ksrv).neverList())
	b, f := newFakeProxyDockerConfig(t, DockerConfig{NmapMaxProbes: 2048, NmapScanBudgetSeconds: 900})
	if _, err := b.Exec(ctx, "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	f.mu.Lock()
	workerEnv, execEnv := envMap(f.workerEnv), envMap(f.execEnv)
	f.mu.Unlock()
	if workerEnv[EnvNmapMaxProbes] != "2048" || workerEnv[EnvNmapScanBudgetSeconds] != "900" {
		t.Fatalf("worker container env = %v; want nmap limits", workerEnv)
	}
	if execEnv[EnvNmapMaxProbes] != "2048" || execEnv[EnvNmapScanBudgetSeconds] != "900" {
		t.Fatalf("worker exec env = %v; want the current nmap limits", execEnv)
	}
}

func TestDockerExecSendsUnsetNmapLimits(t *testing.T) {
	ctx := context.Background()
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	kf, ksrv := newFakeKubeAPI(t)
	_ = ParseCSV(newTestKubeBackend(t, kf, ksrv).neverList())
	b, f := newFakeProxyDockerConfig(t, DockerConfig{})
	if _, err := b.Exec(ctx, "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	f.mu.Lock()
	execEnv := envMap(f.execEnv)
	f.mu.Unlock()
	for _, key := range []string{EnvNmapMaxProbes, EnvNmapScanBudgetSeconds} {
		if v, ok := execEnv[key]; !ok || v != "" {
			t.Fatalf("worker exec env %s = %q, %v; want present empty to clear a reused worker", key, v, ok)
		}
	}
}

// Kubernetes clears the environment with env -i and passes the base env plus
// the configured limits from kubeExecArgv, so the pod env must stay the base
// list: the chart's admission policy accepts only that exact list.
func TestKubeExecGetsNmapLimitsPodDoesNot(t *testing.T) {
	kf, ksrv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, kf, ksrv, func(c *KubeConfig) {
		c.NmapMaxProbes = 2048
		c.NmapScanBudgetSeconds = 900
	})
	pod := b.workerPodObj("artex-w-test", &kubeTask{taskID: "t1", hash: "h", proxyIP: "10.96.0.10"})
	containers := pod["spec"].(map[string]any)["containers"].([]any)
	env := containers[0].(map[string]any)["env"].([]any)
	for _, e := range env {
		m := e.(map[string]any)
		name := m["name"].(string)
		if name == EnvNmapMaxProbes || name == EnvNmapScanBudgetSeconds {
			t.Fatalf("worker pod env must not carry %s: the admission policy accepts only the base env", name)
		}
	}

	argv := kubeExecArgv(ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}, "10.96.0.10", LandlockEnforce, NmapWorkerEnv(2048, 900))
	joined := strings.Join(argv, "\x00")
	for _, want := range []string{EnvNmapMaxProbes + "=2048", EnvNmapScanBudgetSeconds + "=900"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("kube exec argv lacks %q: %q", want, argv)
		}
	}
}
