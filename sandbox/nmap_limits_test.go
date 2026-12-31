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
	env := append([]string(nil), f.workerEnv...)
	f.mu.Unlock()
	for _, want := range []string{EnvNmapMaxProbes + "=2048", EnvNmapScanBudgetSeconds + "=900"} {
		found := false
		for _, kv := range env {
			if kv == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("worker container env lacks %q: %v", want, env)
		}
	}
}

func TestKubeWorkerAndExecGetNmapLimits(t *testing.T) {
	kf, ksrv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, kf, ksrv, func(c *KubeConfig) {
		c.NmapMaxProbes = 2048
		c.NmapScanBudgetSeconds = 900
	})
	pod := b.workerPodObj("artex-w-test", &kubeTask{taskID: "t1", hash: "h", proxyIP: "10.96.0.10"})
	containers := pod["spec"].(map[string]any)["containers"].([]any)
	env := containers[0].(map[string]any)["env"].([]any)
	got := map[string]string{}
	for _, e := range env {
		m := e.(map[string]any)
		got[m["name"].(string)] = m["value"].(string)
	}
	if got[EnvNmapMaxProbes] != "2048" || got[EnvNmapScanBudgetSeconds] != "900" {
		t.Fatalf("worker pod env = %v; want nmap limits", got)
	}

	argv := kubeExecArgv(ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}, "10.96.0.10", LandlockEnforce, NmapWorkerEnv(2048, 900))
	joined := strings.Join(argv, "\x00")
	for _, want := range []string{EnvNmapMaxProbes + "=2048", EnvNmapScanBudgetSeconds + "=900"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("kube exec argv lacks %q: %q", want, argv)
		}
	}
}
