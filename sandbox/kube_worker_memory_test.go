package sandbox

import (
	"context"
	"strings"
	"testing"
)

func newWorkerMemoryKubeBackend(t *testing.T, memoryLimit string) *KubernetesBackend {
	t.Helper()
	b, err := NewKubernetesBackend(KubeConfig{
		APIServer:         "http://127.0.0.1:1",
		Namespace:         "ns",
		DataClaim:         "c",
		WorkerMemoryLimit: memoryLimit,
		allowPlainHTTP:    true,
	})
	if err != nil {
		t.Fatalf("NewKubernetesBackend: %v", err)
	}
	return b
}

func TestKubeWorkerMemoryBoot(t *testing.T) {
	// The empty quantity keeps the "2Gi" default the backend already had.
	b := newWorkerMemoryKubeBackend(t, "")
	if got := b.WorkerMemoryLimitBytes(); got != DefaultWorkerMemoryBytes {
		t.Fatalf("default = %d, want %d", got, DefaultWorkerMemoryBytes)
	}
	// The Kubernetes-specific quantity is the boot value; the ARTEX_KUBE_*
	// variable keeps precedence over the shared boot knob (cmd/artex-runner).
	b = newWorkerMemoryKubeBackend(t, "512Mi")
	if got := b.WorkerMemoryLimitBytes(); got != 512<<20 {
		t.Fatalf("512Mi = %d, want %d", got, 512<<20)
	}
	b = newWorkerMemoryKubeBackend(t, "unlimited")
	if got := b.WorkerMemoryLimitBytes(); got != WorkerMemoryUnlimited {
		t.Fatalf("unlimited = %d, want %d", got, WorkerMemoryUnlimited)
	}
	// Every quantity the Kubernetes API server accepts in limits.memory
	// parses here: a decimal quantity used to fail the runner constructor
	// instead of reaching the pod spec.
	b = newWorkerMemoryKubeBackend(t, "0.5Gi")
	if got := b.WorkerMemoryLimitBytes(); got != 512<<20 {
		t.Fatalf("0.5Gi = %d, want %d", got, 512<<20)
	}
	b = newWorkerMemoryKubeBackend(t, "2G")
	if got := b.WorkerMemoryLimitBytes(); got != 2_000_000_000 {
		t.Fatalf("2G = %d, want the decimal 2 G", got)
	}
	// A quantity the backend cannot read fails the constructor instead of
	// silently capping a worker.
	if _, err := NewKubernetesBackend(KubeConfig{
		APIServer: "http://127.0.0.1:1", Namespace: "ns", DataClaim: "c",
		WorkerMemoryLimit: "2Xg", allowPlainHTTP: true,
	}); err == nil {
		t.Fatal("an unreadable quantity was accepted")
	}
}

func TestKubeSetWorkerMemoryLimit(t *testing.T) {
	b := newWorkerMemoryKubeBackend(t, "")
	b.mu.Lock()
	b.tasks["t1"] = &kubeTask{taskID: "t1", workerPod: "artex-w-t1"}
	live := len(b.tasks)
	b.mu.Unlock()
	if live != 1 {
		t.Fatalf("live = %d, want 1", live)
	}

	apply, err := b.SetWorkerMemoryLimit(context.Background(), "8g")
	if err != nil {
		t.Fatalf("SetWorkerMemoryLimit: %v", err)
	}
	if apply.WorkerMemoryBytes != 8<<30 || apply.WorkerMemoryLimit != "8g" {
		t.Fatalf("apply = %+v, want 8g / %d bytes", apply, 8<<30)
	}
	if apply.LiveWorkers != 1 {
		t.Fatalf("LiveWorkers = %d, want 1", apply.LiveWorkers)
	}
	// A pod's resources cannot be updated in place: the running worker pods
	// keep their old limit and are told so.
	if len(apply.Warnings) != 1 || !strings.Contains(apply.Warnings[0], "recreated") {
		t.Fatalf("warnings = %v, want the pod-recreation note", apply.Warnings)
	}
	if got := b.WorkerMemoryLimitBytes(); got != 8<<30 {
		t.Fatalf("effective = %d, want %d", got, 8<<30)
	}

	// "" resets to the boot value.
	apply, err = b.SetWorkerMemoryLimit(context.Background(), "")
	if err != nil {
		t.Fatalf("reset: %v", err)
	}
	if apply.WorkerMemoryBytes != DefaultWorkerMemoryBytes {
		t.Fatalf("reset = %d, want the boot default", apply.WorkerMemoryBytes)
	}

	// An invalid spec changes nothing.
	if _, err := b.SetWorkerMemoryLimit(context.Background(), "abc"); err == nil {
		t.Fatal("an invalid spec was accepted")
	}
	if got := b.WorkerMemoryLimitBytes(); got != DefaultWorkerMemoryBytes {
		t.Fatalf("effective after the invalid spec = %d, want it unchanged", got)
	}
}

func TestKubeWorkerLimitsOmitsUnlimited(t *testing.T) {
	b := newWorkerMemoryKubeBackend(t, "2Gi")
	limits := b.workerLimits()
	if limits["memory"] != "2Gi" {
		t.Fatalf("bounded limits = %v, want memory 2Gi", limits)
	}
	if limits["cpu"] == "" || limits["ephemeral-storage"] == "" {
		t.Fatalf("bounded limits lost cpu or ephemeral-storage: %v", limits)
	}

	if _, err := b.SetWorkerMemoryLimit(context.Background(), "unlimited"); err != nil {
		t.Fatalf("SetWorkerMemoryLimit: %v", err)
	}
	limits = b.workerLimits()
	if _, ok := limits["memory"]; ok {
		t.Fatalf("unlimited limits carry memory = %v, want the key omitted", limits["memory"])
	}
	if limits["cpu"] == "" || limits["ephemeral-storage"] == "" {
		t.Fatalf("unlimited limits lost cpu or ephemeral-storage: %v", limits)
	}
}

// TestKubeWorkerPodLimits pins the pod spec the panel renders: the limits map
// comes from the effective worker memory configuration.
func TestKubeWorkerPodLimits(t *testing.T) {
	b := newWorkerMemoryKubeBackend(t, "")
	obj := b.workerPodObj("artex-w-x", &kubeTask{taskID: "t"})
	resources, _ := obj["spec"].(map[string]any)
	if resources == nil {
		t.Fatal("pod spec has no spec")
	}
	containers, _ := resources["containers"].([]any)
	if len(containers) != 1 {
		t.Fatalf("containers = %v, want one", containers)
	}
	ctr, _ := containers[0].(map[string]any)
	limits, _ := ctr["resources"].(map[string]any)["limits"].(map[string]string)
	if limits["memory"] != "2Gi" {
		t.Fatalf("pod limits = %v, want memory 2Gi", limits)
	}
}
