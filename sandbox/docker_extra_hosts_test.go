package sandbox

import (
	"context"
	"reflect"
	"testing"
)

func TestApplyTaskExtraHosts(t *testing.T) {
	want := []string{"host.docker.internal:host-gateway", "db.test:192.0.2.10"}
	backend := NewDockerBackend(DockerConfig{TaskExtraHosts: want})
	hostCfg := map[string]any{}
	backend.applyTaskExtraHosts(hostCfg)
	got, ok := hostCfg["ExtraHosts"].([]string)
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("ExtraHosts = %#v, want %#v", got, want)
	}
}

func TestApplyTaskExtraHostsEmpty(t *testing.T) {
	backend := NewDockerBackend(DockerConfig{})
	hostCfg := map[string]any{}
	backend.applyTaskExtraHosts(hostCfg)
	if _, ok := hostCfg["ExtraHosts"]; ok {
		t.Fatal("ExtraHosts must be omitted when unset")
	}
}

func TestEnsureTaskStateCaptureEmitsExtraHosts(t *testing.T) {
	fake := &captureDocker{}
	backend, _ := newCaptureBackend(t, fake, "artex:8788")
	want := []string{"host.docker.internal:host-gateway", "db.test:192.0.2.10"}
	backend.cfg.TaskExtraHosts = want
	tc := &taskContainers{taskID: "extra-hosts"}
	backend.tasks[tc.taskID] = tc

	if _, err := backend.ensureTaskStateCapture(context.Background(), tc, nil, nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.proxyExtraHosts) != 1 || !reflect.DeepEqual(fake.proxyExtraHosts[0], want) {
		t.Fatalf("proxy ExtraHosts = %v, want %v", fake.proxyExtraHosts, want)
	}
	if len(fake.workers) != 1 || !reflect.DeepEqual(fake.workers[0].ExtraHosts, want) {
		t.Fatalf("worker ExtraHosts = %+v, want %v", fake.workers, want)
	}
}
