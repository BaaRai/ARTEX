package sandbox

import (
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
