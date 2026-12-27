package sandbox

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func TestTaskBridgeHostIsolation(t *testing.T) {
	const ipv4 = "com.docker.network.bridge.gateway_mode_ipv4"
	const inhibit = "com.docker.network.bridge.inhibit_ipv4"
	const ipv6 = "com.docker.network.bridge.gateway_mode_ipv6"
	for _, tc := range []struct {
		name                                                                    string
		internal, existing, conflict, unsupported, dualStack, isolated, wantErr bool
		dropCreatedOptions                                                      bool
		podman, allowUnisolatedPodman                                           bool
		wantCreates                                                             int
		wantDeletes                                                             int
	}{
		{name: "create", internal: true, wantCreates: 1},
		{name: "ordinary egress", wantCreates: 1},
		{name: "reuse isolated", internal: true, existing: true, isolated: true, wantCreates: 0},
		{name: "legacy bridge", internal: true, existing: true, wantErr: true, wantCreates: 0},
		{name: "conflicting legacy bridge", internal: true, conflict: true, wantErr: true, wantCreates: 1},
		{name: "conflicting isolated bridge", internal: true, conflict: true, isolated: true, wantCreates: 1},
		{name: "unisolated IPv6 gateway", internal: true, existing: true, isolated: true, dualStack: true, wantErr: true, wantCreates: 0},
		{name: "unsupported daemon", internal: true, unsupported: true, wantErr: true, wantCreates: 1},
		// A daemon that returns 201 Created while silently dropping Docker's
		// bridge isolation options must fail closed on the first exec and clean
		// up the newly created unisolated network.
		{name: "created_network_dropped_options_rejected", internal: true, dropCreatedOptions: true, wantErr: true, wantCreates: 1, wantDeletes: 1},
		// Podman accepts-but-ignores Docker's com.docker.network.bridge.*
		// options, so fail closed by default unless the operator explicitly
		// opts in via AllowUnisolatedPodmanBridge.
		{name: "podman_fails_closed_by_default", internal: true, podman: true, wantErr: true, wantCreates: 0},
		{name: "podman_existing_fails_closed_by_default", internal: true, existing: true, podman: true, wantErr: true, wantCreates: 0},
		{name: "podman_explicit_opt_in", internal: true, podman: true, allowUnisolatedPodman: true, wantCreates: 1},
		{name: "podman_existing_explicit_opt_in", internal: true, existing: true, podman: true, allowUnisolatedPodman: true, wantCreates: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			exists := tc.existing
			createdInternal := tc.internal
			createdLabels := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "fixture"}
			createdOpts := map[string]string{}
			if tc.isolated {
				createdOpts[ipv4] = "isolated"
				createdOpts[inhibit] = "true"
			}
			creates := 0
			deletes := 0
			cfg := DockerConfig{AllowUnisolatedPodmanBridge: tc.allowUnisolatedPodman}
			backend := newFakeDockerBackendWithConfig(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Path == "/_ping" {
					if tc.podman {
						w.Header().Set("Libpod-Api-Version", "6.2.1")
					}
					w.Write([]byte("OK"))
					return
				}
				mu.Lock()
				defer mu.Unlock()
				switch r.Method {
				case http.MethodGet:
					if !exists {
						http.NotFound(w, r)
						return
					}
					json.NewEncoder(w).Encode(map[string]any{
						"Driver":     "bridge",
						"Internal":   createdInternal,
						"EnableIPv6": tc.dualStack,
						"Options":    createdOpts,
						"Labels":     createdLabels,
					})
				case http.MethodPost:
					creates++
					var spec struct {
						Driver   string
						Internal bool
						Labels   map[string]string
						Options  map[string]string
					}
					if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
						t.Error(err)
					}
					if spec.Internal != tc.internal || spec.Driver != "bridge" {
						t.Error("wrong network type")
					}
					if tc.internal && !tc.podman && (spec.Options[ipv4] != "isolated" || spec.Options[inhibit] != "true" || spec.Options[ipv6] != "isolated") {
						t.Error("missing task bridge gateway isolation")
					}
					if tc.internal && tc.podman && len(spec.Options) != 0 {
						t.Error("podman must omit Docker bridge isolation options")
					}
					if !tc.internal && len(spec.Options) != 0 {
						t.Error("egress network should keep its default routing")
					}
					if tc.conflict {
						exists = true
						w.WriteHeader(http.StatusConflict)
						return
					}
					if tc.unsupported {
						http.Error(w, "unsupported option", http.StatusBadRequest)
						return
					}
					exists = true
					createdInternal = spec.Internal
					createdLabels = spec.Labels
					if tc.dropCreatedOptions {
						createdOpts = map[string]string{}
					} else {
						createdOpts = spec.Options
					}
					w.WriteHeader(http.StatusCreated)
				case http.MethodDelete:
					if strings.HasPrefix(r.URL.Path, "/networks/") {
						deletes++
						exists = false
						w.WriteHeader(http.StatusNoContent)
						return
					}
					http.NotFound(w, r)
				}
			}))
			taskID := "fixture"
			if !tc.internal {
				taskID = ""
			}
			err := backend.ensureNetwork(t.Context(), "test-net", tc.internal, taskID)
			if (err != nil) != tc.wantErr {
				t.Errorf("want error %t, got %v", tc.wantErr, err)
			}
			if creates != tc.wantCreates {
				t.Errorf("unexpected create count %d, want %d", creates, tc.wantCreates)
			}
			if deletes != tc.wantDeletes {
				t.Errorf("unexpected delete count %d, want %d", deletes, tc.wantDeletes)
			}
		})
	}
}

func fakeIsolatedBridgeOptions() map[string]string {
	return map[string]string{
		"com.docker.network.bridge.gateway_mode_ipv4": "isolated",
		"com.docker.network.bridge.gateway_mode_ipv6": "isolated",
		"com.docker.network.bridge.inhibit_ipv4":      "true",
	}
}
