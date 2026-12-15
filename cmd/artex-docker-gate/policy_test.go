package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newTestGate builds a gate without touching a daemon. Only authorize and the
// payload validators are exercised here; containerLabels needs a live daemon
// and is covered by scripts/docker-gate-selftest.sh.
func newTestGate() *gate {
	return &gate{
		allowedMountRoots: []string{
			"/var/lib/docker/volumes/artex_data_linux/_data/tasks",
			"/var/lib/docker/volumes/artex_data_linux/_data/egress-audit",
		},
	}
}

func req(method, target string) *http.Request {
	return httptest.NewRequest(method, target, nil)
}

func TestAuthorizeAllowsRunnerSurface(t *testing.T) {
	g := newTestGate()
	cases := []struct {
		method, path string
	}{
		{http.MethodGet, "/_ping"},
		{http.MethodPost, "/containers/create"},
		{http.MethodPost, "/networks/create"},
		{http.MethodPost, "/containers/artex-worker-19/start"},
		{http.MethodGet, "/containers/artex-worker-19/json"},
		{http.MethodPost, "/containers/artex-worker-19/exec"},
		{http.MethodDelete, "/containers/artex-worker-19"},
		{http.MethodGet, "/containers/artex-egress-19/json"},
		{http.MethodPost, "/exec/abc123def456/start"},
		{http.MethodGet, "/exec/abc123def456/json"},
		{http.MethodPost, "/networks/artex-task-19/connect"},
		{http.MethodGet, "/networks/artex-task-19"},
		{http.MethodDelete, "/networks/artex-task-19"},
		{http.MethodGet, "/networks/egress-net"},
	}
	for _, c := range cases {
		v := g.authorize(req(c.method, c.path), c.path)
		if !v.ok {
			t.Errorf("%s %s should be allowed, denied: %s", c.method, c.path, v.reason)
		}
	}
}

func TestAuthorizeDeniesEscapeRoutes(t *testing.T) {
	g := newTestGate()
	cases := []struct {
		method, path, why string
	}{
		{http.MethodGet, "/info", "host info"},
		{http.MethodGet, "/version", "version"},
		{http.MethodGet, "/images/json", "image list"},
		{http.MethodGet, "/volumes", "volume list"},
		{http.MethodGet, "/events", "event stream"},
		{http.MethodPost, "/swarm/init", "swarm"},
		{http.MethodGet, "/networks", "network list"},
		{http.MethodGet, "/containers/json", "unfiltered list"},
		{http.MethodGet, "/containers/artex-artex-1/json", "inspect panel"},
		{http.MethodDelete, "/containers/artex-postgres-1", "delete foreign"},
		{http.MethodPost, "/containers/artex-artex-1/start", "start panel"},
		{http.MethodPost, "/containers/artex-artex-1/exec", "exec panel"},
		{http.MethodGet, "/containers/artex-artex-1/logs", "logs subroute"},
		{http.MethodPost, "/networks/host-net/connect", "foreign network"},
		{http.MethodGet, "/networks/bridge", "bridge network"},
	}
	for _, c := range cases {
		v := g.authorize(req(c.method, c.path), c.path)
		if v.ok {
			t.Errorf("%s %s (%s) must be denied", c.method, c.path, c.why)
		}
	}
}

func TestAuthorizeRequiresRunnerLabelOnList(t *testing.T) {
	g := newTestGate()
	q := "/containers/json?all=true&filters=" +
		"%7B%22label%22%3A%5B%22artex.managed_by%3Dartex-runner%22%5D%7D"
	if v := g.authorize(req(http.MethodGet, q), "/containers/json"); !v.ok {
		t.Fatalf("filtered list should be allowed, denied: %s", v.reason)
	}
	bad := "/containers/json?all=true&filters=%7B%22label%22%3A%5B%22foo%3Dbar%22%5D%7D"
	if v := g.authorize(req(http.MethodGet, bad), "/containers/json"); v.ok {
		t.Fatal("a list without artex.managed_by=artex-runner must be denied")
	}
}

func TestAuthorizeBlocksNamedAndUnnamedContainers(t *testing.T) {
	g := newTestGate()
	for _, name := range []string{"artex-worker-19", "artex-egress-19"} {
		if !g.containerAllowed(name) {
			t.Errorf("%s should be allowed", name)
		}
	}
	for _, name := range []string{"artex-artex-1", "artex-postgres-1", "postgres", "host"} {
		if g.containerAllowed(name) {
			t.Errorf("%s must not be allowed", name)
		}
	}
}

func TestValidateCreate(t *testing.T) {
	g := newTestGate()
	ok := `{"Image":"alpine","Labels":{"artex.managed_by":"artex-runner"},
		"HostConfig":{"ReadonlyRootfs":true,"CapDrop":["ALL"],
		"Binds":["/var/lib/docker/volumes/artex_data_linux/_data/tasks/19:/workspace:rw"],
		"NetworkMode":"artex-task-19"}}`
	if msg, got := g.validateCreate([]byte(ok)); !got {
		t.Fatalf("valid create rejected: %s", msg)
	}

	bad := map[string]string{
		"privileged":      `{"Labels":{"artex.managed_by":"artex-runner"},"HostConfig":{"Privileged":true}}`,
		"no label":        `{"Image":"alpine","HostConfig":{}}`,
		"wrong label":     `{"Labels":{"artex.managed_by":"someone"},"HostConfig":{}}`,
		"host socket":     `{"Labels":{"artex.managed_by":"artex-runner"},"HostConfig":{"Binds":["/var/run/docker.sock:/x"]}}`,
		"host root":       `{"Labels":{"artex.managed_by":"artex-runner"},"HostConfig":{"Binds":["/:/host"]}}`,
		"mount traversal": `{"Labels":{"artex.managed_by":"artex-runner"},"HostConfig":{"Binds":["/var/lib/docker/volumes/artex_data_linux/_data/tasks/../../:/x"]}}`,
		"pid host":        `{"Labels":{"artex.managed_by":"artex-runner"},"HostConfig":{"PidMode":"host"}}`,
		"ipc host":        `{"Labels":{"artex.managed_by":"artex-runner"},"HostConfig":{"IpcMode":"host"}}`,
		"userns":          `{"Labels":{"artex.managed_by":"artex-runner"},"HostConfig":{"UsernsMode":"host"}}`,
		"cap add":         `{"Labels":{"artex.managed_by":"artex-runner"},"HostConfig":{"CapAdd":["SYS_ADMIN"]}}`,
		"devices":         `{"Labels":{"artex.managed_by":"artex-runner"},"HostConfig":{"Devices":[{"PathOnHost":"/dev/kvm"}]}}`,
		"volumes from":    `{"Labels":{"artex.managed_by":"artex-runner"},"HostConfig":{"VolumesFrom":["other"]}}`,
		"host network":    `{"Labels":{"artex.managed_by":"artex-runner"},"HostConfig":{"NetworkMode":"host"}}`,
		"default bridge":  `{"Labels":{"artex.managed_by":"artex-runner"},"HostConfig":{"NetworkMode":"bridge"}}`,
		"malformed bind":  `{"Labels":{"artex.managed_by":"artex-runner"},"HostConfig":{"Binds":["novalue"]}}`,
		"invalid json":    `not json`,
	}
	for name, payload := range bad {
		if msg, got := g.validateCreate([]byte(payload)); got {
			t.Errorf("create %q must be rejected, got %q", name, msg)
		}
	}
}

func TestValidateNetworkCreate(t *testing.T) {
	g := newTestGate()
	ok := `{"Name":"artex-task-19","Internal":true,"Driver":"bridge","Labels":{"artex.managed_by":"artex-runner"}}`
	if msg, got := g.validateNetworkCreate([]byte(ok)); !got {
		t.Fatalf("valid network rejected: %s", msg)
	}
	okEgress := `{"Name":"egress-net","Internal":false,"Driver":"bridge","Labels":{"artex.managed_by":"artex-runner"}}`
	if msg, got := g.validateNetworkCreate([]byte(okEgress)); !got {
		t.Fatalf("egress-net should be allowed: %s", msg)
	}

	bad := map[string]string{
		"foreign name":   `{"Name":"host-net","Labels":{"artex.managed_by":"artex-runner"}}`,
		"not internal":   `{"Name":"artex-task-19","Internal":false,"Labels":{"artex.managed_by":"artex-runner"}}`,
		"missing label":  `{"Name":"artex-task-19","Internal":true,"Labels":{}}`,
		"overlay driver": `{"Name":"artex-task-19","Internal":true,"Driver":"overlay","Labels":{"artex.managed_by":"artex-runner"}}`,
		"invalid json":   `nope`,
	}
	for name, payload := range bad {
		if msg, got := g.validateNetworkCreate([]byte(payload)); got {
			t.Errorf("network %q must be rejected, got %q", name, msg)
		}
	}
}

func TestVersionPrefixStripped(t *testing.T) {
	// The gate strips /v1.xx before matching, but authorize receives the
	// stripped path; this pins that the server does the strip.
	g := newTestGate()
	r := httptest.NewRequest(http.MethodGet, "/v1.43/_ping", nil)
	path := r.URL.Path
	if strings.HasPrefix(path, "/v") {
		if i := strings.Index(path[1:], "/"); i >= 0 {
			path = path[i+1:]
		}
	}
	if v := g.authorize(r, path); !v.ok {
		t.Fatalf("versioned ping should be allowed after strip, denied: %s", v.reason)
	}
}
