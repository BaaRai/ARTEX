// This file tests how the Docker backend finds the storage behind the task data
// roots when the runner runs in a container, and how it mounts task paths from
// that storage. It also holds the fake Docker Engine that those tests share.
package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

// isSelfInspect reports whether r asks the engine for the runner's own container,
// which the runner looks up by hostname before it resolves its data roots. Fakes
// answer it with 404 to model a runner that runs on the host.
func isSelfInspect(r *http.Request) bool {
	host, err := os.Hostname()
	if err != nil || host == "" {
		return false
	}
	return r.Method == http.MethodGet && r.URL.Path == "/containers/"+host+"/json"
}

// dataRootEngine is a Docker Engine fake for the task data-root tests. It
// describes the runner's own container from selfMounts and selfHostMounts,
// reports apiVersion from /version, and accepts the network and container calls
// that ensureTask makes. It records each create body and each DELETE received.
type dataRootEngine struct {
	mu             sync.Mutex
	selfCode       int              // status of the self-inspect; 0 means 200
	selfInspects   int              // number of self-inspect calls received
	selfMounts     []mountPair      // Mounts of the runner container
	selfHostMounts []map[string]any // HostConfig.Mounts of the runner container
	apiVersion     string           // ApiVersion reported by /version
	versionCode    int              // status of /version; 0 means 200
	versionBody    string           // raw body of /version when set; replaces the JSON answer
	listed         []map[string]any // entries answered to GET /containers/json
	calls          []string         // "METHOD path" of every request
	creates        []dataRootCreate // create bodies, in request order
	removed        []string         // container ids of every DELETE received, failed or not
	deleteCodes    map[string]int   // status answered to DELETE of an id; 0 or absent means 204
}

// dataRootCreate is the part of a container create body that the data-root tests
// read. Name is the container name from the request query.
type dataRootCreate struct {
	Name       string
	Labels     map[string]string
	HostConfig struct {
		Binds  []string
		Mounts []dataRootMount
	}
}

// dataRootMount is one entry of HostConfig.Mounts in a container create body.
type dataRootMount struct {
	Type          string
	Source        string
	Target        string
	ReadOnly      bool
	VolumeOptions struct {
		NoCopy  bool
		Subpath string
	}
}

// ServeHTTP answers the engine calls of the data-root tests and records them.
func (e *dataRootEngine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls = append(e.calls, r.Method+" "+r.URL.Path)
	switch {
	case isSelfInspect(r):
		e.selfInspects++
		if e.selfCode != 0 && e.selfCode != http.StatusOK {
			w.WriteHeader(e.selfCode)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Mounts":     e.selfMounts,
			"HostConfig": map[string]any{"Mounts": e.selfHostMounts},
		})
	case r.Method == http.MethodGet && r.URL.Path == "/version":
		if e.versionCode != 0 {
			w.WriteHeader(e.versionCode)
			return
		}
		if e.versionBody != "" {
			_, _ = w.Write([]byte(e.versionBody))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"ApiVersion": e.apiVersion})
	case r.Method == http.MethodGet && r.URL.Path == "/containers/json":
		_ = json.NewEncoder(w).Encode(e.listed)
	case r.Method == http.MethodGet && r.URL.Path == "/networks":
		_ = json.NewEncoder(w).Encode([]map[string]any{{
			"Name":   DefaultEgressNet,
			"Driver": "bridge",
			"IPAM":   map[string]any{"Config": []map[string]string{{"Subnet": "172.30.0.0/16", "Gateway": "172.30.0.1"}}},
		}})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/networks/"):
		w.WriteHeader(http.StatusNotFound) // ensureNetwork creates the network
	case r.Method == http.MethodPost && r.URL.Path == "/networks/create":
		_, _ = w.Write([]byte("{}"))
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/connect"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
		var spec dataRootCreate
		_ = json.NewDecoder(r.Body).Decode(&spec)
		spec.Name = r.URL.Query().Get("name")
		e.creates = append(e.creates, spec)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": strings.TrimPrefix(spec.Name, "artex-")})
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/containers/"):
		id := strings.TrimPrefix(r.URL.Path, "/containers/")
		e.removed = append(e.removed, id)
		if code := e.deleteCodes[id]; code != 0 {
			w.WriteHeader(code)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start"):
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

// createdNamed returns the create bodies whose container name starts with prefix,
// in request order.
func (e *dataRootEngine) createdNamed(prefix string) []dataRootCreate {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []dataRootCreate
	for _, c := range e.creates {
		if strings.HasPrefix(c.Name, prefix) {
			out = append(out, c)
		}
	}
	return out
}

// callLog returns a copy of the "METHOD path" of every request received so far.
func (e *dataRootEngine) callLog() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.calls...)
}

// artexDataAt describes a runner whose named volume artex_data is mounted at dir.
// The volume is mounted at its root, so every path below dir is a subpath of it.
func artexDataAt(dir string) []mountPair {
	return []mountPair{{Type: "volume", Name: "artex_data", Source: "/var/lib/docker/volumes/artex_data/_data", Destination: dir}}
}

// newVolumeRunnerEngine returns an engine that honours volume subpaths (API 1.45)
// and describes a runner whose artex_data volume is mounted at dir.
func newVolumeRunnerEngine(dir string) *dataRootEngine {
	return &dataRootEngine{
		apiVersion:     "1.45",
		selfMounts:     artexDataAt(dir),
		selfHostMounts: []map[string]any{{"Target": dir, "VolumeOptions": map[string]any{"Subpath": ""}}},
	}
}

// mountTo returns the mount whose Target is target, and whether one exists.
func mountTo(mounts []dataRootMount, target string) (dataRootMount, bool) {
	for _, m := range mounts {
		if m.Target == target {
			return m, true
		}
	}
	return dataRootMount{}, false
}

// TestDeepestMountTable proves which mount of the runner holds a local path. The
// nearest destination above the path wins, and a destination that only shares a
// name prefix, or is not absolute, never matches.
func TestDeepestMountTable(t *testing.T) {
	volume := mountPair{Type: "volume", Name: "artex_data", Source: "/var/lib/docker/volumes/artex_data/_data", Destination: "/app/data"}
	bind := mountPair{Type: "bind", Source: "/host/tasks", Destination: "/app/data/tasks"}
	for _, tc := range []struct {
		name     string
		mounts   []mountPair
		local    string
		wantDest string
		wantRel  string
		wantOK   bool
	}{
		{"exact destination", []mountPair{bind}, "/app/data/tasks", "/app/data/tasks", ".", true},
		{"parent destination", []mountPair{volume}, "/app/data/tasks", "/app/data", "tasks", true},
		{"deepest mount wins below a volume", []mountPair{volume, bind}, "/app/data/tasks/t1", "/app/data/tasks", "t1", true},
		{"sibling sharing a name prefix", []mountPair{{Destination: "/app/data/tasks2"}}, "/app/data/tasks", "", "", false},
		{"relative destination", []mountPair{{Destination: "app/data"}}, "/app/data/tasks", "", "", false},
		{"empty destination", []mountPair{{Destination: ""}}, "/app/data/tasks", "", "", false},
		{"no mounts", nil, "/app/data/tasks", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			found, rel, ok := deepestMount(tc.mounts, tc.local)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if found.Destination != tc.wantDest {
				t.Fatalf("destination = %q, want %q", found.Destination, tc.wantDest)
			}
			if rel != tc.wantRel {
				t.Fatalf("rel = %q, want %q", rel, tc.wantRel)
			}
		})
	}
}

// TestResolveDataRootTable proves where a task data root lives. An absolute
// configured host path wins without an engine call. Otherwise the runner's own
// mounts decide: a bind gives a host path, a named volume gives the volume with
// the subpath of the root, and a root with no mount is an error.
func TestResolveDataRootTable(t *testing.T) {
	const local = "/app/data/tasks"
	for _, tc := range []struct {
		name           string
		configured     string
		selfCode       int
		selfMounts     []mountPair
		selfHostMounts []map[string]any
		wantInspect    bool
		want           dataRoot
		wantErr        error
	}{
		{
			name:        "absolute configured root wins",
			configured:  "/host/tasks",
			selfMounts:  artexDataAt("/app/data"),
			wantInspect: false,
			want:        dataRoot{hostPath: "/host/tasks"},
		},
		{
			name:        "not containerized uses the configured path",
			configured:  local,
			selfCode:    http.StatusNotFound,
			wantInspect: true,
			want:        dataRoot{hostPath: local},
		},
		{
			name:        "exact bind",
			configured:  local,
			selfMounts:  []mountPair{{Type: "bind", Source: "/opt/artex/data/tasks", Destination: local}},
			wantInspect: true,
			want:        dataRoot{hostPath: "/opt/artex/data/tasks"},
		},
		{
			name:        "parent bind",
			configured:  local,
			selfMounts:  []mountPair{{Type: "bind", Source: "/opt/artex/data", Destination: "/app/data"}},
			wantInspect: true,
			want:        dataRoot{hostPath: "/opt/artex/data/tasks"},
		},
		{
			name:        "parent volume",
			configured:  local,
			selfMounts:  artexDataAt("/app/data"),
			wantInspect: true,
			want:        dataRoot{volume: "artex_data", subpath: "tasks"},
		},
		{
			name:           "volume mounted at the root with a subpath",
			configured:     local,
			selfMounts:     []mountPair{{Type: "volume", Name: "artex_data", Destination: local}},
			selfHostMounts: []map[string]any{{"Target": local, "VolumeOptions": map[string]any{"Subpath": "tasks"}}},
			wantInspect:    true,
			want:           dataRoot{volume: "artex_data", subpath: "tasks"},
		},
		{
			name:        "no mount over the root",
			configured:  local,
			wantInspect: true,
			wantErr:     errUnmountedRoot,
		},
		{
			name:        "self-inspect fails",
			configured:  local,
			selfCode:    http.StatusInternalServerError,
			wantInspect: true,
			wantErr:     ErrDockerUnavailable,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &dataRootEngine{selfCode: tc.selfCode, selfMounts: tc.selfMounts, selfHostMounts: tc.selfHostMounts}
			b := newFakeDockerBackend(t, e)
			b.cfg.WorkspaceRoot = local
			b.cfg.HostWorkspaceRoot = tc.configured
			root, err := b.workspaceDataRoot(context.Background())
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("error = %v, want one wrapping %v", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatalf("workspaceDataRoot: %v", err)
			}
			if root != tc.want {
				t.Fatalf("root = %+v, want %+v", root, tc.want)
			}
			e.mu.Lock()
			inspected := e.selfInspects > 0
			e.mu.Unlock()
			if inspected != tc.wantInspect {
				t.Fatalf("self-inspect received = %v, want %v", inspected, tc.wantInspect)
			}
		})
	}
}

// TestResolveDataRootRetriesAfterEngineError proves that a transient engine error
// is not cached. The next call asks the engine again and succeeds once the engine
// answers.
func TestResolveDataRootRetriesAfterEngineError(t *testing.T) {
	e := &dataRootEngine{selfCode: http.StatusInternalServerError, selfMounts: artexDataAt("/app/data")}
	b := newFakeDockerBackend(t, e)
	b.cfg.WorkspaceRoot, b.cfg.HostWorkspaceRoot = "/app/data/tasks", "/app/data/tasks"
	if _, err := b.workspaceDataRoot(context.Background()); !errors.Is(err, ErrDockerUnavailable) {
		t.Fatalf("first call error = %v, want one wrapping ErrDockerUnavailable", err)
	}
	e.mu.Lock()
	e.selfCode = 0
	e.mu.Unlock()
	root, err := b.workspaceDataRoot(context.Background())
	if err != nil {
		t.Fatalf("second call: %v", err)
	}
	if want := (dataRoot{volume: "artex_data", subpath: "tasks"}); root != want {
		t.Fatalf("second call root = %+v, want %+v", root, want)
	}
}

// TestMountDataHostRootBinds proves that a host-backed root gives one bind per
// mount, with the mode from readOnly, and that the engine is not called.
func TestMountDataHostRootBinds(t *testing.T) {
	e := &dataRootEngine{}
	b := newFakeDockerBackend(t, e)
	root := dataRoot{hostPath: "/opt/artex/tasks"}
	for _, tc := range []struct {
		name     string
		readOnly bool
		want     string
	}{
		{"read-write", false, "/opt/artex/tasks/t1:/workspace:rw"},
		{"read-only", true, "/opt/artex/tasks/t1:/workspace:ro"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hostCfg := map[string]any{}
			if err := b.mountData(context.Background(), hostCfg, root, "t1", "/workspace", tc.readOnly); err != nil {
				t.Fatalf("mountData: %v", err)
			}
			if !reflect.DeepEqual(hostCfg["Binds"], []string{tc.want}) {
				t.Fatalf("Binds = %#v, want [%q]", hostCfg["Binds"], tc.want)
			}
			if _, ok := hostCfg["Mounts"]; ok {
				t.Fatalf("a host-backed root must not add a Mounts entry: %#v", hostCfg["Mounts"])
			}
		})
	}
	if calls := e.callLog(); len(calls) != 0 {
		t.Fatalf("host-backed mounts called the engine: %v", calls)
	}
}

// TestMountDataVolumeRootUsesSubpath proves that a volume-backed root gives one
// volume mount whose subpath is the task directory, on an engine that honours
// subpaths (API 1.45 and later). No bind is added for it.
func TestMountDataVolumeRootUsesSubpath(t *testing.T) {
	want := map[string]any{
		"Type":     "volume",
		"Source":   "artex_data",
		"Target":   "/workspace",
		"ReadOnly": false,
		"VolumeOptions": map[string]any{
			"NoCopy":  true,
			"Subpath": "tasks/t1",
		},
	}
	for _, version := range []string{"1.45", "1.55"} {
		t.Run("API "+version, func(t *testing.T) {
			e := &dataRootEngine{apiVersion: version}
			b := newFakeDockerBackend(t, e)
			hostCfg := map[string]any{}
			root := dataRoot{volume: "artex_data", subpath: "tasks"}
			if err := b.mountData(context.Background(), hostCfg, root, "t1", "/workspace", false); err != nil {
				t.Fatalf("mountData: %v", err)
			}
			mounts, _ := hostCfg["Mounts"].([]map[string]any)
			if len(mounts) != 1 {
				t.Fatalf("Mounts = %#v, want exactly one entry", hostCfg["Mounts"])
			}
			if !reflect.DeepEqual(mounts[0], want) {
				t.Fatalf("Mounts[0] = %#v, want %#v", mounts[0], want)
			}
			if _, ok := hostCfg["Binds"]; ok {
				t.Fatalf("a volume-backed root must not add a bind: %#v", hostCfg["Binds"])
			}
		})
	}
}

// TestMountDataVolumeRootNeedsSubpathEngine proves that a volume-backed root is
// refused on an engine that ignores subpaths. Such an engine would mount the whole
// volume into one task, so mountData returns an error and adds no mount.
func TestMountDataVolumeRootNeedsSubpathEngine(t *testing.T) {
	for _, tc := range []struct {
		name        string
		apiVersion  string
		versionCode int
		versionBody string
	}{
		{"API 1.44", "1.44", 0, ""},
		{"empty version", "", 0, ""},
		{"version unreadable", "1.45", http.StatusInternalServerError, ""},
		{"version body not JSON", "", 0, "<html>not json</html>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &dataRootEngine{apiVersion: tc.apiVersion, versionCode: tc.versionCode, versionBody: tc.versionBody}
			b := newFakeDockerBackend(t, e)
			hostCfg := map[string]any{}
			root := dataRoot{volume: "artex_data", subpath: "tasks"}
			if err := b.mountData(context.Background(), hostCfg, root, "t1", "/workspace", false); err == nil {
				t.Fatal("mountData accepted a volume root without subpath support")
			}
			if _, ok := hostCfg["Mounts"]; ok {
				t.Fatalf("a refused volume root added a mount: %#v", hostCfg["Mounts"])
			}
		})
	}
}

// TestMountDataRefusesPathsOutsideTheRoot proves that rel must name a path below
// the root for both kinds of root. The root itself, a parent, an absolute path and
// the empty path are refused before the engine is asked anything.
func TestMountDataRefusesPathsOutsideTheRoot(t *testing.T) {
	roots := map[string]dataRoot{
		"host root":   {hostPath: "/opt/artex/tasks"},
		"volume root": {volume: "artex_data", subpath: "tasks"},
	}
	for kind, root := range roots {
		for _, rel := range []string{"", ".", "..", "../x", "/abs"} {
			t.Run(kind+" "+rel, func(t *testing.T) {
				e := &dataRootEngine{apiVersion: "1.45"}
				b := newFakeDockerBackend(t, e)
				hostCfg := map[string]any{}
				if err := b.mountData(context.Background(), hostCfg, root, rel, "/workspace", false); err == nil {
					t.Fatalf("mountData accepted rel %q", rel)
				}
				if len(hostCfg) != 0 {
					t.Fatalf("a refused rel changed the host config: %#v", hostCfg)
				}
				if calls := e.callLog(); len(calls) != 0 {
					t.Fatalf("a refused rel called the engine: %v", calls)
				}
			})
		}
	}
}

// TestStaleDataMountTable proves which recovered /workspace mounts come from other
// storage than the current root. The kind of the mount and the volume name are
// compared. A container with no /workspace mount is never stale.
func TestStaleDataMountTable(t *testing.T) {
	volume := dataRoot{volume: "artex_data", subpath: "tasks"}
	host := dataRoot{hostPath: "/opt/artex/tasks"}
	workspaceVolume := func(name string) mountPair {
		return mountPair{Type: "volume", Name: name, Destination: "/workspace"}
	}
	workspaceBind := mountPair{Type: "bind", Source: "/opt/artex/tasks", Destination: "/workspace"}
	for _, tc := range []struct {
		name   string
		root   dataRoot
		mounts []mountPair
		want   bool
	}{
		{"volume root, same volume", volume, []mountPair{workspaceVolume("artex_data")}, false},
		{"volume root, other volume", volume, []mountPair{workspaceVolume("other")}, true},
		{"volume root, bind", volume, []mountPair{workspaceBind}, true},
		{"host root, bind", host, []mountPair{workspaceBind}, false},
		{"host root, volume", host, []mountPair{workspaceVolume("artex_data")}, true},
		{"no workspace mount", volume, []mountPair{{Type: "bind", Source: "/x", Destination: "/audit"}}, false},
		{"no mounts at all", host, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := staleDataMount(tc.mounts, "/workspace", tc.root); got != tc.want {
				t.Fatalf("staleDataMount = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestEnsureTaskMountsTaskDirectoriesFromVolumeSubpaths is the end-to-end proof
// that a runner on a named volume gives each task container only its own
// directory. The worker mounts tasks/t1 of the volume at /workspace, and the proxy
// mounts egress-audit/t1 at /audit. No bind targets /workspace.
func TestEnsureTaskMountsTaskDirectoriesFromVolumeSubpaths(t *testing.T) {
	base := t.TempDir()
	ws := base + "/run/tasks"
	audit := base + "/run/egress-audit"
	for _, dir := range []string{ws, audit} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	e := newVolumeRunnerEngine(base + "/run")
	b := newFakeDockerBackend(t, e)
	b.cfg.WorkspaceRoot, b.cfg.HostWorkspaceRoot = ws, ws
	b.cfg.AuditRoot, b.cfg.HostAuditRoot = audit, audit

	if _, err := b.ensureTask(context.Background(), "t1", nil, nil, nil); err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	workers := e.createdNamed("artex-worker-")
	if len(workers) != 1 {
		t.Fatalf("worker creates = %d, want 1", len(workers))
	}
	for _, bind := range workers[0].HostConfig.Binds {
		if strings.Contains(bind, ":/workspace:") {
			t.Fatalf("worker bind %q targets /workspace", bind)
		}
	}
	mount, ok := mountTo(workers[0].HostConfig.Mounts, "/workspace")
	if !ok {
		t.Fatalf("worker has no /workspace mount: %+v", workers[0].HostConfig.Mounts)
	}
	if mount.Type != "volume" || mount.Source != "artex_data" || mount.VolumeOptions.Subpath != "tasks/t1" {
		t.Fatalf("worker /workspace mount = %+v, want volume artex_data at subpath tasks/t1", mount)
	}
	proxies := e.createdNamed("artex-egress-")
	if len(proxies) != 1 {
		t.Fatalf("proxy creates = %d, want 1", len(proxies))
	}
	audited, ok := mountTo(proxies[0].HostConfig.Mounts, "/audit")
	if !ok {
		t.Fatalf("proxy has no /audit mount: %+v", proxies[0].HostConfig.Mounts)
	}
	if audited.Type != "volume" || audited.Source != "artex_data" || audited.VolumeOptions.Subpath != "egress-audit/t1" {
		t.Fatalf("proxy /audit mount = %+v, want volume artex_data at subpath egress-audit/t1", audited)
	}
}

// TestEnsureTaskRefusesVolumeRootWithoutSubpathEngine proves that a task is not
// started on an engine that ignores volume subpaths. No worker container is
// created, so no task container sees the whole volume.
func TestEnsureTaskRefusesVolumeRootWithoutSubpathEngine(t *testing.T) {
	base := t.TempDir()
	ws := base + "/run/tasks"
	audit := base + "/run/egress-audit"
	for _, dir := range []string{ws, audit} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	e := newVolumeRunnerEngine(base + "/run")
	e.apiVersion = "1.44"
	b := newFakeDockerBackend(t, e)
	b.cfg.WorkspaceRoot, b.cfg.HostWorkspaceRoot = ws, ws
	b.cfg.AuditRoot, b.cfg.HostAuditRoot = audit, audit

	if _, err := b.ensureTask(context.Background(), "t1", nil, nil, nil); err == nil {
		t.Fatal("ensureTask started a task on an engine without volume subpaths")
	}
	if workers := e.createdNamed("artex-worker-"); len(workers) != 0 {
		t.Fatalf("worker created on an engine without volume subpaths: %+v", workers)
	}
}

// listedContainer returns one entry of the GET /containers/json answer for a
// runner-managed container. The entry carries the runner label and the given
// labels. A nil mounts leaves the Mounts key out, as an engine does for a
// container with no mounts.
func listedContainer(id string, labels map[string]string, mounts []map[string]any) map[string]any {
	labels[LabelManagedBy] = ManagedByRunner
	entry := map[string]any{"Id": id, "State": "exited", "Labels": labels}
	if mounts != nil {
		entry["Mounts"] = mounts
	}
	return entry
}

// workspaceBindOver returns a bind mount of /workspace from source. It models a
// worker or MCP container created before the runner shared the panel's volume.
func workspaceBindOver(source string) []map[string]any {
	return []map[string]any{{"Type": "bind", "Source": source, "Destination": "/workspace"}}
}

// workspaceArtexDataMount returns a mount of /workspace from the artex_data volume.
// It models a container created by a runner that shares the panel's volume.
func workspaceArtexDataMount() []map[string]any {
	return []map[string]any{{"Type": "volume", "Name": "artex_data", "Destination": "/workspace"}}
}

// TestRecoverMarksWorkerOnOtherWorkspaceStorageStale proves that Recover marks a
// recovered worker whose /workspace comes from a host bind while the runner uses
// the volume, and leaves the worker container in place for the task's next command
// to replace. A worker on the same volume, and a worker with no mounts, are not
// marked and keep their ids.
func TestRecoverMarksWorkerOnOtherWorkspaceStorageStale(t *testing.T) {
	e := newVolumeRunnerEngine("/app/data")
	workerLabels := func(task string) map[string]string {
		return map[string]string{LabelTask: task, LabelComponent: ComponentWorker}
	}
	e.listed = []map[string]any{
		listedContainer("w-bind", workerLabels("t1"), workspaceBindOver("/srv/old/tasks/t1")),
		listedContainer("w-volume", workerLabels("t2"), workspaceArtexDataMount()),
		listedContainer("w-nomounts", workerLabels("t3"), nil),
	}
	b := newFakeDockerBackend(t, e)
	b.cfg.WorkspaceRoot, b.cfg.HostWorkspaceRoot = "/app/data/tasks", "/app/data/tasks"
	b.cfg.AuditRoot, b.cfg.HostAuditRoot = "/app/data/egress-audit", "/app/data/egress-audit"

	if n, err := b.Recover(context.Background()); err != nil || n != 3 {
		t.Fatalf("Recover = %d, %v, want 3 tasks", n, err)
	}
	for _, tc := range []struct {
		task  string
		id    string
		stale bool
	}{
		{"t1", "w-bind", true},
		{"t2", "w-volume", false},
		{"t3", "w-nomounts", false},
	} {
		got := b.tasks[tc.task]
		if got == nil {
			t.Fatalf("task %s was not recovered", tc.task)
		}
		if got.workerID != tc.id {
			t.Fatalf("task %s workerID = %q, want %q", tc.task, got.workerID, tc.id)
		}
		if got.workerStale != tc.stale {
			t.Fatalf("task %s workerStale = %v, want %v", tc.task, got.workerStale, tc.stale)
		}
	}
	e.mu.Lock()
	removed := append([]string(nil), e.removed...)
	e.mu.Unlock()
	if len(removed) != 0 {
		t.Fatalf("Recover removed containers %v, want none: the next command replaces a stale worker", removed)
	}
}

// newStaleWorkerTask returns a backend on a volume-backed runner, with one task
// whose worker is marked stale. The stale worker id is old-worker. The task
// directories exist on the host, so ensureTask can create the task containers.
func newStaleWorkerTask(t *testing.T) (*dataRootEngine, *DockerBackend, *taskContainers) {
	t.Helper()
	base := t.TempDir()
	ws := base + "/run/tasks"
	audit := base + "/run/egress-audit"
	for _, dir := range []string{ws, audit} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	e := newVolumeRunnerEngine(base + "/run")
	b := newFakeDockerBackend(t, e)
	b.cfg.WorkspaceRoot, b.cfg.HostWorkspaceRoot = ws, ws
	b.cfg.AuditRoot, b.cfg.HostAuditRoot = audit, audit
	tc := &taskContainers{taskID: "t1", netName: b.cfg.TaskNetPrefix + "t1", workerID: "old-worker", workerStale: true}
	b.tasks["t1"] = tc
	return e, b, tc
}

// TestEnsureTaskReplacesStaleWorkerOnVolumeRoot proves that the task's next command
// removes a stale worker before it creates a new one. The new worker mounts only
// the task directory of the volume, and the stale mark and the old id are cleared.
func TestEnsureTaskReplacesStaleWorkerOnVolumeRoot(t *testing.T) {
	e, b, tc := newStaleWorkerTask(t)
	if _, err := b.ensureTask(context.Background(), "t1", nil, nil, nil); err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	calls := e.callLog()
	deleteAt := slices.Index(calls, "DELETE /containers/old-worker")
	if deleteAt < 0 {
		t.Fatalf("the stale worker was not removed; requests = %v", calls)
	}
	if createAt := slices.Index(calls, "POST /containers/create"); createAt < deleteAt {
		t.Fatalf("a container was created before the stale worker was removed: %v", calls)
	}
	workers := e.createdNamed("artex-worker-")
	if len(workers) != 1 {
		t.Fatalf("worker creates = %d, want 1", len(workers))
	}
	mount, ok := mountTo(workers[0].HostConfig.Mounts, "/workspace")
	if !ok {
		t.Fatalf("new worker has no /workspace mount: %+v", workers[0].HostConfig.Mounts)
	}
	if mount.Type != "volume" || mount.Source != "artex_data" || mount.VolumeOptions.Subpath != "tasks/t1" {
		t.Fatalf("new worker /workspace mount = %+v, want volume artex_data at subpath tasks/t1", mount)
	}
	if tc.workerStale {
		t.Fatal("workerStale is still set after the stale worker was replaced")
	}
	if tc.workerID != "worker-t1" {
		t.Fatalf("workerID = %q, want the new worker id worker-t1", tc.workerID)
	}
}

// TestEnsureTaskRetriesStaleWorkerRemoval proves that a failed removal of a stale
// worker stops the task command before any container is created. The mark and the
// old id stay, so the next command retries the removal and replaces the worker.
func TestEnsureTaskRetriesStaleWorkerRemoval(t *testing.T) {
	e, b, tc := newStaleWorkerTask(t)
	e.mu.Lock()
	e.deleteCodes = map[string]int{"old-worker": http.StatusInternalServerError}
	e.mu.Unlock()
	if _, err := b.ensureTask(context.Background(), "t1", nil, nil, nil); err == nil {
		t.Fatal("ensureTask succeeded although the stale worker could not be removed")
	}
	if workers := e.createdNamed("artex-worker-"); len(workers) != 0 {
		t.Fatalf("a worker was created after a failed removal: %+v", workers)
	}
	if !tc.workerStale || tc.workerID != "old-worker" {
		t.Fatalf("after failed removal workerStale = %v, workerID = %q; want true and old-worker", tc.workerStale, tc.workerID)
	}
	e.mu.Lock()
	delete(e.deleteCodes, "old-worker")
	e.mu.Unlock()
	if _, err := b.ensureTask(context.Background(), "t1", nil, nil, nil); err != nil {
		t.Fatalf("retry ensureTask: %v", err)
	}
	if workers := e.createdNamed("artex-worker-"); len(workers) != 1 {
		t.Fatalf("worker creates after retry = %d, want 1", len(workers))
	}
	if tc.workerStale || tc.workerID != "worker-t1" {
		t.Fatalf("after retry workerStale = %v, workerID = %q; want false and worker-t1", tc.workerStale, tc.workerID)
	}
}

// TestRecoverMarksMCPOnOtherWorkspaceStorageStale proves that Recover records a
// stale MCP container with an empty fingerprint, so that the next MCP call sees a
// fingerprint mismatch and replaces it. An MCP container on the runner's own volume
// keeps its fingerprint.
func TestRecoverMarksMCPOnOtherWorkspaceStorageStale(t *testing.T) {
	e := newVolumeRunnerEngine("/app/data")
	mcpLabels := func(task, fingerprint string) map[string]string {
		return map[string]string{LabelTask: task, LabelComponent: componentMCP, labelMCPName: "fixture", labelMCPConfig: fingerprint}
	}
	e.listed = []map[string]any{
		listedContainer("mcp-bind", mcpLabels("t1", "fp-bind"), workspaceBindOver("/srv/old/tasks/t1")),
		listedContainer("mcp-volume", mcpLabels("t2", "fp-volume"), workspaceArtexDataMount()),
	}
	b := newFakeDockerBackend(t, e)
	b.cfg.WorkspaceRoot, b.cfg.HostWorkspaceRoot = "/app/data/tasks", "/app/data/tasks"
	b.cfg.AuditRoot, b.cfg.HostAuditRoot = "/app/data/egress-audit", "/app/data/egress-audit"

	if n, err := b.Recover(context.Background()); err != nil || n != 2 {
		t.Fatalf("Recover = %d, %v, want 2 tasks", n, err)
	}
	stale := b.tasks["t1"].mcps["fixture"]
	if stale == nil || stale.id != "mcp-bind" {
		t.Fatalf("stale MCP of t1 = %+v, want container mcp-bind recorded", stale)
	}
	if stale.fingerprint != "" {
		t.Fatalf("stale MCP fingerprint = %q, want empty so that ensureMCP replaces it", stale.fingerprint)
	}
	current := b.tasks["t2"].mcps["fixture"]
	if current == nil || current.id != "mcp-volume" || current.fingerprint != "fp-volume" {
		t.Fatalf("MCP of t2 = %+v, want container mcp-volume with fingerprint fp-volume", current)
	}
	e.mu.Lock()
	removed := append([]string(nil), e.removed...)
	e.mu.Unlock()
	if len(removed) != 0 {
		t.Fatalf("Recover removed containers %v, want none", removed)
	}
}

// TestEnsureMCPMountsTaskDirectoryFromVolumeSubpath proves that the MCP container of
// a task on a volume-backed runner mounts only the task directory of the volume at
// /workspace. No bind of /workspace is added. The check calls ensureMCP directly,
// because the full MCP call also starts the task network, worker and proxy.
func TestEnsureMCPMountsTaskDirectoryFromVolumeSubpath(t *testing.T) {
	base := t.TempDir()
	ws := base + "/run/tasks"
	audit := base + "/run/egress-audit"
	for _, dir := range []string{ws, audit} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	e := newVolumeRunnerEngine(base + "/run")
	b := newFakeDockerBackend(t, e)
	b.cfg.WorkspaceRoot, b.cfg.HostWorkspaceRoot = ws, ws
	b.cfg.AuditRoot, b.cfg.HostAuditRoot = audit, audit
	profile := MCPProfile{Image: "test:local", Command: "/usr/bin/python3", MemoryMiB: 256}
	b.cfg.MCPProfiles = map[string]MCPProfile{"fixture": profile}
	tc := &taskContainers{taskID: "t1", netName: b.cfg.TaskNetPrefix + "t1"}
	m := &mcpContainer{}
	tc.mcps = map[string]*mcpContainer{"fixture": m}
	b.tasks["t1"] = tc

	id, err := b.ensureMCP(context.Background(), tc, "fixture", m, profile, 0)
	if err != nil {
		t.Fatalf("ensureMCP: %v", err)
	}
	creates := e.createdNamed(mcpContainerName("t1", "fixture"))
	if len(creates) != 1 {
		t.Fatalf("MCP creates = %d, want 1", len(creates))
	}
	for _, bind := range creates[0].HostConfig.Binds {
		if strings.Contains(bind, ":/workspace:") {
			t.Fatalf("MCP bind %q targets /workspace", bind)
		}
	}
	mount, ok := mountTo(creates[0].HostConfig.Mounts, "/workspace")
	if !ok {
		t.Fatalf("MCP container has no /workspace mount: %+v", creates[0].HostConfig.Mounts)
	}
	if mount.Type != "volume" || mount.Source != "artex_data" || mount.VolumeOptions.Subpath != "tasks/t1" {
		t.Fatalf("MCP /workspace mount = %+v, want volume artex_data at subpath tasks/t1", mount)
	}
	if m.id != id {
		t.Fatalf("recorded MCP id = %q, want %q", m.id, id)
	}
}

// TestHostPathForDestTable proves which host path a runner destination maps to. A
// bind at the destination or above it gives its source with the rest of the path.
// A nearer volume hides a bind above it, and a missing mount or a runner that is
// not in a container gives no host path.
func TestHostPathForDestTable(t *testing.T) {
	for _, tc := range []struct {
		name       string
		selfCode   int
		selfMounts []mountPair
		dest       string
		want       string
	}{
		{"exact bind", 0, []mountPair{{Type: "bind", Source: "/opt/artex/tasks", Destination: "/app/data/tasks"}}, "/app/data/tasks", "/opt/artex/tasks"},
		{"parent bind", 0, []mountPair{{Type: "bind", Source: "/host/data", Destination: "/app/data"}}, "/app/data/tasks", "/host/data/tasks"},
		{"volume nearer than a bind", 0, []mountPair{{Type: "bind", Source: "/host/data", Destination: "/app/data"}, {Type: "volume", Name: "artex_data", Destination: "/app/data/tasks"}}, "/app/data/tasks/t1", ""},
		{"no mount", 0, nil, "/app/data/tasks", ""},
		{"self-inspect not found", http.StatusNotFound, nil, "/app/data/tasks", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &dataRootEngine{selfCode: tc.selfCode, selfMounts: tc.selfMounts}
			b := newFakeDockerBackend(t, e)
			if got := b.hostPathForDest(context.Background(), tc.dest); got != tc.want {
				t.Fatalf("hostPathForDest(%q) = %q, want %q", tc.dest, got, tc.want)
			}
		})
	}
}

// TestComposeDesktopRunnerSharesTheDataVolume fails when the desktop overlay stops
// sharing the panel's data volume with the runner. The runner must mount the same
// volume at /app/data, keep the engine socket, and must not bind a host path over
// the task directories. The panel mounts the same volume.
func TestComposeDesktopRunnerSharesTheDataVolume(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker CLI not available")
	}
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "ARTEX_DOCKER_SOCK=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "POSTGRES_PASSWORD=test", "ARTEX_RUNNER_TOKEN=testtoken")
	cmd := exec.Command("docker", "compose", "-f", "../docker-compose.yml", "-f", "../docker-compose.desktop.yml", "config", "--format", "json")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose config failed: %v\n%s", err, out)
	}
	var cfg desktopComposeProject
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatalf("unmarshal compose json: %v", err)
	}
	runner, ok := cfg.Services["artex-runner"]
	if !ok {
		t.Fatal("compose has no artex-runner service")
	}
	if !hasComposeMount(runner.Volumes, "data", "/app/data") {
		t.Fatalf("artex-runner does not mount the data volume at /app/data: %+v", runner.Volumes)
	}
	if !hasComposeMount(runner.Volumes, "/var/run/docker.sock", "/var/run/docker.sock") {
		t.Fatalf("artex-runner lost the engine socket mount: %+v", runner.Volumes)
	}
	for _, v := range runner.Volumes {
		if v.Target == "/app/data/tasks" || v.Target == "/app/data/egress-audit" {
			t.Fatalf("artex-runner binds %s over the task data: %+v", v.Target, v)
		}
	}
	if !hasComposeMount(cfg.Services["artex"].Volumes, "data", "/app/data") {
		t.Fatalf("artex does not mount the data volume at /app/data: %+v", cfg.Services["artex"].Volumes)
	}
}

// desktopComposeProject is the part of the rendered desktop overlay that the
// data-volume test reads.
type desktopComposeProject struct {
	Services map[string]struct {
		Volumes []composeVolume `json:"volumes"`
	} `json:"services"`
}

// composeVolume is one service volume entry of the rendered compose project.
type composeVolume struct {
	Type   string `json:"type"`
	Source string `json:"source"`
	Target string `json:"target"`
}

// hasComposeMount reports whether volumes holds a mount with the given source and
// target.
func hasComposeMount(volumes []composeVolume, source, target string) bool {
	for _, v := range volumes {
		if v.Source == source && v.Target == target {
			return true
		}
	}
	return false
}
