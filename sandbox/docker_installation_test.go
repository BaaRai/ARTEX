package sandbox

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// testInstallation is the installation that tests give their backend.
const testInstallation = "installation-a"

// sharedDaemon lists fixed containers and networks, answers inspects by name
// and records what is removed. It refuses creates.
type sharedDaemon struct {
	containers, networks []map[string]any
	inspect              map[string]map[string]string // labels by container name
	self                 []map[string]any             // mounts of any other container
	selfCode             int

	mu      sync.Mutex
	removed []string
}

func (d *sharedDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/json")
	switch {
	case r.Method == http.MethodDelete:
		d.mu.Lock()
		d.removed = append(d.removed, r.URL.Path)
		d.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case r.Method != http.MethodGet:
		http.Error(w, "unexpected "+r.Method, http.StatusBadRequest)
	case r.URL.Path == "/containers/json":
		_ = json.NewEncoder(w).Encode(d.containers)
	case r.URL.Path == "/networks":
		_ = json.NewEncoder(w).Encode(d.networks)
	case strings.HasPrefix(r.URL.Path, "/networks/"):
		for _, n := range d.networks {
			if n["Name"] == strings.TrimPrefix(r.URL.Path, "/networks/") {
				_ = json.NewEncoder(w).Encode(n)
				return
			}
		}
		http.NotFound(w, r)
	case d.inspect[name] != nil:
		_ = json.NewEncoder(w).Encode(map[string]any{"Id": "id-of-" + name, "Config": map[string]any{"Labels": d.inspect[name]}})
	case fixedNameInspect(r):
		http.NotFound(w, r)
	case d.selfCode != 0:
		w.WriteHeader(d.selfCode)
	default:
		_ = json.NewEncoder(w).Encode(map[string]any{"Mounts": d.self})
	}
}

// ownedBy labels an object of a task; installation "" is one from before the label.
func ownedBy(installation, task, component string) map[string]string {
	l := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: task, LabelComponent: component}
	if installation != "" {
		l[LabelInstallation] = installation
	}
	return l
}

// fixedNameInspect reports an inspect of the fixed name of a worker or proxy,
// which a real engine answers with 404 while nothing holds the name.
func fixedNameInspect(r *http.Request) bool {
	return r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/json") &&
		(strings.HasPrefix(r.URL.Path, "/containers/artex-egress-") || strings.HasPrefix(r.URL.Path, "/containers/artex-worker-"))
}

// writeHolder answers such an inspect with a container of testInstallation.
func writeHolder(w http.ResponseWriter, id string) {
	_ = json.NewEncoder(w).Encode(map[string]any{"Id": id, "Config": map[string]any{
		"Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelInstallation: testInstallation}}})
}

func TestInstallationID(t *testing.T) {
	compose := func(host string) *sharedDaemon {
		return &sharedDaemon{self: []map[string]any{
			{"Type": "bind", "Source": host + "/tasks", "Destination": DefaultWorkspaceRoot},
			{"Type": "bind", "Source": host + "/egress-audit", "Destination": DefaultAuditRoot},
		}}
	}
	id := func(d *sharedDaemon, cfg DockerConfig) string {
		t.Helper()
		b := newFakeDockerBackendWithConfig(t, cfg, d)
		b.installID = ""
		got, err := b.installationID(t.Context())
		if err != nil || got == "" {
			t.Fatalf("installationID = %q, %v", got, err)
		}
		// Discovering the host roots for a bind must not change it.
		b.resolveHostWorkspaceRoot(t.Context())
		b.resolveHostAuditRoot(t.Context())
		b.installID = ""
		if again, err := b.installationID(t.Context()); err != nil || again != got {
			t.Fatalf("installationID after the host roots are known = %q, %v, want %q", again, err, got)
		}
		return got
	}
	a := id(compose("/srv/a/data"), DockerConfig{})
	if again := id(compose("/srv/a/data"), DockerConfig{}); again != a {
		t.Errorf("a restarted runner has the ID %s, want %s", again, a)
	}
	if b := id(compose("/srv/b/data"), DockerConfig{}); b == a {
		t.Error("two data directories have one ID")
	}
	if set := id(&sharedDaemon{}, DockerConfig{HostWorkspaceRoot: "/srv/a/data/tasks", HostAuditRoot: "/srv/a/data/egress-audit"}); set != a {
		t.Errorf("configured host paths give %s, want %s as the same paths found by inspect", set, a)
	}
	volume := func(name string) *sharedDaemon {
		return &sharedDaemon{self: []map[string]any{{"Type": "volume", "Name": name, "Source": "/var/lib/docker/volumes/" + name + "/_data", "Destination": "/app/data"}}}
	}
	if id(volume("a_data"), DockerConfig{}) == id(volume("b_data"), DockerConfig{}) {
		t.Error("two data volumes have one ID")
	}

	b := newFakeDockerBackend(t, &sharedDaemon{selfCode: http.StatusInternalServerError})
	b.installID = ""
	if got, err := b.installationID(t.Context()); err == nil {
		t.Errorf("installationID = %q although the daemon did not answer the inspect", got)
	}
}

// Two installations on one daemon both have a task 7.
func TestTwoInstallationsShareATaskID(t *testing.T) {
	const other = "installation-b"
	object := func(id, name string, labels map[string]string) map[string]any {
		return map[string]any{"Id": id, "Names": []string{"/" + name}, "State": "running", "Created": 1782000000, "Labels": labels}
	}
	own := ownedBy(testInstallation, "7", ComponentWorker)
	own[LabelLandlock] = LandlockEnforce
	d := &sharedDaemon{
		containers: []map[string]any{
			object("own-worker", "own-worker", own),
			object("other-worker", "other-worker", ownedBy(other, "7", ComponentWorker)),
			object("other-proxy", "other-proxy", ownedBy(other, "7", ComponentProxy)),
			object("other-mcp", "other-mcp", ownedBy(other, "7", componentMCP)),
			object("other-worker-8", "other-worker-8", ownedBy(other, "8", ComponentWorker)),
			object("old-worker", "old-worker", ownedBy("", "9", ComponentWorker)),
			object("old-proxy", "old-proxy", ownedBy("", "9", ComponentProxy)),
		},
		networks: []map[string]any{
			{"Id": "net-7", "Name": "artex-task-7", "Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": ownedBy(other, "7", "")},
			{"Id": "net-10", "Name": "artex-task-10", "Labels": ownedBy(other, "10", "")},
			{"Id": "net-11", "Name": "artex-task-11", "Labels": ownedBy("", "11", "")},
		},
		inspect: map[string]map[string]string{"artex-egress-7": ownedBy(other, "7", ComponentProxy)},
	}
	b := newFakeDockerBackendWithConfig(t, DockerConfig{WorkspaceRoot: t.TempDir(), AuditRoot: t.TempDir()}, d)
	b.installID = testInstallation
	if n, err := b.Recover(t.Context()); err != nil || n != 3 {
		t.Fatalf("Recover = %d, %v, want tasks 7, 9 and 11", n, err)
	}
	ids := b.TaskIDs()
	slices.Sort(ids)
	if !slices.Equal(ids, []string{"11", "7", "9"}) || b.tasks["7"].workerID != "own-worker" || b.tasks["7"].proxyID != "" || len(b.tasks["7"].mcps) != 0 {
		t.Errorf("tracked tasks %v, task 7 = worker %q proxy %q", ids, b.tasks["7"].workerID, b.tasks["7"].proxyID)
	}
	if !slices.Equal(d.removed, []string{"/containers/old-proxy"}) {
		t.Errorf("Recover removed %v, want only the proxy from before the label", d.removed)
	}
	if !b.tasks["9"].workerUnlabelled || b.tasks["7"].workerUnlabelled {
		t.Error("only the worker of task 9 is from before the label")
	}

	res, err := b.taskStatus(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 1 || len(res.Tasks) != 1 {
		t.Fatalf("status = %+v, want task 7 only", res)
	}
	if ts := res.Tasks[0]; ts.TaskID != "7" || ts.Worker.Name != "own-worker" || ts.Proxy.State != StateMissing || ts.Extra != 0 || !ts.Tracked {
		t.Errorf("task 7 = %+v, want only this installation's worker", ts)
	}

	d.removed = nil
	if err := b.removeContainerNamed(t.Context(), "artex-egress-7", ""); !errors.Is(err, errOtherInstallation) {
		t.Errorf("remove the other proxy by name: %v", err)
	}
	if err := b.removeContainerNamed(t.Context(), "artex-egress-9", ""); err != nil {
		t.Errorf("remove by a name nobody else holds: %v", err)
	}
	if _, err := b.ensureTask(t.Context(), "7", nil, nil, nil); !errors.Is(err, errOtherInstallation) {
		t.Errorf("a command on the other installation's network: %v", err)
	}
	if name := b.tasks["7"].netName; name != "" {
		t.Errorf("a delete of task 7 would remove the network %q", name)
	}
	if len(d.removed) != 0 {
		t.Errorf("removed %v of the other installation", d.removed)
	}
}

// The container that holds a fixed name goes by its ID, and only once an
// inspect has shown whose it is. Everything but a 404 is an error that removes
// nothing: the name could be another installation's.
func TestRemoveContainerNamedNeedsAnInspect(t *testing.T) {
	const bind = "/srv/a/data/egress-audit/7:/audit:rw"
	holder := func(labels map[string]string, binds ...string) string {
		raw, _ := json.Marshal(map[string]any{"Id": "holder", "Config": map[string]any{"Labels": labels}, "HostConfig": map[string]any{"Binds": binds}})
		return string(raw)
	}
	for _, tc := range []struct {
		name    string
		code    int // of the inspect; 0 drops the connection
		body    string
		removed bool
		want    string // in the error, "" for none
	}{
		{"nothing holds it", 404, `{}`, false, ""},
		{"own", 200, holder(ownedBy(testInstallation, "7", ComponentProxy)), true, ""},
		{"from before the label, own directory", 200, holder(ownedBy("", "7", ComponentProxy), "/x:/y", bind), true, ""},
		{"from before the label, other directory", 200, holder(ownedBy("", "7", ComponentProxy), "/srv/b/data/egress-audit/7:/audit:rw"), false, errOtherInstallation.Error()},
		{"other installation", 200, holder(ownedBy("installation-b", "7", ComponentProxy), bind), false, errOtherInstallation.Error()},
		{"not the runner's", 200, holder(nil, bind), false, errForeignNameHolder.Error()},
		{"unavailable", 503, `{}`, false, "HTTP 503"},
		{"server error", 500, `{}`, false, "HTTP 500"},
		{"broken answer", 200, `{"Id":`, false, "inspect container"},
		{"no ID", 200, `{}`, false, "no container ID"},
		{"connection lost", 0, "", false, "inspect container"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var removed []string
			b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodDelete {
					mu.Lock()
					removed = append(removed, r.URL.Path)
					mu.Unlock()
					w.WriteHeader(http.StatusNoContent)
					return
				}
				if tc.code == 0 {
					panic(http.ErrAbortHandler)
				}
				w.WriteHeader(tc.code)
				_, _ = w.Write([]byte(tc.body))
			}))
			b.installID = testInstallation
			err := b.removeContainerNamed(t.Context(), "artex-egress-7", bind)
			if (err == nil) != (tc.want == "") || (err != nil && !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("error %v, want %q", err, tc.want)
			}
			mu.Lock()
			defer mu.Unlock()
			if want := []string{"/containers/holder"}; tc.removed != slices.Equal(removed, want) || (!tc.removed && len(removed) != 0) {
				t.Errorf("removed %v, want the holder by ID: %v", removed, tc.removed)
			}
		})
	}
}

// Both callers stop at a failed inspect: the command fails, nothing is removed
// or created under the name, and the next command works.
func TestCommandFailsWhileItsContainerNamesCannotBeInspected(t *testing.T) {
	for _, name := range []string{"artex-egress-7", "artex-worker-7"} {
		t.Run(name, func(t *testing.T) {
			f := &captureDocker{}
			var down atomic.Bool
			down.Store(true)
			b, _ := newCaptureBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if down.Load() && r.URL.Path == "/containers/"+name+"/json" {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				f.ServeHTTP(w, r)
			}), "")
			b.installID = testInstallation
			if _, err := b.ensureTask(t.Context(), "7", nil, nil, nil); err == nil || !strings.Contains(err.Error(), "HTTP 503") {
				t.Fatalf("ensureTask = %v, want the failed inspect", err)
			}
			proxies, workers, removed := f.snapshot()
			if len(removed) != 0 || len(workers) != 0 || (name == "artex-egress-7" && len(proxies) != 0) {
				t.Errorf("removed %v, created %d proxies and %d workers after the failed inspect", removed, len(proxies), len(workers))
			}
			down.Store(false)
			if _, err := b.ensureTask(t.Context(), "7", nil, nil, nil); err != nil {
				t.Fatalf("the next command: %v", err)
			}
			if proxies, workers, _ := f.snapshot(); len(proxies) != 1 || len(workers) != 1 {
				t.Errorf("%d proxies and %d workers, want one each", len(proxies), len(workers))
			}
		})
	}
}

// Deleting a task removes its network by ID, and neither another installation's
// network of the same name nor anything after a failed inspect.
func TestDeleteRemovesOnlyItsOwnNetwork(t *testing.T) {
	const name = "artex-task-7"
	for _, tc := range []struct {
		name    string
		code    int
		labels  map[string]string
		removed bool
		wantErr bool
	}{
		{"own", 200, ownedBy(testInstallation, "7", ""), true, false},
		{"from before the label", 200, ownedBy("", "7", ""), true, false},
		{"other installation", 200, ownedBy("installation-b", "7", ""), false, false},
		{"not the runner's", 200, nil, false, false},
		{"gone", 404, nil, false, false},
		{"unavailable", 503, nil, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var removed []string
			b := newFakeDockerBackendWithConfig(t, DockerConfig{AuditRoot: t.TempDir()}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodDelete {
					mu.Lock()
					removed = append(removed, r.URL.Path)
					mu.Unlock()
					w.WriteHeader(http.StatusNoContent)
					return
				}
				w.WriteHeader(tc.code)
				_ = json.NewEncoder(w).Encode(map[string]any{"Id": "net-id", "Labels": tc.labels})
			}))
			b.installID = testInstallation
			seedTask(b, "7", "", "", name)
			if err := b.Delete(t.Context(), "7"); (err != nil) != tc.wantErr {
				t.Errorf("Delete = %v, want an error: %v", err, tc.wantErr)
			}
			if tracked := b.tasks["7"] != nil; tracked != tc.wantErr {
				t.Errorf("task still tracked: %v, want %v", tracked, tc.wantErr)
			}
			mu.Lock()
			defer mu.Unlock()
			if tc.removed != slices.Equal(removed, []string{"/networks/net-id"}) || (!tc.removed && len(removed) != 0) {
				t.Errorf("removed %v, want the network by ID: %v", removed, tc.removed)
			}
		})
	}
}

// A create that hits a container from before the label reclaims the name only
// from this installation's own.
func TestCreateConflictWithAnUnlabelledHolder(t *testing.T) {
	const bind = "/srv/a/data/tasks/7:/workspace:rw"
	for held, reclaimed := range map[string]bool{bind: true, "/srv/b/data/tasks/7:/workspace:rw": false} {
		creates, removed := 0, []string(nil)
		var mu sync.Mutex
		b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			switch r.Method {
			case http.MethodPost:
				if creates++; creates == 1 {
					w.WriteHeader(http.StatusConflict)
					return
				}
				_, _ = w.Write([]byte(`{"Id":"new"}`))
			case http.MethodGet:
				_ = json.NewEncoder(w).Encode(map[string]any{"Id": "old", "Config": map[string]any{"Labels": ownedBy("", "7", componentMCP)}, "HostConfig": map[string]any{"Binds": []string{held}}})
			case http.MethodDelete:
				removed = append(removed, r.URL.Path)
				w.WriteHeader(http.StatusNoContent)
			}
		}))
		_, err := b.createContainer(t.Context(), "artex-mcp-7", map[string]any{
			"Labels": ownedBy(testInstallation, "7", componentMCP), "HostConfig": map[string]any{"Binds": []string{bind}}})
		mu.Lock()
		if (err == nil) != reclaimed || (len(removed) == 1) != reclaimed {
			t.Errorf("holder with %s: error %v, removed %v, want reclaimed=%v", held, err, removed, reclaimed)
		}
		mu.Unlock()
	}
}

// A worker from before the label is kept. Its task is listed, with its new
// containers, once it has a new worker.
func TestUnlabelledWorkerIsKeptAndNotListed(t *testing.T) {
	f := &captureDocker{}
	old := ownedBy("", "7", ComponentWorker)
	old[LabelLandlock] = LandlockEnforce
	b, _ := newCaptureBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method+" "+r.URL.Path == "GET /containers/json" {
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"Id": "old-worker", "Labels": old, "State": "running"},
				{"Id": "proxy-1", "Labels": ownedBy(testInstallation, "7", ComponentProxy), "State": "running"},
			})
			return
		}
		if r.Method+" "+r.URL.Path == "GET /containers/old-worker/json" {
			_, _ = w.Write([]byte("{}"))
			return
		}
		f.ServeHTTP(w, r)
	}), "")
	b.installID = testInstallation
	if n, err := b.Recover(t.Context()); err != nil || n != 1 {
		t.Fatalf("Recover = %d, %v", n, err)
	}
	command := func() {
		t.Helper()
		if _, err := b.ensureTask(t.Context(), "7", nil, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	listed := func() int {
		t.Helper()
		res, err := b.taskStatus(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return len(res.Tasks)
	}
	command()
	if _, workers, removed := f.snapshot(); slices.Contains(removed, "old-worker") || len(workers) != 0 {
		t.Errorf("removed %v, created %+v, want the old worker kept", removed, workers)
	}
	if n := listed(); n != 0 {
		t.Errorf("%d tasks listed with a worker that cannot be attributed", n)
	}
	b.clearWorkerID(b.tasks["7"], "old-worker")
	command()
	if _, workers, _ := f.snapshot(); len(workers) != 1 || workers[0].Labels[LabelInstallation] != testInstallation {
		t.Errorf("created %+v, want one labelled worker", workers)
	}
	if n := listed(); n != 1 {
		t.Errorf("%d tasks listed after the new worker, want 1", n)
	}
}

func TestReclaimKeepsAnotherInstallationsNetwork(t *testing.T) {
	e := newNetworkEngine(100)
	b := newNetworkEngineBackend(t, e)
	b.installID = testInstallation
	for _, id := range []string{"1", "2"} {
		seedTask(b, id, "", "", "")
	}
	e.addNetwork("artex-task-1", ownedBy("installation-b", "1", ""))
	e.addNetwork("artex-task-2", ownedBy(testInstallation, "2", ""))
	if n, err := b.reclaimTaskNetworks(t.Context()); err != nil || n != 1 || e.network("artex-task-1") == nil {
		t.Errorf("reclaim = %d, %v, networks left %v", n, err, e.names())
	}
}
