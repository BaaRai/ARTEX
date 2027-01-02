package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeDockerConflict routes container create/inspect/remove against an
// in-memory holder so createContainer's 409 path can be exercised without a
// Docker daemon.
type fakeDockerConflict struct {
	mu          sync.Mutex
	creates     int
	removes     []string
	inspected   []string
	holder      *holderSpec
	createAfter int // first createAfter creates return 409
	// holderAfterRemove, when set, becomes the holder after the first
	// DELETE: a fresh Created container left holding the name by a create
	// that still answered 409 (#2766).
	holderAfterRemove *holderSpec
	// lingerInspects: after the holder is deleted, this many inspects
	// still return it before the name reads as free (remove/create
	// ordering lag, #2766).
	lingerInspects int
	removed        bool
	// removeFailures: the first this many DELETEs answer HTTP 500 and
	// leave the holder in place (removal keeps losing, #2766).
	removeFailures int
	// swapOnInspect: when set, the fake resolves this name->ID mapping for
	// DELETE requests instead of the holder's ID, simulating a foreign
	// container taking the name between the inspect and the remove.
}
type holderSpec struct {
	id    string
	image string
	env   []string
	labels
}
type labels map[string]string

func (f *fakeDockerConflict) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
			f.creates++
			if f.creates <= f.createAfter {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte("Conflict. The container name is already in use."))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "fresh-" + fmt.Sprint(f.creates)})
		case r.Method == http.MethodGet && len(r.URL.Path) > len("/containers/") && r.URL.Path[len(r.URL.Path)-5:] == "/json":
			name := r.URL.Path[len("/containers/") : len(r.URL.Path)-5]
			f.inspected = append(f.inspected, name)
			if f.removed {
				if f.lingerInspects > 0 {
					f.lingerInspects--
				} else {
					f.holder = nil
					f.removed = false
				}
			}
			if f.holder == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Id": f.holder.id,
				"Config": map[string]any{
					"Image":  f.holder.image,
					"Env":    f.holder.env,
					"Labels": f.holder.labels,
				},
			})
		case r.Method == http.MethodDelete && len(r.URL.Path) > len("/containers/"):
			name := r.URL.Path[len("/containers/"):]
			f.removes = append(f.removes, name)
			if f.removeFailures > 0 {
				f.removeFailures--
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("removal failed"))
				return
			}
			switch {
			case f.holderAfterRemove != nil:
				f.holder = f.holderAfterRemove
				f.holderAfterRemove = nil
			case f.holder != nil && name == f.holder.id && f.lingerInspects > 0:
				f.removed = true
			case f.holder != nil && name == f.holder.id:
				f.holder = nil
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	})
}

func newConflictBackend(t *testing.T, fake *fakeDockerConflict) *DockerBackend {
	t.Helper()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: t.TempDir(), AuditRoot: t.TempDir()})
	srv := httptest.NewServer(fake.handler())
	t.Cleanup(srv.Close)
	transport := b.http.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)
	return b
}

func conflictSpec(taskID string) map[string]any {
	return map[string]any{
		"Image": "artex-egress:latest",
		"Labels": map[string]string{
			LabelTask:      taskID,
			LabelComponent: ComponentProxy,
			LabelManagedBy: ManagedByRunner,
		},
		"Env": []string{"ARTEX_TASK_ID=" + taskID, "ARTEX_SCOPE_DOMAINS=example.com"},
	}
}

// TestCreateConflictReclaimsMatchingHolder: even a holder that matches the
// spec in labels, image and env is NEVER adopted — the inspect does not
// compare privileged, capabilities, network mode, mounts, user or DNS, so the
// only state the runner can vouch for is a fresh create from the current
// spec. A matching holder is removed by ID and recreated.
func TestCreateConflictReclaimsMatchingHolder(t *testing.T) {
	spec := conflictSpec("t1")
	fake := &fakeDockerConflict{createAfter: 1, holder: &holderSpec{
		id:     "existing-proxy",
		image:  "artex-egress:latest",
		env:    []string{"ARTEX_TASK_ID=t1", "ARTEX_SCOPE_DOMAINS=example.com", "EXTRA=1"},
		labels: labels{LabelTask: "t1", LabelComponent: ComponentProxy, LabelManagedBy: ManagedByRunner},
	}}
	b := newConflictBackend(t, fake)
	id, err := b.createContainer(context.Background(), "artex-egress-t1", spec)
	if err != nil {
		t.Fatalf("createContainer = %v, want reclaim+recreate", err)
	}
	if id == "existing-proxy" {
		t.Fatal("createContainer adopted a holder instead of recreating it")
	}
	if len(fake.removes) != 1 {
		t.Fatalf("matching holder must be reclaimed, got removes %v", fake.removes)
	}
	// The reclaim must delete by the inspected holder's ID, never by name.
	if fake.removes[0] != "existing-proxy" {
		t.Fatalf("reclaim must remove holder by ID %q, got remove of %q", "existing-proxy", fake.removes[0])
	}
}

func TestCreateConflictReclaimsOutdatedHolder(t *testing.T) {
	spec := conflictSpec("t1")
	// Same task, but the holder predates a scope change: its env lacks the
	// ARTEX_SCOPE_DOMAINS the spec carries. Every runner-managed same-task
	// holder is reclaimed regardless (no holder is ever adopted), so a stale
	// scope can never survive a 409.
	fake := &fakeDockerConflict{createAfter: 1, holder: &holderSpec{
		id:     "stale-proxy",
		image:  "artex-egress:latest",
		env:    []string{"ARTEX_TASK_ID=t1"},
		labels: labels{LabelTask: "t1", LabelComponent: ComponentProxy, LabelManagedBy: ManagedByRunner},
	}}
	b := newConflictBackend(t, fake)
	id, err := b.createContainer(context.Background(), "artex-egress-t1", spec)
	if err != nil {
		t.Fatalf("createContainer = %v, want reclaim+recreate", err)
	}
	if id == "stale-proxy" {
		t.Fatal("createContainer adopted a stale-scope holder")
	}
	if len(fake.removes) != 1 {
		t.Fatalf("want exactly one reclaim, got removes %v", fake.removes)
	}
	// The reclaim must delete by the inspected holder's ID, never by name:
	// a foreign container that takes the name between the inspect and the
	// remove must not be deletable through this path.
	if fake.removes[0] != "stale-proxy" {
		t.Fatalf("reclaim must remove holder by ID %q, got remove of %q", "stale-proxy", fake.removes[0])
	}
}

// TestCreateConflictReclaimsRemovedSpecKey: once #821/#910 land, the spec may
// REMOVE an ARTEX_* key (unset ARTEX_DENY_RULES / ARTEX_EGRESS_UPSTREAM). The
// holder that still carries the old value must be reclaimed, not adopted.
func TestCreateConflictReclaimsRemovedSpecKey(t *testing.T) {
	spec := conflictSpec("t1")
	// Same task and image, spec is a subset of the holder env, but the
	// holder carries an ARTEX_* key the spec no longer sets.
	fake := &fakeDockerConflict{createAfter: 1, holder: &holderSpec{
		id:     "stale-rules",
		image:  "artex-egress:latest",
		env:    []string{"ARTEX_TASK_ID=t1", "ARTEX_SCOPE_DOMAINS=example.com", "ARTEX_DENY_RULES=old-value"},
		labels: labels{LabelTask: "t1", LabelComponent: ComponentProxy, LabelManagedBy: ManagedByRunner},
	}}
	b := newConflictBackend(t, fake)
	id, err := b.createContainer(context.Background(), "artex-egress-t1", spec)
	if err != nil {
		t.Fatalf("createContainer = %v, want reclaim+recreate", err)
	}
	if id == "stale-rules" {
		t.Fatal("createContainer adopted a holder carrying a removed ARTEX_* key")
	}
	if len(fake.removes) != 1 {
		t.Fatalf("want exactly one reclaim, got removes %v", fake.removes)
	}
	if fake.removes[0] != "stale-rules" {
		t.Fatalf("reclaim must remove holder by ID, got remove of %q", fake.removes[0])
	}
}

// TestCreateConflictVanishedHolderNeverRemovesByName: when the holder vanishes
// (inspect 404), the reclaim must go straight to the recreate without any
// remove call - a remove-by-name there could delete a foreign container that
// took the name in the meantime.
func TestCreateConflictVanishedHolderNeverRemovesByName(t *testing.T) {
	fake := &fakeDockerConflict{createAfter: 1, holder: nil}
	b := newConflictBackend(t, fake)
	id, err := b.createContainer(context.Background(), "artex-egress-t1", conflictSpec("t1"))
	if err != nil {
		t.Fatalf("createContainer = %v, want recreate after vanished holder", err)
	}
	if id == "" {
		t.Fatal("createContainer returned empty ID")
	}
	if len(fake.removes) != 0 {
		t.Fatalf("vanished holder must not trigger any remove, got removes %v", fake.removes)
	}
}

// TestCreateConflictRefusesSpecWithoutLabels: when the spec's labels are
// missing or of an unexpected type, same-task ownership cannot be proven from
// the managed-by label alone — the reclaim must refuse instead of removing a
// holder that only looks runner-managed.
func TestCreateConflictRefusesSpecWithoutLabels(t *testing.T) {
	// Each subtest gets a fresh fake so the 409-on-first-create state is
	// not consumed by the previous subtest.
	newFake := func() *fakeDockerConflict {
		return &fakeDockerConflict{createAfter: 1, holder: &holderSpec{
			id:     "managed-holder",
			image:  "artex-egress:latest",
			env:    []string{"ARTEX_TASK_ID=t1", "ARTEX_SCOPE_DOMAINS=example.com"},
			labels: labels{LabelTask: "t1", LabelComponent: ComponentProxy, LabelManagedBy: ManagedByRunner},
		}}
	}
	for name, mutate := range map[string]func(map[string]any){
		"missing labels":   func(spec map[string]any) { delete(spec, "Labels") },
		"wrong label type": func(spec map[string]any) { spec["Labels"] = []string{"not", "a", "map"} },
		"nil labels":       func(spec map[string]any) { spec["Labels"] = nil },
	} {
		t.Run(name, func(t *testing.T) {
			spec := conflictSpec("t1")
			mutate(spec)
			fake := newFake()
			b := newConflictBackend(t, fake)
			_, err := b.createContainer(context.Background(), "artex-egress-t1", spec)
			if err == nil {
				t.Fatal("createContainer reclaimed a holder without provable same-task ownership")
			}
			if len(fake.removes) != 0 {
				t.Fatalf("holder must never be removed on unprovable ownership, got removes %v", fake.removes)
			}
		})
	}
}

func TestCreateConflictRefusesForeignHolder(t *testing.T) {
	spec := conflictSpec("t1")
	fake := &fakeDockerConflict{createAfter: 1, holder: &holderSpec{
		id:     "foreign",
		image:  "artex-egress:latest",
		env:    []string{"ARTEX_TASK_ID=t1", "ARTEX_SCOPE_DOMAINS=example.com"},
		labels: labels{}, // no runner trust labels
	}}
	b := newConflictBackend(t, fake)
	_, err := b.createContainer(context.Background(), "artex-egress-t1", spec)
	if err == nil {
		t.Fatal("createContainer adopted a foreign container")
	}
	if len(fake.removes) != 0 {
		t.Fatalf("foreign holder must never be removed, got removes %v", fake.removes)
	}
}

func TestCreateConflictRefusesOtherTasksHolder(t *testing.T) {
	spec := conflictSpec("t1")
	fake := &fakeDockerConflict{createAfter: 1, holder: &holderSpec{
		id:     "other-task-proxy",
		image:  "artex-egress:latest",
		env:    []string{"ARTEX_TASK_ID=t2", "ARTEX_SCOPE_DOMAINS=example.com"},
		labels: labels{LabelTask: "t2", LabelComponent: ComponentProxy, LabelManagedBy: ManagedByRunner},
	}}
	b := newConflictBackend(t, fake)
	_, err := b.createContainer(context.Background(), "artex-egress-t1", spec)
	if err == nil {
		t.Fatal("createContainer adopted another task's container")
	}
	if len(fake.removes) != 0 {
		t.Fatalf("another task's holder must never be removed, got removes %v", fake.removes)
	}
}

// TestCreateConflictSecond409ReclaimsAgain (#2766): the retry after a
// successful reclaim can still answer 409, with a fresh Created container
// left holding the name. One reclaim cycle wedged the task permanently:
// every resume repeated the same one-shot path and re-collided. A second
// cycle must re-prove ownership and remove the new holder by ID.
func TestCreateConflictSecond409ReclaimsAgain(t *testing.T) {
	ours := labels{LabelTask: "t1", LabelComponent: ComponentProxy, LabelManagedBy: ManagedByRunner}
	fake := &fakeDockerConflict{
		createAfter:       2,
		holder:            &holderSpec{id: "stale-egress", labels: ours},
		holderAfterRemove: &holderSpec{id: "created-egress", labels: ours},
	}
	b := newConflictBackend(t, fake)
	id, err := b.createContainer(context.Background(), "artex-egress-t1", conflictSpec("t1"))
	if err != nil {
		t.Fatalf("createContainer = %v, want second reclaim cycle to recover", err)
	}
	if id == "" || id == "stale-egress" || id == "created-egress" {
		t.Fatalf("createContainer returned holder ID %q", id)
	}
	if len(fake.removes) != 2 || fake.removes[0] != "stale-egress" || fake.removes[1] != "created-egress" {
		t.Fatalf("want both holders removed by ID in order, got %v", fake.removes)
	}
	if fake.creates != 3 {
		t.Fatalf("want 3 creates (initial plus two reclaim retries), got %d", fake.creates)
	}
}

// TestCreateConflictWaitsForNameToFree (#2766): removeContainer can report
// success while the name still resolves to the removed holder. The retry
// must wait for the name to read as free instead of firing one immediate
// create into the lag.
func TestCreateConflictWaitsForNameToFree(t *testing.T) {
	ours := labels{LabelTask: "t1", LabelComponent: ComponentProxy, LabelManagedBy: ManagedByRunner}
	fake := &fakeDockerConflict{
		createAfter:    1,
		holder:         &holderSpec{id: "lingering-egress", labels: ours},
		lingerInspects: 3,
	}
	b := newConflictBackend(t, fake)
	if _, err := b.createContainer(context.Background(), "artex-egress-t1", conflictSpec("t1")); err != nil {
		t.Fatalf("createContainer = %v, want recovery after the name frees", err)
	}
	// One inspect proves ownership; the wait must poll past the three
	// lingering reads until the name returns 404.
	if len(fake.inspected) < 5 {
		t.Fatalf("name was not polled until free, inspects %v", fake.inspected)
	}
	if fake.creates != 2 {
		t.Fatalf("want exactly one retry create after the wait, got %d creates", fake.creates)
	}
}

// TestCreateConflictWaitsForNameToFreeWithLargeInspect (#2766): a valid
// inspect response can exceed 4 KiB, for example when the proxy env carries
// many scope domains. The wait must decode the complete body and keep
// polling until the name frees. Truncating the decode at 4 KiB fails with
// unexpected EOF, the caller discards that error, and creation retries at
// once into the lag instead of waiting.
func TestCreateConflictWaitsForNameToFreeWithLargeInspect(t *testing.T) {
	ours := labels{LabelTask: "t1", LabelComponent: ComponentProxy, LabelManagedBy: ManagedByRunner}
	largeEnv := "ARTEX_SCOPE_DOMAINS=" + strings.Repeat("a.example.com,", 400)
	if len(largeEnv) <= 4096 {
		t.Fatalf("test env is %d bytes, want inspect body over 4 KiB", len(largeEnv))
	}
	fake := &fakeDockerConflict{
		createAfter:    1,
		holder:         &holderSpec{id: "lingering-egress", env: []string{largeEnv}, labels: ours},
		lingerInspects: 3,
	}
	b := newConflictBackend(t, fake)
	if _, err := b.createContainer(context.Background(), "artex-egress-t1", conflictSpec("t1")); err != nil {
		t.Fatalf("createContainer = %v, want recovery after the name frees", err)
	}
	// One inspect proves ownership; the wait must poll past the three
	// lingering reads until the name returns 404. A truncated decode
	// stops the wait after its first poll.
	if len(fake.inspected) < 5 {
		t.Fatalf("name was not polled until free, inspects %v", fake.inspected)
	}
	if fake.creates != 2 {
		t.Fatalf("want exactly one retry create after the wait, got %d creates", fake.creates)
	}
}

// TestCreateConflictRemoveFailureRetriesNextCycle (#2766): a removal that
// fails must not be terminal while reclaim cycles remain. The next create
// answers 409 again, ownership is re-proved, and the removal is retried.
func TestCreateConflictRemoveFailureRetriesNextCycle(t *testing.T) {
	ours := labels{LabelTask: "t1", LabelComponent: ComponentProxy, LabelManagedBy: ManagedByRunner}
	fake := &fakeDockerConflict{
		createAfter:    2,
		holder:         &holderSpec{id: "stale-egress", labels: ours},
		removeFailures: 1,
	}
	b := newConflictBackend(t, fake)
	id, err := b.createContainer(context.Background(), "artex-egress-t1", conflictSpec("t1"))
	if err != nil {
		t.Fatalf("createContainer = %v, want recovery after a failed removal", err)
	}
	if id == "" || id == "stale-egress" {
		t.Fatalf("createContainer returned holder ID %q", id)
	}
	if len(fake.removes) != 2 || fake.removes[0] != "stale-egress" || fake.removes[1] != "stale-egress" {
		t.Fatalf("want the holder removal retried by ID, got %v", fake.removes)
	}
	if fake.creates != 3 {
		t.Fatalf("want 3 creates (initial plus two reclaim retries), got %d", fake.creates)
	}
}

// TestCreateConflictPersistent409GivesUpBounded (#2766): a conflict that
// never clears must stop after a small fixed number of reclaim cycles and
// report the 409, not loop against the daemon. The error must name the
// recovery so the task activity shows an actionable next step, not a bare
// conflict. The final holder is not ownership-checked (the last create
// returns before reclaimNameHolder runs), so the guidance must not call it
// stale or runner-managed: removal is conditional on a fresh label check
// and targets the inspected ID, never the name.
func TestCreateConflictPersistent409GivesUpBounded(t *testing.T) {
	ours := labels{LabelTask: "t1", LabelComponent: ComponentProxy, LabelManagedBy: ManagedByRunner}
	fake := &fakeDockerConflict{
		createAfter:       100,
		holder:            &holderSpec{id: "stale-egress", labels: ours},
		holderAfterRemove: &holderSpec{id: "created-egress", labels: ours},
	}
	b := newConflictBackend(t, fake)
	_, err := b.createContainer(context.Background(), "artex-egress-t1", conflictSpec("t1"))
	if err == nil || !strings.Contains(err.Error(), "HTTP 409 after reclaim") {
		t.Fatalf("createContainer = %v, want bounded HTTP 409 after reclaim", err)
	}
	for _, want := range []string{
		"inspect the current holder of artex-egress-t1",
		LabelManagedBy + "=" + ManagedByRunner,
		LabelTask + "=t1",
		LabelComponent + "=" + ComponentProxy,
		"remove only that inspected container by its ID, not by name",
		"do not remove it if the labels do not match",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("exhausted reclaim error missing %q: %v", want, err)
		}
	}
	// No resume advice: recovery must not steer the operator back into a
	// path that could remove a holder before its labels are verified.
	if strings.Contains(err.Error(), "resume") {
		t.Fatalf("exhausted reclaim error advises resuming the task: %v", err)
	}
	if strings.Contains(err.Error(), "stale runner-managed") {
		t.Fatalf("exhausted reclaim error assumes the unchecked final holder is ours: %v", err)
	}
	if fake.creates != 4 {
		t.Fatalf("want 4 creates (initial plus three reclaim cycles), got %d", fake.creates)
	}
}

// TestRemoveOwnedContainerRemovesVerifiedHolderByID: the pre-create stale
// cleanup on the resume/recovery path must inspect the name holder, verify
// its ownership labels, and remove only that inspected container by ID,
// never by name. Extra labels from an older spec (landlock mode, memory
// profile) do not make a same-task holder foreign.
func TestRemoveOwnedContainerRemovesVerifiedHolderByID(t *testing.T) {
	fake := &fakeDockerConflict{holder: &holderSpec{
		id: "stale-worker-id",
		labels: labels{
			LabelTask:      "t1",
			LabelComponent: ComponentWorker,
			LabelManagedBy: ManagedByRunner,
			LabelLandlock:  "old-mode",
		},
	}}
	b := newConflictBackend(t, fake)
	if err := b.removeOwnedContainer(context.Background(), "artex-worker-t1", "t1", ComponentWorker); err != nil {
		t.Fatalf("removeOwnedContainer = %v, want verified holder removed", err)
	}
	if len(fake.removes) != 1 || fake.removes[0] != "stale-worker-id" {
		t.Fatalf("want removal by verified holder ID only, got removes %v", fake.removes)
	}
}

// TestRemoveOwnedContainerRefusesUnverifiedHolder: a holder whose labels do
// not prove this runner created it for the same task and component must
// never be removed, by name or by ID. This is the foreign container that
// took the deterministic worker/proxy name while the task was paused.
func TestRemoveOwnedContainerRefusesUnverifiedHolder(t *testing.T) {
	for name, holderLabels := range map[string]labels{
		"foreign":         {},
		"other task":      {LabelTask: "t2", LabelComponent: ComponentWorker, LabelManagedBy: ManagedByRunner},
		"other component": {LabelTask: "t1", LabelComponent: ComponentProxy, LabelManagedBy: ManagedByRunner},
		"other manager":   {LabelTask: "t1", LabelComponent: ComponentWorker, LabelManagedBy: "someone-else"},
	} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeDockerConflict{holder: &holderSpec{id: "unverified-id", labels: holderLabels}}
			b := newConflictBackend(t, fake)
			if err := b.removeOwnedContainer(context.Background(), "artex-worker-t1", "t1", ComponentWorker); err == nil {
				t.Fatal("removeOwnedContainer removed an unverified holder")
			}
			if len(fake.removes) != 0 {
				t.Fatalf("unverified holder must never be removed, got removes %v", fake.removes)
			}
		})
	}
}

// TestRemoveOwnedContainerVanishedHolderIsNoOp: inspect 404 means nothing
// holds the name, so no removal is issued at all.
func TestRemoveOwnedContainerVanishedHolderIsNoOp(t *testing.T) {
	fake := &fakeDockerConflict{holder: nil}
	b := newConflictBackend(t, fake)
	if err := b.removeOwnedContainer(context.Background(), "artex-worker-t1", "t1", ComponentWorker); err != nil {
		t.Fatalf("removeOwnedContainer = %v, want nil for a free name", err)
	}
	if len(fake.removes) != 0 {
		t.Fatalf("free name must not trigger any remove, got removes %v", fake.removes)
	}
}

// TestRemoveOwnedContainerRefusesHolderWithoutID: matching labels without
// an inspected ID cannot authorise a removal, since removal is by ID only.
func TestRemoveOwnedContainerRefusesHolderWithoutID(t *testing.T) {
	fake := &fakeDockerConflict{holder: &holderSpec{
		id:     "",
		labels: labels{LabelTask: "t1", LabelComponent: ComponentWorker, LabelManagedBy: ManagedByRunner},
	}}
	b := newConflictBackend(t, fake)
	if err := b.removeOwnedContainer(context.Background(), "artex-worker-t1", "t1", ComponentWorker); err == nil {
		t.Fatal("removeOwnedContainer accepted a holder with no ID")
	}
	if len(fake.removes) != 0 {
		t.Fatalf("holder without ID must never be removed, got removes %v", fake.removes)
	}
}
