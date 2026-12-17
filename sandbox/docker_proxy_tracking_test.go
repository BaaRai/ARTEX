package sandbox

import (
	"testing"
)

// A scope change removes the old proxy before creating the replacement ("the
// old proxy goes first: it must not outlive a failed replacement"). If that
// removal FAILS, clearing the tracking leaves a live, untracked proxy
// container: the task ends up behind two proxies with only one known, and
// the orphan keeps an audit path and network attachment nobody owns. Fail
// the operation instead and keep the tracking.
func TestProxyRecreationRemovalFailureKeepsTracking(t *testing.T) {
	f := &denyDocker{failProxyDeletes: true}
	b := newDenyBackend(t, f)
	if _, err := b.ensureTask(t.Context(), "t1", []string{"example.com"}, nil, nil, ""); err != nil {
		t.Fatal(err)
	}
	before := b.tasks["t1"].proxyID
	if before == "" {
		t.Fatal("no proxy tracked after the first ensureTask")
	}
	if _, err := b.ensureTask(t.Context(), "t1", []string{"other.example"}, nil, nil, ""); err == nil {
		t.Fatal("a scope change whose old-proxy removal failed must not proceed")
	}
	if got := b.tasks["t1"].proxyID; got != before {
		t.Fatalf("proxy tracking = %q after the failed removal, want the still-tracked %q", got, before)
	}
}
