package traffic

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/ratecap"
)

func frozenClock() func() time.Time {
	t := time.Unix(0, 0)
	return func() time.Time { return t }
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestRunEnforcerFromResolverAndCache(t *testing.T) {
	tr := &Traffic{}
	calls := map[string]int{}
	tr.SetRunCapResolver(func(taskID string) (ratecap.RateCap, ratecap.MutationCap, bool) {
		calls[taskID]++
		switch taskID {
		case "t1":
			return ratecap.RateCap{HostRPS: 1, HostBurst: 1}, ratecap.MutationCap{}, true
		case "t2":
			return ratecap.RateCap{}, ratecap.MutationCap{}, true // known, off
		default:
			return ratecap.RateCap{}, ratecap.MutationCap{}, false // not known to the resolver
		}
	})
	e1 := tr.runEnforcerFor("t1")
	if e1 == nil || e1.rate == nil {
		t.Fatal("t1 should get an enforcer with a rate limiter")
	}
	if tr.runEnforcerFor("t1") != e1 {
		t.Fatal("the enforcer should be cached per task")
	}
	if calls["t1"] != 1 {
		t.Fatalf("a known task is resolved once, got %d", calls["t1"])
	}
	if e := tr.runEnforcerFor("t2"); e != nil {
		t.Fatalf("t2 has off caps, want a nil enforcer, got %v", e)
	}
	// A task the resolver does not know is not cached: it is asked again each
	// time, so its caps are read once the task becomes known.
	if tr.runEnforcerFor("t3") != nil || tr.runEnforcerFor("t3") != nil {
		t.Fatal("an unknown task should get no enforcer")
	}
	if calls["t3"] != 2 {
		t.Fatalf("an unknown task should be re-resolved, not cached; got %d calls", calls["t3"])
	}
	// ForgetRun drops a finished task's cached entry, so it is resolved afresh.
	tr.ForgetRun("t1")
	if tr.runEnforcerFor("t1") == nil {
		t.Fatal("t1 should resolve again after ForgetRun")
	}
	if calls["t1"] != 2 {
		t.Fatalf("after ForgetRun t1 should be resolved again, got %d", calls["t1"])
	}
	// An empty task id and a Traffic with no resolver enforce nothing.
	if tr.runEnforcerFor("") != nil {
		t.Fatal("empty task id should get no enforcer")
	}
	if (&Traffic{}).runEnforcerFor("x") != nil {
		t.Fatal("no resolver should get no enforcer")
	}
}

func TestRunEnforcerRateRefusal(t *testing.T) {
	e := &runEnforcer{rate: ratecap.NewRunLimiter(ratecap.RateCap{HostRPS: 1, HostBurst: 1, MaxWait: 0}, frozenClock())}
	u := mustURL(t, "https://example.com/a")
	if resp := e.enforce(context.Background(), "GET", u); resp != nil {
		t.Fatalf("first request should pass, got %d", resp.StatusCode)
	}
	resp := e.enforce(context.Background(), "GET", u)
	if resp == nil || resp.StatusCode != 429 {
		t.Fatalf("second request should be refused with 429, got %v", resp)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Error("rate refusal should carry Retry-After")
	}
}

func TestRunEnforcerMutationPause(t *testing.T) {
	e := &runEnforcer{mut: ratecap.NewMutationGuard(ratecap.MutationCap{Window: time.Minute, Max: 2, Pause: time.Minute}, frozenClock())}
	u := mustURL(t, "https://example.com/users/1")
	for i := 0; i < 2; i++ {
		if resp := e.enforce(context.Background(), "DELETE", u); resp != nil {
			t.Fatalf("DELETE %d should pass, got %d", i, resp.StatusCode)
		}
	}
	// Third DELETE to the same endpoint template is paused.
	if resp := e.enforce(context.Background(), "DELETE", mustURL(t, "https://example.com/users/2")); resp == nil || resp.StatusCode != 429 {
		t.Fatalf("third DELETE should be paused with 429, got %v", resp)
	}
	// GET is never held.
	if resp := e.enforce(context.Background(), "GET", u); resp != nil {
		t.Fatalf("GET should pass while DELETE is paused, got %d", resp.StatusCode)
	}
}

func TestRunEnforcerNilIsNoOp(t *testing.T) {
	var e *runEnforcer
	if resp := e.enforce(context.Background(), "DELETE", mustURL(t, "https://x/y")); resp != nil {
		t.Fatal("nil enforcer should not refuse")
	}
}
