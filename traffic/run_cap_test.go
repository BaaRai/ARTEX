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
	tr.SetRunCapResolver(func(taskID string) (ratecap.RateCap, ratecap.MutationCap) {
		if taskID == "t1" {
			return ratecap.RateCap{HostRPS: 1, HostBurst: 1}, ratecap.MutationCap{}
		}
		return ratecap.RateCap{}, ratecap.MutationCap{}
	})
	e1 := tr.runEnforcerFor("t1")
	if e1 == nil || e1.rate == nil {
		t.Fatal("t1 should get an enforcer with a rate limiter")
	}
	if tr.runEnforcerFor("t1") != e1 {
		t.Fatal("the enforcer should be cached per task")
	}
	if e := tr.runEnforcerFor("t2"); e != nil {
		t.Fatalf("t2 has off caps, want a nil enforcer, got %v", e)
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
