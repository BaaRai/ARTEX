package jepa

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAdviseUsesCalibratedHoldThresholds(t *testing.T) {
	svc := newFakeService(t)
	rec := newRecorder(7)
	e := testEngine(t, ModeActive, svc.URL, newClock(), rec.hooks())
	ctx := context.Background()
	cases := []struct {
		name  string
		score Score
		hold  bool
		code  string
	}{
		// Utility > -0.5 but PNoop >= 0.95: the calibrated gate holds it.
		{"high utility high p_noop", Score{Shift: 5, Uncertainty: 0.1, PNoop: 0.96}, true, CodePredictedNoop},
		// Utility <= -0.5 but PNoop < 0.95: the old rule held it, the new one does not.
		{"low utility below p_noop threshold", Score{Shift: 0.01, Uncertainty: 0.2, PNoop: 0.94}, false, ""},
		{"block threshold", Score{Shift: 5, Uncertainty: 0.1, PBlock: 0.92, PNoop: 0.1}, true, CodePredictedBlock},
		{"block below threshold", Score{Shift: 5, Uncertainty: 0.1, PBlock: 0.89, PNoop: 0.1}, false, ""},
		{"uncertainty cap still applies", Score{Shift: 5, Uncertainty: 0.6, PNoop: 0.99}, false, ""},
	}
	for i, tc := range cases {
		svc.set(tc.score, 0)
		adv, ok := e.Advise(ctx, testCall("/calibrated/"+string(rune('a'+i))))
		if !ok || adv.Hold != tc.hold || adv.Code != tc.code {
			t.Fatalf("%s: ok=%v adv=%+v, want hold=%v code=%q", tc.name, ok, adv, tc.hold, tc.code)
		}
	}
}

func TestClientCountsFailuresAndTimeouts(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-time.After(200 * time.Millisecond):
		}
	}))
	defer srv.Close()
	defer close(release)
	c, err := newClient(srv.URL, testToken, 25*time.Millisecond, breakerPause)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	_, _, err = c.observe(context.Background(), []observeItem{{}})
	if err == nil {
		t.Fatal("stalled observe succeeded")
	}
	failures, timeouts := c.stats()
	if failures != 1 || timeouts != 1 {
		t.Fatalf("after timeout: failures=%d timeouts=%d, want 1 and 1", failures, timeouts)
	}
	// The open breaker rejects without contacting the service; that is not a
	// second actual client failure.
	if _, _, err := c.observe(context.Background(), []observeItem{{}}); err == nil {
		t.Fatal("open breaker answered")
	}
	failures2, timeouts2 := c.stats()
	if failures2 != failures || timeouts2 != timeouts {
		t.Fatalf("breaker rejection changed counters: %d,%d -> %d,%d", failures, timeouts, failures2, timeouts2)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer bad.Close()
	c2, err := newClient(bad.URL, testToken, time.Second, breakerPause)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.close()
	if _, _, err := c2.scoreBatch(context.Background(), []scoreItem{{}}); err == nil {
		t.Fatal("malformed answer was accepted")
	}
	if f, to := c2.stats(); f != 1 || to != 0 {
		t.Fatalf("decode failure counters = %d,%d, want 1,0", f, to)
	}
}

func TestEngineCountsObserveFailuresAndDroppedExchanges(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	cfg := Config{Mode: ModeActive, URL: srv.URL, Token: testToken, Timeout: time.Second, TauSurprise: 1, TauUncertain: 0.5}
	e, err := newEngine(cfg, nil, Hooks{}, newClock().Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	e.process([]Exchange{
		exchange("900-0001", 1, "/a", 200, bodyA),
		exchange("900-0002", 1, "/b", 200, bodyB),
	})
	s := e.Status(context.Background())
	if s.ObserveFailures != 1 || s.ObserveDropped != 2 {
		t.Fatalf("status observe counters = failures %d dropped %d, want 1 and 2", s.ObserveFailures, s.ObserveDropped)
	}
	if s.ClientFailures == 0 {
		t.Fatalf("client failures not reported: %+v", s)
	}
}
