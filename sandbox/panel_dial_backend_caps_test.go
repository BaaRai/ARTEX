package sandbox

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/ratecap"
)

// TestEnforceRunCaps checks the retention rule the panel-dial paths share with
// the exec path: a nil request cap keeps the task's current cap (an older panel
// that omits the fields cannot drop a live cap), a present cap may hold or
// tighten, and loosening or dropping a live cap is refused without changing it.
func TestEnforceRunCaps(t *testing.T) {
	rate := ratecap.RateCap{RunRPS: 5, RunBurst: 10, MaxWait: time.Second}
	tighter := ratecap.RateCap{RunRPS: 2, RunBurst: 4, MaxWait: time.Second}
	looser := ratecap.RateCap{RunRPS: 50, RunBurst: 100, MaxWait: time.Second}
	mut := ratecap.MutationCap{Window: time.Minute, Max: 5, Pause: time.Minute}

	// Nil request caps keep the current caps.
	gotR, gotM, err := enforceRunCaps("t", rate, mut, nil, nil)
	if err != nil || gotR != rate || gotM != mut {
		t.Fatalf("nil keep = (%v, %v, %v), want (%v, %v, nil)", gotR, gotM, err, rate, mut)
	}
	// A tighter cap replaces the current one.
	gotR, _, err = enforceRunCaps("t", rate, ratecap.MutationCap{}, &tighter, nil)
	if err != nil || gotR != tighter {
		t.Fatalf("tighten = (%v, %v), want (%v, nil)", gotR, err, tighter)
	}
	// Setting a cap on an off task is a tightening, so it is accepted.
	gotR, _, err = enforceRunCaps("t", ratecap.RateCap{}, ratecap.MutationCap{}, &rate, nil)
	if err != nil || gotR != rate {
		t.Fatalf("off->set = (%v, %v), want (%v, nil)", gotR, err, rate)
	}
	// A looser cap is refused and nothing changes.
	if _, _, err := enforceRunCaps("t", rate, mut, &looser, nil); err == nil || !errors.Is(err, ErrBadRequest) {
		t.Fatalf("loosen = %v, want ErrBadRequest", err)
	}
}

// TestDockerBackendEnsureEgressDialAppliesCaps checks that a panel dial that is
// the first request for a capped task brings the proxy up capped on the Docker
// backend, that a later dial omitting the caps does not drop them, and that a
// dial trying to loosen a live cap is refused. Without the dial carrying and
// storing the caps, the first-render proxy is uncapped until the first exec.
func TestDockerBackendEnsureEgressDialAppliesCaps(t *testing.T) {
	rate := ratecap.RateCap{RunRPS: 5, RunBurst: 10, MaxWait: time.Second}
	loose := ratecap.RateCap{RunRPS: 50, RunBurst: 100, MaxWait: time.Second}

	f := &panelDialDockerFake{}
	b, _ := newCaptureBackend(t, f, "")
	ctx := context.Background()

	// 1. The dial is the first request: the rendered proxy must be capped.
	resp1, err := b.EnsureEgressDial(ctx, "t-cap", EgressDialRequest{
		ScopeDomains: []string{"app.example.test"},
		RateCap:      &rate,
	})
	if err != nil {
		t.Fatalf("dial #1: %v", err)
	}
	proxies, _, _ := f.snapshot()
	if len(proxies) != 1 {
		t.Fatalf("proxies = %d, want 1", len(proxies))
	}
	if envValue(proxies[0], EnvRateRunRPS) == "" {
		t.Fatal("first-render dial left the proxy uncapped: no rate-cap env (the window this fixes)")
	}

	// 2. A later dial that omits the caps keeps them and reuses the proxy.
	resp2, err := b.EnsureEgressDial(ctx, "t-cap", EgressDialRequest{
		ScopeDomains: []string{"app.example.test"},
	})
	if err != nil {
		t.Fatalf("dial #2 (nil caps): %v", err)
	}
	if resp2 != resp1 {
		t.Fatalf("nil-caps dial changed the endpoint or recreated the proxy: %+v vs %+v", resp2, resp1)
	}
	proxies, _, _ = f.snapshot()
	if len(proxies) != 1 || envValue(proxies[0], EnvRateRunRPS) == "" {
		t.Fatal("nil-caps dial dropped the cap or recreated the proxy")
	}

	// 3. A dial that loosens the live cap is refused.
	if _, err := b.EnsureEgressDial(ctx, "t-cap", EgressDialRequest{
		ScopeDomains: []string{"app.example.test"},
		RateCap:      &loose,
	}); err == nil || !errors.Is(err, ErrBadRequest) {
		t.Fatalf("looser dial err = %v, want ErrBadRequest", err)
	}
}

// TestKubernetesBackendEnsureEgressDialAppliesCaps is the Kubernetes counterpart:
// a first-request dial renders a proxy pod whose env carries the run caps, and a
// looser dial is refused.
func TestKubernetesBackendEnsureEgressDialAppliesCaps(t *testing.T) {
	rate := ratecap.RateCap{RunRPS: 5, RunBurst: 10, MaxWait: time.Second}
	loose := ratecap.RateCap{RunRPS: 50, RunBurst: 100, MaxWait: time.Second}

	f, srv := newFakeKubeAPI(t)
	panelLabels := map[string]string{"app.kubernetes.io/name": "artex", "app.kubernetes.io/component": "panel"}
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) {
		c.CapturePodLabels = panelLabels
	})
	ctx := context.Background()

	if _, err := b.EnsureEgressDial(ctx, "task-pd", EgressDialRequest{
		ScopeDomains: []string{"app.example.test"},
		ScopeCIDRs:   []string{"198.51.100.0/24"},
		RateCap:      &rate,
	}); err != nil {
		t.Fatalf("dial: %v", err)
	}
	kt := b.getTask("task-pd")
	if kt == nil || kt.proxyPod == "" {
		t.Fatalf("no proxy pod after dial: %+v", kt)
	}
	if kt.rateCap.Off() {
		t.Fatal("first-render dial did not store the cap on the task")
	}
	env := kubePodEnvMap(f.obj("pods", kt.proxyPod))
	if env[EnvRateRunRPS] == "" {
		t.Fatal("first-render dial left the proxy pod uncapped: no rate-cap env (the window this fixes)")
	}

	if _, err := b.EnsureEgressDial(ctx, "task-pd", EgressDialRequest{
		ScopeDomains: []string{"app.example.test"},
		ScopeCIDRs:   []string{"198.51.100.0/24"},
		RateCap:      &loose,
	}); err == nil || !errors.Is(err, ErrBadRequest) {
		t.Fatalf("looser dial err = %v, want ErrBadRequest", err)
	}
}

// TestKubernetesBackendEnsureEgressDialRetainsCapsOnSetupFailure checks that a
// Kubernetes setup failure does not drop the run's caps: the caps are retained
// on the task record (cleared only on delete), so a later dial that omits the
// caps still renders a capped proxy rather than an uncapped one.
func TestKubernetesBackendEnsureEgressDialRetainsCapsOnSetupFailure(t *testing.T) {
	t.Parallel()
	rate := ratecap.RateCap{RunRPS: 5, RunBurst: 10, MaxWait: time.Second}
	f, srv := newFakeKubeAPI(t)
	panelLabels := map[string]string{"app.kubernetes.io/name": "artex", "app.kubernetes.io/component": "panel"}
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) { c.CapturePodLabels = panelLabels })
	b.podDeletePoll = 5 * time.Millisecond
	f.podLinger = 2
	ctx := context.Background()

	h := kubeTaskHash("task-capfail")
	f.mu.Lock()
	f.podMode["artex-p-"+h] = "pull-error"
	f.mu.Unlock()

	// First dial carries the cap, but the proxy pod cannot come up.
	if _, err := b.EnsureEgressDial(ctx, "task-capfail", EgressDialRequest{
		ScopeDomains: []string{"app.example.test"},
		ScopeCIDRs:   []string{"198.51.100.0/24"},
		RateCap:      &rate,
	}); err == nil {
		t.Fatal("first dial should fail (proxy pod pull-error)")
	}

	// Let the proxy come up and retry WITHOUT caps. The run's cap must have
	// survived the failed setup, so the new proxy is still capped.
	f.mu.Lock()
	delete(f.podMode, "artex-p-"+h)
	f.mu.Unlock()
	if _, err := b.EnsureEgressDial(ctx, "task-capfail", EgressDialRequest{
		ScopeDomains: []string{"app.example.test"},
		ScopeCIDRs:   []string{"198.51.100.0/24"},
	}); err != nil {
		t.Fatalf("retry dial (nil caps): %v", err)
	}
	kt := b.getTask("task-capfail")
	if kt == nil || kt.proxyPod == "" {
		t.Fatalf("no proxy pod after retry: %+v", kt)
	}
	if kt.rateCap.Off() {
		t.Fatal("the failed setup dropped the run cap (regression)")
	}
	if env := kubePodEnvMap(f.obj("pods", kt.proxyPod)); env[EnvRateRunRPS] == "" {
		t.Fatal("retry after a failed setup rendered an uncapped proxy: the cap was not retained")
	}
}

// TestRunnerEgressDialValidatesAndCarriesCaps checks the runner door: the dial
// endpoint carries the caps through to the backend and validates them with the
// same rule as exec, so a mutation cap without capture is refused.
func TestRunnerEgressDialValidatesAndCarriesCaps(t *testing.T) {
	const runnerTok = "runner-secret-token-egress-dial-caps"
	panelTok, err := newPanelDialToken()
	if err != nil {
		t.Fatal(err)
	}
	fb := &fakeEgressDialBackend{resp: EgressDialResponse{Addr: "172.31.7.10:3130", Token: panelTok}}
	rs, err := NewRunnerServer(runnerTok, "test", fb)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	client := NewClient(srv.URL, runnerTok)
	ca, _ := testCert(t, true)
	rate := ratecap.RateCap{RunRPS: 5, RunBurst: 10, MaxWait: time.Second}
	mut := ratecap.MutationCap{Window: time.Minute, Max: 5, Pause: time.Minute}

	// A valid capped dial reaches the backend with both caps intact.
	if _, err := client.EnsureEgressDial(context.Background(), "task-1", EgressDialRequest{
		ScopeDomains: []string{"app.example.test"},
		Capture:      &ExecCapture{CACertPEM: ca, Token: "cap-tok"},
		RateCap:      &rate,
		MutationCap:  &mut,
	}); err != nil {
		t.Fatalf("valid capped dial: %v", err)
	}
	fb.mu.Lock()
	last := fb.calls[len(fb.calls)-1].req
	fb.mu.Unlock()
	if last.RateCap == nil || last.MutationCap == nil {
		t.Fatal("runner dropped the caps before the backend")
	}

	// A mutation cap without capture is refused, the same rule as exec.
	if _, err := client.EnsureEgressDial(context.Background(), "task-1", EgressDialRequest{
		ScopeDomains: []string{"app.example.test"},
		MutationCap:  &mut,
	}); err == nil {
		t.Fatal("mutation cap without capture accepted, want 400")
	}
}
