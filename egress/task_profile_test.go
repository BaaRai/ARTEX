package egress

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/scenario"
)

// The scenario package orders profiles by strictness without importing
// egress; pin that ordering to the real RPS values here.
func TestStricterNoiseMatchesProfileRates(t *testing.T) {
	names := []string{"quiet", "balanced", "aggressive", "off"}
	for i, stricter := range names {
		for _, looser := range names[i+1:] {
			if got := scenario.StricterNoise(stricter, looser); got != stricter {
				t.Fatalf("StricterNoise(%q, %q) = %q, want %q", stricter, looser, got, stricter)
			}
			sp, _ := ProfileByName(stricter)
			lp, _ := ProfileByName(looser)
			if sp.RPS != 0 && lp.RPS != 0 && sp.RPS >= lp.RPS {
				t.Fatalf("%s RPS %v is not stricter than %s RPS %v", stricter, sp.RPS, looser, lp.RPS)
			}
		}
	}
}

func TestGovernorForTaskNoise(t *testing.T) {
	prev := CurrentProfile()
	t.Cleanup(func() { SetProfile(prev) })

	// Global off: a quiet preset task gets a quiet governor, a task without
	// a preset (or with an unknown one) gets Current() itself.
	SetProfile(Profile{Name: "off"})
	if g := GovernorForTaskNoise(""); g != Current() {
		t.Fatal("no preset must resolve to Current()")
	}
	if g := GovernorForTaskNoise("loud"); g != Current() {
		t.Fatal("unknown task noise must resolve to Current()")
	}
	quiet := GovernorForTaskNoise("quiet")
	if quiet == Current() || quiet.Profile().Name != "quiet" {
		t.Fatalf("quiet task under global off = %q, want its own quiet governor", quiet.Profile().Name)
	}
	if again := GovernorForTaskNoise("quiet"); again != quiet {
		t.Fatal("task governors must be shared per effective profile")
	}
	if p := EffectiveProfileForTask("quiet"); p.Name != "quiet" {
		t.Fatalf("EffectiveProfileForTask(quiet) = %q", p.Name)
	}
	if p := EffectiveProfileForTask(""); p.Name != "off" {
		t.Fatalf("EffectiveProfileForTask(\"\") = %q, want the global off", p.Name)
	}

	// Global quiet: a Lab (aggressive) preset can never loosen it.
	SetProfile(Profiles["quiet"])
	if g := GovernorForTaskNoise("aggressive"); g != Current() {
		t.Fatal("aggressive preset loosened the global quiet profile")
	}
	if p := EffectiveProfileForTask("aggressive"); p.Name != "quiet" {
		t.Fatalf("EffectiveProfileForTask(aggressive) under global quiet = %q", p.Name)
	}

	// Global balanced: a quiet preset tightens, an aggressive one does not loosen.
	SetProfile(Profiles["balanced"])
	if g := GovernorForTaskNoise("quiet"); g.Profile().Name != "quiet" {
		t.Fatalf("quiet task under global balanced = %q", g.Profile().Name)
	}
	if g := GovernorForTaskNoise("aggressive"); g != Current() {
		t.Fatal("aggressive preset loosened the global balanced profile")
	}
}

// A stricter preset governor must count against the global per-host caps,
// not add its own slot on top: with global balanced's 2 slots for a host
// taken by ordinary traffic, a quiet preset request to the same host waits
// instead of becoming a third request in flight.
func TestGovernorForTaskNoiseCountsAgainstGlobalCaps(t *testing.T) {
	prev := CurrentProfile()
	t.Cleanup(func() { SetProfile(prev) })
	global := SetProfile(Profiles["balanced"]) // MaxPerHost 2
	ctx := context.Background()
	release1, err := global.acquire(ctx, "api.example")
	if err != nil {
		t.Fatal(err)
	}
	defer release1()
	release2, err := global.acquire(ctx, "api.example")
	if err != nil {
		t.Fatal(err)
	}
	defer release2()

	quiet := GovernorForTaskNoise("quiet")
	if quiet.also != global {
		t.Fatal("preset governor does not also acquire the global governor")
	}
	short, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	if _, err := quiet.acquire(short, "api.example"); err == nil {
		t.Fatal("preset request exceeded the global per-host cap")
	}
	// Once an ordinary slot frees, the preset request proceeds — and still
	// holds the quiet governor's single slot, so a second preset request to
	// the host waits even though a global slot is free.
	release2()
	releasePreset, err := quiet.acquire(ctx, "api.example")
	if err != nil {
		t.Fatal(err)
	}
	defer releasePreset()
	short2, cancel2 := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel2()
	if _, err := quiet.acquire(short2, "api.example"); err == nil {
		t.Fatal("second preset request exceeded the quiet per-host cap")
	}
	// A different host is unaffected by the filled host's slots.
	releaseOther, err := quiet.acquire(ctx, "other.example")
	if err != nil {
		t.Fatal(err)
	}
	releaseOther()
}

// A preset governor replaced by SetProfile must leave the cache with its
// global governor: the new global governor builds a fresh preset governor
// against itself, and nothing package-level retains the old pair (the cache
// lives on the global governor, so the old graph is collectable once its
// in-flight requests finish).
func TestPresetGovernorsAreCachedOnTheGlobalGovernor(t *testing.T) {
	prev := CurrentProfile()
	t.Cleanup(func() { SetProfile(prev) })

	first := SetProfile(Profiles["balanced"])
	quietFirst := GovernorForTaskNoise("quiet")
	if quietFirst.also != first {
		t.Fatal("preset governor does not also acquire the first global governor")
	}
	if cached, ok := first.presets.Load("quiet"); !ok || cached.(*Governor) != quietFirst {
		t.Fatal("preset governor is not cached on its global governor")
	}

	second := SetProfile(Profiles["balanced"])
	quietSecond := GovernorForTaskNoise("quiet")
	if quietSecond == quietFirst {
		t.Fatal("preset governor survived the global governor replacement")
	}
	if quietSecond.also != second {
		t.Fatal("preset governor does not also acquire the new global governor")
	}
	if again := GovernorForTaskNoise("quiet"); again != quietSecond {
		t.Fatal("preset governor is not shared under the new global governor")
	}
	// Repeated replacements keep one preset entry on the live governor,
	// not one retained entry per replaced governor.
	for range 3 {
		SetProfile(Profiles["balanced"])
		GovernorForTaskNoise("quiet")
	}
	entries := 0
	Current().presets.Range(func(_, _ any) bool { entries++; return true })
	if entries != 1 {
		t.Fatalf("live global governor caches %d preset governors, want 1", entries)
	}
}

// While a preset request waits for global capacity, a 429/503 can pause the
// preset governor's host for longer than the global governor's pause (each
// caps at its own MaxDelay). The acquisition must revalidate the preset
// pause after the global wait, give the global capacity back while it
// waits, and only then send.
func TestAcquireRevalidatesPresetPauseAfterGlobalWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		global := New(Profile{Name: "global", RPS: 100, Burst: 10, MaxPerHost: 2, MaxGlobal: 1})
		preset := New(Profile{Name: "preset", RPS: 100, Burst: 10, MaxPerHost: 2, MaxGlobal: 8})
		preset.also = global

		// Fill the global governor's only slot with another host, so the
		// preset request passes its own governor and then waits on global.
		releaseOther, err := global.acquire(context.Background(), "other.example")
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		done := make(chan error, 1)
		go func() {
			release, err := preset.acquire(context.Background(), "api.example")
			if err == nil {
				release()
			}
			done <- err
		}()
		synctest.Wait() // the preset request now waits for global capacity

		// A response pauses the preset host for 2s while it waits; the
		// global capacity then frees at once.
		preset.pause(preset.host("api.example"), 2*time.Second)
		releaseOther()
		synctest.Wait()

		if n := len(global.global); n != 0 {
			t.Errorf("%d global slots held during the preset pause, want 0", n)
		}
		// The discarded global acquisition sent nothing: neither host's
		// RPM counter may move until the request actually proceeds.
		if got := global.host("api.example").sent; got != 0 {
			t.Errorf("global sent = %d during the preset pause, want 0 (discarded acquisition)", got)
		}
		if got := preset.host("api.example").sent; got != 0 {
			t.Errorf("preset sent = %d during the preset pause, want 0", got)
		}
		select {
		case err := <-done:
			t.Fatalf("acquire returned during the preset pause: %v", err)
		default:
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d < 2*time.Second {
			t.Errorf("sent after %s, want the 2s preset pause", d)
		}
		// One send, counted once on each governor — not once per
		// acquisition attempt.
		if got := global.host("api.example").sent; got != 1 {
			t.Errorf("global sent = %d, want 1", got)
		}
		if got := preset.host("api.example").sent; got != 1 {
			t.Errorf("preset sent = %d, want 1", got)
		}
	})
}

// A preset request's 429/503 pauses the preset host by the preset profile's
// backoff, but the global host only by the global profile's own backoff:
// unrelated calls sharing the global governor must not inherit the quiet
// preset's longer first delay.
func TestPresetBackoffDoesNotLengthenGlobalPause(t *testing.T) {
	global := New(Profile{Name: "global", RPS: 100, Burst: 10, MaxPerHost: 2, MaxGlobal: 8,
		BaseDelay: 500 * time.Millisecond, MaxDelay: 10 * time.Second})
	preset := New(Profile{Name: "preset", RPS: 100, Burst: 10, MaxPerHost: 2, MaxGlobal: 8,
		BaseDelay: 2 * time.Second, MaxDelay: 30 * time.Second})
	preset.also = global
	base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{},
			Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	})
	tr := &transport{g: preset, base: base}
	// POST: never retried, so the pauses recorded are the first backoff's.
	req, err := http.NewRequest(http.MethodPost, "https://api.example/", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	resp, err := tr.send(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if wait := time.Until(global.host("api.example").notBefore); wait > time.Second {
		t.Errorf("global host paused %s after a preset 429, want the global profile's ~500ms, not the preset's 2s", wait)
	}
	if wait := time.Until(preset.host("api.example").notBefore); wait < 1500*time.Millisecond {
		t.Errorf("preset host paused %s, want ~2s from %s", wait, start)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }
