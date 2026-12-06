package egress

import (
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

// Onda 3.2 anti-lockout (P1 remainder): per-host 429/503 counters become
// visible, and a money-path WRITE opens a per-host conversion window in which
// that host alone runs BALANCED pacing while the global profile stays
// aggressive ("balanced na hora do saque/conversão, aggressive no recon").

func TestEffectiveProfileMoneyWindowPure(t *testing.T) {
	bal, okBal := ProfileByName("balanced")
	agg, okAgg := ProfileByName("aggressive")
	if !okBal || !okAgg {
		t.Fatalf("profiles missing: balanced=%v aggressive=%v", okBal, okAgg)
	}
	now := time.Now()

	h := &hostState{}
	if got := effectiveProfile(h, agg, now); got.RPS != agg.RPS || got.Burst != agg.Burst {
		t.Fatalf("no window must keep the configured profile, got %g/%d", got.RPS, got.Burst)
	}

	h.moneyWindowUntil = now.Add(30 * time.Minute)
	if got := effectiveProfile(h, agg, now); got.RPS != bal.RPS || got.Burst != bal.Burst {
		t.Fatalf("active money window must run balanced rates (%g/%d), got %g/%d",
			bal.RPS, bal.Burst, got.RPS, got.Burst)
	}
	if got := effectiveProfile(h, agg, now.Add(31*time.Minute)); got.RPS != agg.RPS {
		t.Fatal("expired window must restore the configured profile")
	}
}

func TestHostStatusCountersAndMoneyWindowViaTransport(t *testing.T) {
	p := Profile{Name: "t6", RPS: 500, Burst: 500, MaxPerHost: 50, MaxGlobal: 50,
		CacheTTL: 0, MaxRetries: 0, BaseDelay: time.Millisecond, MaxDelay: 10 * time.Millisecond}
	g := New(p)
	var n atomic.Int64
	srv := newServer(t, 0, func(_ int64, w http.ResponseWriter, _ *http.Request) {
		switch c := n.Add(1); {
		case c <= 2:
			w.WriteHeader(http.StatusTooManyRequests)
		case c == 3:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			_, _ = w.Write([]byte("ok"))
		}
	})
	ctx := task("t6-money")
	do(t, g, ctx, "GET", srv.URL+"/plain-one")             // 429
	do(t, g, ctx, "GET", srv.URL+"/plain-two")             // 429
	do(t, g, ctx, "GET", srv.URL+"/plain-three")           // 503
	do(t, g, ctx, "POST", srv.URL+"/wallet/pay?amount=50") // money WRITE → window opens

	snap := g.Snapshot()
	if len(snap) != 1 {
		t.Fatalf("snapshot rows = %d, want exactly the one test host: %+v", len(snap), snap)
	}
	hn := snap[0]
	if hn.Count429 != 2 || hn.Count503 != 1 {
		t.Fatalf("counters = 429:%d 503:%d, want 2/1", hn.Count429, hn.Count503)
	}
	if !hn.MoneyWindow {
		t.Fatal("money window not active after a POST to /wallet/pay?amount=50")
	}
	// The window softens pacing for THAT host only, against its own profile:
	u, _ := url.Parse(srv.URL + "/wallet/pay")
	h := g.host(HostKey(u))
	bal, _ := ProfileByName("balanced")
	if eff := effectiveProfile(h, p, time.Now()); eff.RPS != bal.RPS {
		t.Fatalf("host pacing inside window = %g rps, want balanced %g", eff.RPS, bal.RPS)
	}
	// A different host with no money hit keeps the configured profile.
	other := &hostState{}
	if eff := effectiveProfile(other, p, time.Now()); eff.RPS != p.RPS {
		t.Fatalf("untouched host pacing = %g rps, want configured %g", eff.RPS, p.RPS)
	}
}
