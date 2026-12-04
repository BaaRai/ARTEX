package detectvalidate

import (
	"errors"
	"testing"
	"time"
)

func TestComputeWindowsUsesUnixSecondsAndPads(t *testing.T) {
	// 2026-11-20T12:00:00Z and 12:10:00Z in Unix SECONDS (exchanges.ts is time.Now().Unix()).
	a := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC).Unix()
	b := a + 600
	ws, err := ComputeWindows([]int64{b, a, 0, -5}, DefaultWindowConfig())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ws.Attack.Timespan(), "2026-11-20T11:45:00Z/2026-11-20T12:25:00Z"; got != want {
		t.Errorf("attack = %s, want %s", got, want)
	}
	if got, want := ws.Baseline1d.Timespan(), "2026-11-19T11:45:00Z/2026-11-19T12:25:00Z"; got != want {
		t.Errorf("baseline_1d = %s, want %s", got, want)
	}
	if got, want := ws.Baseline7d.Timespan(), "2026-11-13T11:45:00Z/2026-11-13T12:25:00Z"; got != want {
		t.Errorf("baseline_7d = %s, want %s", got, want)
	}
	// A milliseconds value would land in the year 50000+ and be refused as too wide or odd; seconds are the unit.
	if ws.FirstTraffic.Year() != 2026 {
		t.Errorf("first traffic year %d", ws.FirstTraffic.Year())
	}
}

func TestComputeWindowsNoTrafficAndTooWide(t *testing.T) {
	if _, err := ComputeWindows(nil, DefaultWindowConfig()); !errors.Is(err, ErrNoTraffic) {
		t.Errorf("no traffic: %v", err)
	}
	if _, err := ComputeWindows([]int64{0, -1}, DefaultWindowConfig()); !errors.Is(err, ErrNoTraffic) {
		t.Errorf("only invalid times: %v", err)
	}
	if _, err := ComputeWindows([]int64{1_700_000_000, 1_700_000_000 + 7*3600}, DefaultWindowConfig()); !errors.Is(err, ErrWindowTooWide) {
		t.Errorf("wide: %v", err)
	}
}

func TestCheckIngestion(t *testing.T) {
	last := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	ws := Windows{LastTraffic: last}
	if s := CheckIngestion(ws, last.Add(3*time.Minute), 10*time.Minute); s.Ready || !s.NotBefore.Equal(last.Add(10*time.Minute)) || s.AgeSeconds != 180 {
		t.Errorf("too early: %+v", s)
	}
	if s := CheckIngestion(ws, last.Add(10*time.Minute), 10*time.Minute); !s.Ready {
		t.Errorf("exactly the minimum age is ready: %+v", s)
	}
	if s := CheckIngestion(ws, last.Add(-time.Hour), time.Minute); s.AgeSeconds != 0 {
		t.Errorf("negative age not clamped: %+v", s)
	}
}

func TestKnownWindowsMergeAndCap(t *testing.T) {
	base := int64(1_700_000_000)
	ws, cut := KnownWindows([]int64{base + 3600*5, base, base + 60, 0}, 15*time.Minute, 0)
	if cut || len(ws) != 2 {
		t.Fatalf("windows = %v cut=%v", ws, cut)
	}
	if ws[0].End != time.Unix(base+60, 0).UTC().Add(15*time.Minute) {
		t.Errorf("first window not merged: %v", ws[0])
	}
	if ws2, cut := KnownWindows([]int64{base, base + 86400, base + 2*86400}, time.Minute, 2); !cut || len(ws2) != 2 {
		t.Errorf("cap: %v %v", ws2, cut)
	}
}
