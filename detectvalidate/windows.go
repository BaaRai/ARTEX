package detectvalidate

import (
	"errors"
	"fmt"
	"sort"
	"time"
)

// Window kinds, the same names as the window kinds of the per-query result rows.
const (
	WindowAttack     = "attack"
	WindowBaseline1d = "baseline_1d"
	WindowBaseline7d = "baseline_7d"
)

// Window is a closed span of time. The Log Analytics API takes it as the timespan parameter: the span is the bound,
// the query text is never edited to add a time predicate.
type Window struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// Timespan is the ISO 8601 interval form the query API expects.
func (w Window) Timespan() string {
	return w.Start.UTC().Format(time.RFC3339) + "/" + w.End.UTC().Format(time.RFC3339)
}

func (w Window) valid() bool { return w.End.After(w.Start) }

// ErrNoTraffic is returned when a finding has no bound traffic: there is no attack window, so nothing can be
// validated. The rules stay unvalidated and the reason says why.
var ErrNoTraffic = errors.New("the finding has no bound traffic, so there is no attack window to validate against")

// ErrWindowTooWide is returned when the bound traffic spans more than the configured maximum. A rule validated over
// days of unrelated traffic proves nothing, and the 7 day baseline would be shifted by an arbitrary amount.
var ErrWindowTooWide = errors.New("the bound traffic spans too long a period for a meaningful validation window")

// WindowConfig holds the tunables of the window computation.
type WindowConfig struct {
	// Pad widens the attack window on both sides of the bound traffic (specification: 15 minutes).
	Pad time.Duration
	// MaxSpan is the longest attack window, padding included, that is accepted.
	MaxSpan time.Duration
}

// DefaultWindowConfig is the specification's padding and a 6 hour cap.
func DefaultWindowConfig() WindowConfig {
	return WindowConfig{Pad: 15 * time.Minute, MaxSpan: 6 * time.Hour}
}

// Windows are the three server-computed windows of one finding.
type Windows struct {
	Attack     Window `json:"attack"`
	Baseline1d Window `json:"baseline_1d"`
	Baseline7d Window `json:"baseline_7d"`
	// FirstTraffic and LastTraffic are the unpadded bounds, used for the ingestion-delay check.
	FirstTraffic time.Time `json:"first_traffic"`
	LastTraffic  time.Time `json:"last_traffic"`
}

// Get returns the window of a kind.
func (w Windows) Get(kind string) (Window, bool) {
	switch kind {
	case WindowAttack:
		return w.Attack, true
	case WindowBaseline1d:
		return w.Baseline1d, true
	case WindowBaseline7d:
		return w.Baseline7d, true
	}
	return Window{}, false
}

// ComputeWindows turns the capture times of the bound traffic into the three windows. capturedAt values are Unix
// SECONDS: traffic_evidence_snapshots.captured_at is written from exchanges.ts, which traffic/traffic.go and
// traffic/external.go fill with time.Now().Unix(). Values that are not positive are ignored (a snapshot without a
// time cannot place a window).
func ComputeWindows(capturedAt []int64, cfg WindowConfig) (Windows, error) {
	var lo, hi int64
	n := 0
	for _, c := range capturedAt {
		if c <= 0 {
			continue
		}
		if n == 0 || c < lo {
			lo = c
		}
		if n == 0 || c > hi {
			hi = c
		}
		n++
	}
	if n == 0 {
		return Windows{}, ErrNoTraffic
	}
	first, last := time.Unix(lo, 0).UTC(), time.Unix(hi, 0).UTC()
	att := Window{Start: first.Add(-cfg.Pad), End: last.Add(cfg.Pad)}
	if cfg.MaxSpan > 0 && att.End.Sub(att.Start) > cfg.MaxSpan {
		return Windows{}, fmt.Errorf("%w: %s, at most %s", ErrWindowTooWide, att.End.Sub(att.Start).Round(time.Second), cfg.MaxSpan)
	}
	shift := func(d time.Duration) Window { return Window{Start: att.Start.Add(-d), End: att.End.Add(-d)} }
	return Windows{Attack: att, Baseline1d: shift(24 * time.Hour), Baseline7d: shift(7 * 24 * time.Hour), FirstTraffic: first, LastTraffic: last}, nil
}

// IngestionStatus says whether the telemetry of a window can be expected to have arrived.
type IngestionStatus struct {
	// Ready is true when the last bound traffic is at least MinAge old.
	Ready bool `json:"ready"`
	// NotBefore is the earliest time a validation is meaningful.
	NotBefore time.Time `json:"not_before"`
	// AgeSeconds is how long after the last bound traffic the query ran (or would run); negative is clamped to 0.
	AgeSeconds int64 `json:"age_seconds"`
}

// CheckIngestion applies the ingestion-delay rule: Log Analytics lags by minutes, so a window younger than minAge
// is not queried. now is passed in; the age is measured from the last bound traffic, not from the padded end.
func CheckIngestion(w Windows, now time.Time, minAge time.Duration) IngestionStatus {
	nb := w.LastTraffic.Add(minAge)
	age := int64(now.Sub(w.LastTraffic) / time.Second)
	if age < 0 {
		age = 0
	}
	return IngestionStatus{Ready: !now.Before(nb), NotBefore: nb, AgeSeconds: age}
}

// KnownWindows turns capture times of other bound traffic of the same task into merged attack windows (each time
// padded by pad, overlapping windows merged), at most max of them (the earliest kept; the result says when it cut).
func KnownWindows(times []int64, pad time.Duration, max int) (ws []Window, cut bool) {
	var ts []int64
	for _, t := range times {
		if t > 0 {
			ts = append(ts, t)
		}
	}
	sort.Slice(ts, func(i, j int) bool { return ts[i] < ts[j] })
	for _, t := range ts {
		w := Window{Start: time.Unix(t, 0).UTC().Add(-pad), End: time.Unix(t, 0).UTC().Add(pad)}
		if n := len(ws); n > 0 && !w.Start.After(ws[n-1].End) {
			if w.End.After(ws[n-1].End) {
				ws[n-1].End = w.End
			}
			continue
		}
		ws = append(ws, w)
	}
	if max > 0 && len(ws) > max {
		return ws[:max], true
	}
	return ws, false
}

// intersect returns the overlap of two windows and whether it is non-empty.
func intersect(a, b Window) (Window, bool) {
	s, e := a.Start, a.End
	if b.Start.After(s) {
		s = b.Start
	}
	if b.End.Before(e) {
		e = b.End
	}
	w := Window{Start: s, End: e}
	return w, w.valid()
}
