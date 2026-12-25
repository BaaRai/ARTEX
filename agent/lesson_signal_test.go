package agent

import (
	"sort"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestLessonSignalAdjust pins the exact priority each candidate intent gets from
// the structured lesson signal. The planner's add_intent path calls
// LessonSignal.adjust (the unit under test — no stub), and the frontier
// dispatches by priority DESC, so a lower number ranks the intent later.
func TestLessonSignalAdjust(t *testing.T) {
	discourageSig := NewLessonSignal([]db.Lesson{
		{ID: 1, Kind: "negative", Cue: "SQL injection", Action: "Do not re-report without new mechanics (prior false_positive)"},
	})
	cautionSig := NewLessonSignal([]db.Lesson{
		{ID: 2, Kind: "caution", Cue: "path traversal", Action: "Recheck before reporting: a prior retest was inconclusive"},
	})
	encourageSig := NewLessonSignal([]db.Lesson{
		{ID: 3, Kind: "positive", Cue: "ssrf", Action: "Confirmed ssrf: fetch param reached internal host"},
	})
	// A present-but-irrelevant lesson: the signal is non-empty, its cue just does
	// not occur in the summary. This is the positive twin for every suppression
	// row — proof the match is selective, not a global on/off.
	irrelevantSig := NewLessonSignal([]db.Lesson{
		{ID: 4, Kind: "negative", Cue: "xml external entity", Action: "Do not re-report (prior duplicate)"},
	})

	const sqlSummary = "Probe /login for SQL injection on the auth form"
	const neutralSummary = "Enumerate /api endpoints for hidden routes"
	const ssrfSummary = "Test the image fetch param for SSRF to internal metadata"

	tests := []struct {
		name     string
		sig      LessonSignal
		base     int
		summary  string
		wantPrio int
		wantWarn string
	}{
		{
			name:     "negative lesson deprioritizes matching intent",
			sig:      discourageSig,
			base:     5,
			summary:  sqlSummary,
			wantPrio: 2,
			wantWarn: "a prior-task lesson warns against this direction (cue sql injection); deprioritized from 5 to 2 — verify before reuse",
		},
		{
			name:     "positive twin: same signal leaves a non-matching intent untouched",
			sig:      discourageSig,
			base:     5,
			summary:  neutralSummary,
			wantPrio: 5,
			wantWarn: "",
		},
		{
			name:     "caution lesson also deprioritizes",
			sig:      cautionSig,
			base:     5,
			summary:  "Attempt path traversal on the download endpoint",
			wantPrio: 2,
			wantWarn: "a prior-task lesson warns against this direction (cue path traversal); deprioritized from 5 to 2 — verify before reuse",
		},
		{
			name:     "positive lesson boosts a recommended intent",
			sig:      encourageSig,
			base:     5,
			summary:  ssrfSummary,
			wantPrio: 7,
			wantWarn: "",
		},
		{
			name:     "deprioritization clamps at the floor, never below 1",
			sig:      discourageSig,
			base:     2,
			summary:  sqlSummary,
			wantPrio: 1,
			wantWarn: "a prior-task lesson warns against this direction (cue sql injection); deprioritized from 2 to 1 — verify before reuse",
		},
		{
			name:     "boost clamps at the ceiling of 10",
			sig:      encourageSig,
			base:     9,
			summary:  ssrfSummary,
			wantPrio: 10,
			wantWarn: "",
		},
		{
			name:     "positive twin: present but irrelevant lesson keeps the intent's rank",
			sig:      irrelevantSig,
			base:     5,
			summary:  sqlSummary,
			wantPrio: 5,
			wantWarn: "",
		},
		{
			name:     "empty signal is inert",
			sig:      LessonSignal{},
			base:     5,
			summary:  sqlSummary,
			wantPrio: 5,
			wantWarn: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotPrio, gotWarn := tc.sig.adjust(tc.base, tc.summary)
			if gotPrio != tc.wantPrio {
				t.Fatalf("adjust(%d, %q) priority = %d, want %d", tc.base, tc.summary, gotPrio, tc.wantPrio)
			}
			if gotWarn != tc.wantWarn {
				t.Fatalf("adjust(%d, %q) warn = %q, want %q", tc.base, tc.summary, gotWarn, tc.wantWarn)
			}
		})
	}
}

// TestNewLessonSignalDropsNoisyCues pins which structured lessons become
// actionable cues. Short and stoplisted cues are dropped so they cannot flood
// matches; a real multi-word cue is kept.
func TestNewLessonSignalDropsNoisyCues(t *testing.T) {
	tests := []struct {
		name      string
		lessons   []db.Lesson
		wantEmpty bool
	}{
		{
			name:      "generic fallback cue 'finding' is dropped",
			lessons:   []db.Lesson{{ID: 1, Kind: "negative", Cue: "finding"}},
			wantEmpty: true,
		},
		{
			name:      "too-short cue is dropped",
			lessons:   []db.Lesson{{ID: 2, Kind: "negative", Cue: "xxe"}},
			wantEmpty: true,
		},
		{
			name:      "positive twin: a real multi-word cue is kept",
			lessons:   []db.Lesson{{ID: 3, Kind: "negative", Cue: "command injection"}},
			wantEmpty: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := NewLessonSignal(tc.lessons).Empty()
			if got != tc.wantEmpty {
				t.Fatalf("NewLessonSignal(%v).Empty() = %v, want %v", tc.lessons, got, tc.wantEmpty)
			}
		})
	}
}

// TestLessonSignalRanksDiscouragedIntentBelowNeutral is the ACCEPT check: given a
// lesson that discourages intent X, the planner ranks X below a neutral intent Y;
// the positive twin shows that with no relevant lesson X keeps its original
// (first) rank. Ranking mirrors the production frontier (priority DESC, stable by
// creation order), realized here over the adjusted priorities add_intent writes.
func TestLessonSignalRanksDiscouragedIntentBelowNeutral(t *testing.T) {
	const xSummary = "Probe /login for SQL injection on the auth form" // intent X
	const ySummary = "Enumerate /api endpoints for hidden routes"      // neutral intent Y
	const base = 5

	type cand struct {
		name string
		prio int
		idx  int // creation order (tie-break, like node id ASC)
	}
	// rank orders candidates the way the frontier would: priority DESC, then
	// creation order ASC. Returns the names top-first.
	rank := func(sig LessonSignal) []string {
		cands := []cand{}
		for i, c := range []struct {
			name, summary string
		}{{"X", xSummary}, {"Y", ySummary}} {
			p, _ := sig.adjust(base, c.summary)
			cands = append(cands, cand{name: c.name, prio: p, idx: i})
		}
		sort.SliceStable(cands, func(a, b int) bool {
			if cands[a].prio != cands[b].prio {
				return cands[a].prio > cands[b].prio
			}
			return cands[a].idx < cands[b].idx
		})
		order := make([]string, len(cands))
		for i, c := range cands {
			order[i] = c.name
		}
		return order
	}

	// NEGATIVE: a lesson discourages X -> X ranks below Y even though X was created
	// first and both share base priority 5.
	discourage := NewLessonSignal([]db.Lesson{
		{ID: 1, Kind: "negative", Cue: "SQL injection", Action: "Do not re-report (prior false_positive)"},
	})
	gotNeg := rank(discourage)
	wantNeg := []string{"Y", "X"}
	if !equalStrings(gotNeg, wantNeg) {
		t.Fatalf("with discouraging lesson, rank = %v, want %v (X must rank below Y)", gotNeg, wantNeg)
	}

	// POSITIVE TWIN: no relevant lesson -> X keeps its original first rank.
	none := NewLessonSignal(nil)
	gotPos := rank(none)
	wantPos := []string{"X", "Y"}
	if !equalStrings(gotPos, wantPos) {
		t.Fatalf("with no relevant lesson, rank = %v, want %v (X keeps its original rank)", gotPos, wantPos)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
