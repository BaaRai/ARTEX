package agent

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// summaries extracts the intent summaries in order, so ordering assertions read
// as the exact expected sequence rather than index math.
func summaries(t *testing.T, intents []map[string]any) []string {
	t.Helper()
	out := make([]string, 0, len(intents))
	for _, m := range intents {
		s, ok := m["summary"].(string)
		if !ok {
			t.Fatalf("intent missing string summary: %+v", m)
		}
		out = append(out, s)
	}
	return out
}

func eqStrings(a, b []string) bool {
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

// TestRankOpenIntentsByFrontierGoalMode proves the closed loop: in goal mode the
// coverage frontier now reorders the planner's open-intent list so an intent
// pointed at a frontier-high-value surface is dispatched before one pointed at a
// low-value surface. The positive twin (empty/flat frontier) must leave the
// input order byte-for-byte unchanged, and the coverage-mode case must also stay
// unchanged (goal mode must not be converted into coverage mode).
func TestRankOpenIntentsByFrontierGoalMode(t *testing.T) {
	// Input order deliberately puts the low-value target first.
	input := func() []map[string]any {
		return []map[string]any{
			{"id": int64(1), "summary": "Fuzz inputs on https://low.test/report", "state": "open"},
			{"id": int64(2), "summary": "Enumerate routes on https://high.test/api", "state": "open"},
		}
	}

	// Frontier TopUncovered is already stage-ordered by BuildFrontierSummary:
	// high.test (route_discovery, stage 0) ranks above low.test (injection,
	// stage 2). So worth(high.test) > worth(low.test), and intent 2 must move
	// ahead of intent 1.
	goalCells := []db.FrontierCell{
		{Surface: "https://high.test/api", RiskArea: "route_discovery", State: db.FrontierStateUntested},
		{Surface: "https://low.test/report", RiskArea: "injection", State: db.FrontierStateUntested},
	}

	tests := []struct {
		name string
		fn   func(int64) (*db.CoverageFrontierReport, error)
		want []string
	}{
		{
			name: "goal mode high-value target ranked first",
			fn: func(int64) (*db.CoverageFrontierReport, error) {
				return db.BuildFrontierSummary(db.TaskModeGoal, "web_api", []string{"route_discovery", "injection"}, goalCells, db.MaxFrontierCellsPerTask), nil
			},
			want: []string{
				"Enumerate routes on https://high.test/api",
				"Fuzz inputs on https://low.test/report",
			},
		},
		{
			name: "goal mode empty frontier leaves order unchanged",
			fn: func(int64) (*db.CoverageFrontierReport, error) {
				return db.BuildFrontierSummary(db.TaskModeGoal, "web_api", []string{"route_discovery", "injection"}, nil, db.MaxFrontierCellsPerTask), nil
			},
			want: []string{
				"Fuzz inputs on https://low.test/report",
				"Enumerate routes on https://high.test/api",
			},
		},
		{
			name: "coverage mode is not reordered by this advisory path",
			fn: func(int64) (*db.CoverageFrontierReport, error) {
				return db.BuildFrontierSummary(db.TaskModeCoverage, "web_api", []string{"route_discovery", "injection"}, goalCells, db.MaxFrontierCellsPerTask), nil
			},
			want: []string{
				"Fuzz inputs on https://low.test/report",
				"Enumerate routes on https://high.test/api",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ts := &ToolSet{frontierSummaryFn: tc.fn}
			got := summaries(t, ts.rankOpenIntentsByFrontier(input()))
			if !eqStrings(got, tc.want) {
				t.Fatalf("rankOpenIntentsByFrontier order = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestRankIntentsByFrontierCellsAssetMatch proves the asset_id matching arm of
// the same advisory re-rank: the frontier's highest-value cell is anchored to an
// asset by id (its surface is a bare path with no host), and the intent that
// anchors on that asset must be ranked first. Positive twin: an intent whose
// asset id the frontier does not mark stays after the matched one, and an empty
// frontier leaves the order unchanged.
func TestRankIntentsByFrontierCellsAssetMatch(t *testing.T) {
	intents := []map[string]any{
		{"id": int64(1), "summary": "Check logic flaws", "asset_ids": []any{float64(77)}},
		{"id": int64(2), "summary": "Check access control", "asset_ids": []any{float64(42)}},
	}
	cells := []db.FrontierCell{
		{Surface: "/admin", RiskArea: "idor_bola", State: db.FrontierStateUntested, AssetID: 42},
		{Surface: "/report", RiskArea: "injection", State: db.FrontierStateUntested, AssetID: 77},
	}
	// BuildFrontierSummary ranks idor_bola (stage 1, asset 42) above injection
	// (stage 2, asset 77), so intent 2 (asset 42) must move first.
	rep := db.BuildFrontierSummary(db.TaskModeGoal, "web_api", []string{"idor_bola", "injection"}, cells, db.MaxFrontierCellsPerTask)
	got := summaries(t, rankIntentsByFrontierCells(intents, rep.TopUncovered))
	want := []string{"Check access control", "Check logic flaws"}
	if !eqStrings(got, want) {
		t.Fatalf("asset-matched order = %v, want %v", got, want)
	}

	// Positive twin: empty frontier -> unchanged input order.
	gotEmpty := summaries(t, rankIntentsByFrontierCells(intents, nil))
	wantEmpty := []string{"Check logic flaws", "Check access control"}
	if !eqStrings(gotEmpty, wantEmpty) {
		t.Fatalf("empty-frontier order = %v, want %v", gotEmpty, wantEmpty)
	}
}

// TestFrontierSurfaceHost pins the host extraction used for matching: full URLs,
// bare host/path, and host:port all yield the host; a path-only surface yields
// "" so it can only match by asset id, never by a spurious host substring.
func TestFrontierSurfaceHost(t *testing.T) {
	cases := []struct {
		surface string
		want    string
	}{
		{"https://api.alpha.test/orders", "api.alpha.test"},
		{"HTTP://Api.Beta.Test", "api.beta.test"},
		{"bare.host.test/path", "bare.host.test"},
		{"host.test:8443/x", "host.test"},
		{"/admin", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := frontierSurfaceHost(c.surface); got != c.want {
			t.Fatalf("frontierSurfaceHost(%q) = %q, want %q", c.surface, got, c.want)
		}
	}
}
