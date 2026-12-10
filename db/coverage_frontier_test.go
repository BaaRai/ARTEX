package db

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeTaskModeAndCoverage(t *testing.T) {
	mode, profile, classes, err := NormalizeTaskModeAndCoverage("", "", nil)
	if err != nil || mode != TaskModeGoal || profile != "" || len(classes) != 0 {
		t.Fatalf("default goal mode failed: mode=%q profile=%q classes=%v err=%v", mode, profile, classes, err)
	}

	// Coverage mode with no profile/classes defaults to web_api.
	mode, profile, classes, err = NormalizeTaskModeAndCoverage("coverage", "", nil)
	if err != nil || mode != TaskModeCoverage || profile != "web_api" || len(classes) == 0 {
		t.Fatalf("default coverage mode failed: mode=%q profile=%q classes=%v err=%v", mode, profile, classes, err)
	}

	// Built-in profile + custom class deduplicates and lowercases.
	mode, profile, classes, err = NormalizeTaskModeAndCoverage("COVERAGE", "auth_access", []string{"IDOR_BOLA", " Custom_Check "})
	if err != nil || mode != TaskModeCoverage || profile != "auth_access" {
		t.Fatalf("auth_access coverage failed: mode=%q profile=%q err=%v", mode, profile, err)
	}
	foundCustom := false
	idorCount := 0
	for _, c := range classes {
		if c == "custom_check" {
			foundCustom = true
		}
		if c == "idor_bola" {
			idorCount++
		}
	}
	if !foundCustom || idorCount != 1 {
		t.Fatalf("unexpected merged classes: %v", classes)
	}

	// Invalid mode and unknown profile fail cleanly.
	if _, _, _, err := NormalizeTaskModeAndCoverage("exhaustive", "", nil); !errors.Is(err, ErrTaskModeInvalid) {
		t.Fatalf("expected ErrTaskModeInvalid, got %v", err)
	}
	if _, _, _, err := NormalizeTaskModeAndCoverage("coverage", "nonexistent_profile", nil); !errors.Is(err, ErrCoverageProfileInvalid) {
		t.Fatalf("expected ErrCoverageProfileInvalid, got %v", err)
	}
}

func TestFrontierStateForOutcome(t *testing.T) {
	cases := []struct {
		name  string
		entry CoverageEntry
		want  string
	}{
		{"reported", CoverageEntry{Outcome: OutcomeReported}, FrontierStateVulnerable},
		{"clean with evidence", CoverageEntry{Outcome: OutcomeNoIssueFound, Evidence: "fact#10"}, FrontierStateVerifiedClean},
		{"clean missing evidence stays untested", CoverageEntry{Outcome: OutcomeNoIssueFound}, FrontierStateUntested},
		{"ruled_out with reason", CoverageEntry{Outcome: OutcomeRuledOut, Reason: "static asset"}, FrontierStateOutOfScope},
		{"ruled_out missing reason stays untested", CoverageEntry{Outcome: OutcomeRuledOut}, FrontierStateUntested},
		{"not_applicable with reason", CoverageEntry{Outcome: OutcomeNotApplicable, Reason: "no SQL"}, FrontierStateOutOfScope},
		{"needs_follow_up stays untested", CoverageEntry{Outcome: OutcomeNeedsFollowUp}, FrontierStateUntested},
	}
	for _, tc := range cases {
		if got := FrontierStateForOutcome(tc.entry); got != tc.want {
			t.Errorf("%s: FrontierStateForOutcome = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestBuildFrontierSummaryDeterministicPriority(t *testing.T) {
	cells := []FrontierCell{
		{Surface: "/b", RiskArea: "xss", State: FrontierStateRunning},
		{Surface: "/a", RiskArea: "sqli", State: FrontierStateVerifiedClean},
		{Surface: "/z", RiskArea: "idor", State: FrontierStateUntested, Actor: "user_a"},
		{Surface: "/a", RiskArea: "idor", State: FrontierStateUntested},
		{Surface: "/c", RiskArea: "ssrf", State: FrontierStateWaived},
	}
	rep := BuildFrontierSummary(TaskModeCoverage, "web_api", []string{"idor", "sqli", "xss"}, cells, 2)
	if rep.OpenCount != 3 || rep.TotalCount != 5 {
		t.Fatalf("counts mismatch: open=%d total=%d", rep.OpenCount, rep.TotalCount)
	}
	if len(rep.TopUncovered) != 2 {
		t.Fatalf("expected top 2 uncovered, got %d", len(rep.TopUncovered))
	}
	// Untested must rank ahead of running, ordered by risk_area -> surface -> actor.
	if rep.TopUncovered[0].Surface != "/a" || rep.TopUncovered[1].Surface != "/z" {
		t.Fatalf("unexpected priority order: %+v", rep.TopUncovered)
	}
	if !strings.Contains(rep.TopUncovered[1].String(), "[actor=user_a]") {
		t.Fatalf("expected actor tag in cell string, got %q", rep.TopUncovered[1].String())
	}
}
