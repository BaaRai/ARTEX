package db

import (
	"fmt"
	"strings"
	"testing"
)

func TestNormalizeSourceFrontierCellsDedupeClampAndCap(t *testing.T) {
	longSurface := "https://app.example.test/" + strings.Repeat("segment/", 40)
	cells := []SourceFrontierCell{
		{Surface: longSurface, Vector: "source:SQLI", RiskArea: "injection", Actor: "anon"},
		{Surface: longSurface, Vector: "source:sqli", RiskArea: "injection", Actor: "anon", AssetID: 12},
		{Surface: "https://app.example.test/api/users/{id}", Vector: "", RiskArea: "IDOR", Actor: ""},
	}
	got, capped, err := normalizeSourceFrontierCells(cells)
	if err != nil {
		t.Fatalf("normalizeSourceFrontierCells: %v", err)
	}
	if capped {
		t.Fatal("small batch reported capped")
	}
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2: %+v", len(got), got)
	}
	if got[0].AssetID != 12 {
		t.Fatalf("deduplicated cell lost non-zero AssetID: %+v", got[0])
	}
	if len([]rune(got[0].Surface)) > MaxCoverageSurface {
		t.Fatalf("clamped surface too long: %d > %d", len([]rune(got[0].Surface)), MaxCoverageSurface)
	}
	if got[1].RiskArea != "idor_bola" {
		t.Fatalf("risk alias not canonicalized: got %q, want idor_bola", got[1].RiskArea)
	}

	// Exceeding MaxFrontierCellsPerTask caps cleanly.
	many := make([]SourceFrontierCell, 0, MaxFrontierCellsPerTask+50)
	for i := 0; i < MaxFrontierCellsPerTask+50; i++ {
		many = append(many, SourceFrontierCell{
			Surface:  fmt.Sprintf("https://app.example.test/r/%d", i),
			RiskArea: "injection",
		})
	}
	cappedCells, hitCap, err := normalizeSourceFrontierCells(many)
	if err != nil {
		t.Fatalf("many cells error: %v", err)
	}
	if !hitCap || len(cappedCells) != MaxFrontierCellsPerTask {
		t.Fatalf("cap = (%d, %v), want (%d, true)", len(cappedCells), hitCap, MaxFrontierCellsPerTask)
	}
}

func TestNormalizeSourceFrontierCellsRejectsInvalidInput(t *testing.T) {
	if _, _, err := normalizeSourceFrontierCells([]SourceFrontierCell{{Surface: "", RiskArea: "injection"}}); err == nil {
		t.Fatal("expected error for empty surface")
	}
	if _, _, err := normalizeSourceFrontierCells([]SourceFrontierCell{{Surface: "https://app.example.test/", RiskArea: ""}}); err == nil {
		t.Fatal("expected error for empty risk area")
	}
	if _, _, err := normalizeSourceFrontierCells([]SourceFrontierCell{{Surface: "https://app.example.test/", RiskArea: "injection", Actor: strings.Repeat("a", MaxCoverageActor+1)}}); err == nil {
		t.Fatal("expected error for oversized actor")
	}
}
