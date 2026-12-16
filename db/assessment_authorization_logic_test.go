package db

import (
	"testing"
	"time"
)

func tp(t time.Time) *time.Time { return &t }

func TestWindowActive(t *testing.T) {
	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	start := base.Add(-time.Hour)
	end := base.Add(time.Hour)
	cases := []struct {
		name string
		a    *AssessmentAuthorization
		now  time.Time
		want bool
	}{
		{"nil is always active", nil, base, true},
		{"no bounds", &AssessmentAuthorization{}, base, true},
		{"inside window", &AssessmentAuthorization{WindowStart: tp(start), WindowEnd: tp(end)}, base, true},
		{"before start", &AssessmentAuthorization{WindowStart: tp(start)}, start.Add(-time.Minute), false},
		{"after end", &AssessmentAuthorization{WindowEnd: tp(end)}, end.Add(time.Minute), false},
		{"open start only, inside", &AssessmentAuthorization{WindowEnd: tp(end)}, base, true},
		{"open end only, inside", &AssessmentAuthorization{WindowStart: tp(start)}, base, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.a.WindowActive(c.now); got != c.want {
				t.Fatalf("WindowActive=%v want %v", got, c.want)
			}
		})
	}
}

func TestActivityPermitted(t *testing.T) {
	cases := []struct {
		name  string
		a     *AssessmentAuthorization
		class string
		want  bool
	}{
		{"nil permits all", nil, ActivityIntrusive, true},
		{"empty permitted allows non-prohibited", &AssessmentAuthorization{}, ActivityActive, true},
		{"prohibited wins over permitted",
			&AssessmentAuthorization{PermittedActivities: []string{ActivityIntrusive}, ProhibitedActivities: []string{ActivityIntrusive}},
			ActivityIntrusive, false},
		{"not in non-empty permitted is denied",
			&AssessmentAuthorization{PermittedActivities: []string{ActivityPassive}},
			ActivityActive, false},
		{"in permitted is allowed",
			&AssessmentAuthorization{PermittedActivities: []string{ActivityPassive, ActivityActive}},
			ActivityActive, true},
		{"prohibited denies even with empty permitted",
			&AssessmentAuthorization{ProhibitedActivities: []string{ActivityIntrusive}},
			ActivityIntrusive, false},
		{"case-insensitive match",
			&AssessmentAuthorization{PermittedActivities: []string{"PASSIVE_DISCOVERY"}},
			ActivityPassive, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, reason := c.a.ActivityPermitted(c.class)
			if got != c.want {
				t.Fatalf("ActivityPermitted=%v want %v (reason=%q)", got, c.want, reason)
			}
			if !got && reason == "" {
				t.Fatalf("denied without a reason")
			}
		})
	}
}

func TestActivityClassFor(t *testing.T) {
	cases := []struct {
		tool, risk, want string
	}{
		{"httpx", "low", ActivityPassive},
		{"katana_crawl", "medium", ActivityActive},
		{"sqlmap", "low", ActivityIntrusive},   // tool name forces intrusive regardless of risk
		{"dalfox_scan", "low", ActivityIntrusive},
		{"login_probe", "low", ActivityAuth},
		{"session_check", "medium", ActivityAuth},
		{"anything", "high", ActivityIntrusive}, // high risk -> intrusive
		{"unknown_tool", "", ActivityPassive},
	}
	for _, c := range cases {
		t.Run(c.tool+"/"+c.risk, func(t *testing.T) {
			if got := ActivityClassFor(c.tool, c.risk); got != c.want {
				t.Fatalf("ActivityClassFor(%q,%q)=%q want %q", c.tool, c.risk, got, c.want)
			}
		})
	}
}

func TestValidateAuthorization(t *testing.T) {
	good := &AssessmentAuthorization{
		TaskID:               1,
		PermittedActivities:  []string{"passive_discovery", "PASSIVE_DISCOVERY", "active_noninvasive"},
		ProhibitedActivities: []string{"intrusive_verification"},
	}
	if err := good.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(good.PermittedActivities) != 2 { // de-duplicated + lowercased
		t.Fatalf("expected dedup to 2, got %v", good.PermittedActivities)
	}

	start := time.Now()
	bad := &AssessmentAuthorization{TaskID: 1, WindowStart: tp(start), WindowEnd: tp(start.Add(-time.Hour))}
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error for window_end before window_start")
	}

	unknown := &AssessmentAuthorization{TaskID: 1, PermittedActivities: []string{"nope"}}
	if err := unknown.Validate(); err == nil {
		t.Fatal("expected error for unknown activity class")
	}

	neg := &AssessmentAuthorization{TaskID: 1, MaxRequestsPerMinute: -1}
	if err := neg.Validate(); err == nil {
		t.Fatal("expected error for negative traffic limit")
	}

	// Nonzero traffic limits are rejected because nothing enforces them yet, so
	// storing one would advertise a guarantee the system does not keep.
	if err := (&AssessmentAuthorization{TaskID: 1, MaxRequestsPerMinute: 60}).Validate(); err == nil {
		t.Fatal("expected error for unenforced max_requests_per_minute")
	}
	if err := (&AssessmentAuthorization{TaskID: 1, MaxConcurrency: 4}).Validate(); err == nil {
		t.Fatal("expected error for unenforced max_concurrency")
	}
}
