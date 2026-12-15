package intercept

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestEvaluateAuthorization(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	before := now.Add(-time.Hour)
	after := now.Add(time.Hour)

	cases := []struct {
		name     string
		auth     *db.AssessmentAuthorization
		class    string
		now      time.Time
		wantDeny bool
	}{
		{"nil never denies", nil, db.ActivityIntrusive, now, false},
		{"inside window, permitted-empty allows",
			&db.AssessmentAuthorization{WindowStart: &before, WindowEnd: &after}, db.ActivityActive, now, false},
		{"before window denies",
			&db.AssessmentAuthorization{WindowStart: &after}, db.ActivityPassive, now, true},
		{"after window denies",
			&db.AssessmentAuthorization{WindowEnd: &before}, db.ActivityPassive, now, true},
		{"prohibited class denies",
			&db.AssessmentAuthorization{ProhibitedActivities: []string{db.ActivityIntrusive}}, db.ActivityIntrusive, now, true},
		{"not in non-empty permitted denies",
			&db.AssessmentAuthorization{PermittedActivities: []string{db.ActivityPassive}}, db.ActivityActive, now, true},
		{"in permitted allows",
			&db.AssessmentAuthorization{PermittedActivities: []string{db.ActivityPassive, db.ActivityActive}}, db.ActivityActive, now, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			deny, msg := evaluateAuthorization(c.auth, c.class, c.now)
			if deny != c.wantDeny {
				t.Fatalf("deny=%v want %v (msg=%q)", deny, c.wantDeny, msg)
			}
			if deny && msg == "" {
				t.Fatal("deny without a message")
			}
		})
	}
}
