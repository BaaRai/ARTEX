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

// hasClass reports whether the classification slice contains c.
func hasClass(classes []string, c string) bool {
	for _, x := range classes {
		if x == c {
			return true
		}
	}
	return false
}

// denied reports whether an authorization denies any of the classes.
func denied(auth *db.AssessmentAuthorization, classes []string, now time.Time) bool {
	for _, c := range classes {
		if deny, _ := evaluateAuthorization(auth, c, now); deny {
			return true
		}
	}
	return false
}

// A shell tool running an intrusive binary must be classed intrusive and be
// denied when intrusive_verification is prohibited — a benign wrapper tool name
// (Bash) must not let an intrusive command (sqlmap) slip past the activity gate.
func TestShellCommandIntrusiveClassificationAndDenial(t *testing.T) {
	now := time.Now()
	prohibitIntrusive := &db.AssessmentAuthorization{ProhibitedActivities: []string{db.ActivityIntrusive}}

	direct := activityClassesFor("Bash", []byte(`{"command":"sqlmap -u https://x.local/login --batch"}`))
	if !hasClass(direct, db.ActivityIntrusive) {
		t.Fatalf("Bash running sqlmap should classify intrusive, got %v", direct)
	}
	if !denied(prohibitIntrusive, direct, now) {
		t.Fatal("sqlmap in a Bash command must be denied when intrusive_verification is prohibited")
	}

	// The same through an ExecuteExtraTool wrapper: the inner Bash+sqlmap must be
	// unwrapped and classified on its own, not hidden behind the wrapper name.
	inner, innerInput, ok := UnwrapExtraTool("ExecuteExtraTool",
		[]byte(`{"tool_name":"Bash","params":{"command":"sqlmap -u https://x.local/ --batch"}}`))
	if !ok {
		t.Fatal("ExecuteExtraTool wrapping Bash should unwrap")
	}
	wrapped := activityClassesFor(inner, innerInput)
	if !hasClass(wrapped, db.ActivityIntrusive) || !denied(prohibitIntrusive, wrapped, now) {
		t.Fatalf("wrapped sqlmap must be intrusive and denied, got %v", wrapped)
	}

	// A benign shell command stays non-intrusive (no false positive).
	benign := activityClassesFor("Bash", []byte(`{"command":"curl -sI https://x.local/"}`))
	if hasClass(benign, db.ActivityIntrusive) {
		t.Fatalf("a plain curl must not be classed intrusive, got %v", benign)
	}
}
