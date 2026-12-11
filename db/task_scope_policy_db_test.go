package db

import (
	"testing"
)

// TestAgentScopeAutoApprovedFromTaskGoal proves the end-to-end behaviour the
// operator asked for: an agent adding the very target the task goal already
// names gets an operator-approved row without a manual click, and the grant is
// attributed to the rule rather than to a person.
func TestAgentScopeAutoApprovedFromTaskGoal(t *testing.T) {
	d := openScratchDB(t, "scope_policy_goal")
	task := createGoalTask(t, d, "find bugs in 14.139.159.176 rce anything")

	ts, err := d.Assets().AddAgentScope(task, "ip", "14.139.159.176", "worker observed the target", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope: %v", err)
	}
	if !ts.ApprovedByOperator {
		t.Fatalf("scope was not auto-approved from the task goal: %+v", ts)
	}
	if ts.DecisionSource != ScopeDecisionRule {
		t.Fatalf("decision_source = %q, want %q", ts.DecisionSource, ScopeDecisionRule)
	}
	if ts.DecidedBy != ScopeDecidedByRuleTarget {
		t.Fatalf("decided_by = %q, want %q", ts.DecidedBy, ScopeDecidedByRuleTarget)
	}

	// The grant must be visible to the actual egress read path.
	var approved int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND approved_by_operator=true`, task).Scan(&approved); err != nil {
		t.Fatalf("count approved: %v", err)
	}
	if approved != 1 {
		t.Fatalf("approved rows = %d, want 1", approved)
	}
	var decidedAtSet bool
	if err := d.QueryRow(`SELECT decided_at IS NOT NULL FROM task_scope WHERE task_id=$1`, task).Scan(&decidedAtSet); err != nil {
		t.Fatalf("read decided_at: %v", err)
	}
	if !decidedAtSet {
		t.Fatal("decided_at was not recorded for a rule approval")
	}
}

// TestAgentScopeOutsideGoalStaysCoverageOnly is the anti-widening guard: a
// target the goal never mentions is recorded but stays unapproved, so the
// egress proxy still refuses it.
func TestAgentScopeOutsideGoalStaysCoverageOnly(t *testing.T) {
	d := openScratchDB(t, "scope_policy_outside")
	task := createGoalTask(t, d, "find bugs in 14.139.159.176 rce anything")

	ts, err := d.Assets().AddAgentScope(task, "ip", "202.28.38.93", "candidate found in recon", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope: %v", err)
	}
	if ts.ApprovedByOperator {
		t.Fatalf("an unrelated target was auto-approved: %+v", ts)
	}
	var approved int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND approved_by_operator=true`, task).Scan(&approved); err != nil {
		t.Fatalf("count approved: %v", err)
	}
	if approved != 0 {
		t.Fatalf("approved rows = %d, want 0", approved)
	}
}

// TestOperatorScopeRecordsHumanDecider keeps the human path attributable.
func TestOperatorScopeRecordsHumanDecider(t *testing.T) {
	d := openScratchDB(t, "scope_policy_human")
	task := createGoalTask(t, d, "pentest example.com")

	ts, err := d.Assets().AddOperatorScopeBy(task, "root_domain", "example.com", "operator added it", ScopeDecisionHuman, "alice@example.com")
	if err != nil {
		t.Fatalf("AddOperatorScopeBy: %v", err)
	}
	if !ts.ApprovedByOperator || ts.DecisionSource != ScopeDecisionHuman || ts.DecidedBy != "alice@example.com" {
		t.Fatalf("operator decider not recorded: %+v", ts)
	}
}

// TestScopePolicySettingCanDisable proves the kill switch works.
func TestScopePolicySettingCanDisable(t *testing.T) {
	d := openScratchDB(t, "scope_policy_off")
	task := createGoalTask(t, d, "find bugs in 14.139.159.176")

	if _, err := d.Exec(`INSERT INTO settings(key,value) VALUES ('task_scope_policy_v1','off')
		ON CONFLICT (key) DO UPDATE SET value='off'`); err != nil {
		t.Fatalf("set setting: %v", err)
	}
	ts, err := d.Assets().AddAgentScope(task, "ip", "14.139.159.176", "worker observed the target", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope: %v", err)
	}
	if ts.ApprovedByOperator {
		t.Fatalf("policy approval ran while disabled: %+v", ts)
	}
}

func openScratchDB(t *testing.T, suffix string) *DB {
	t.Helper()
	d, err := Open(scratchDSN(t, suffix))
	if err != nil {
		t.Fatalf("open scratch db: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// createGoalTask inserts the minimum task rows needed for a scope addition.
func createGoalTask(t *testing.T, d *DB, goal string) int64 {
	t.Helper()
	var expID int64
	if err := d.QueryRow(`INSERT INTO explorations(goal) VALUES ($1) RETURNING id`, goal).Scan(&expID); err != nil {
		t.Fatalf("insert exploration: %v", err)
	}
	var taskID int64
	if err := d.QueryRow(`INSERT INTO tasks(goal, description, exploration_id, status) VALUES ($1,'',$2,'created') RETURNING id`, goal, expID).Scan(&taskID); err != nil {
		t.Fatalf("insert task: %v", err)
	}
	return taskID
}

// TestRuleApprovalKeepsAgentProvenance guards a regression where a rule
// approval rewrote source to 'manual', making a policy grant indistinguishable
// from an operator-entered row. Provenance must stay truthful; the decision
// itself is carried by decision_source.
func TestRuleApprovalKeepsAgentProvenance(t *testing.T) {
	d := openScratchDB(t, "scope_policy_provenance")
	task := createGoalTask(t, d, "find bugs in 14.139.159.177 rce anything")

	ts, err := d.Assets().AddAgentScope(task, "ip", "14.139.159.177", "worker observed the target", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope: %v", err)
	}
	if !ts.ApprovedByOperator {
		t.Fatalf("scope was not auto-approved from the task goal: %+v", ts)
	}
	if ts.Source != "agent" {
		t.Fatalf("source = %q, want %q: a rule approval must not claim manual provenance", ts.Source, "agent")
	}

	var source, decisionSource string
	if err := d.QueryRow(`SELECT source, decision_source FROM task_scope WHERE task_id=$1 AND net='14.139.159.177/32'`, task).Scan(&source, &decisionSource); err != nil {
		t.Fatalf("read row: %v", err)
	}
	if source != "agent" {
		t.Fatalf("stored source = %q, want agent", source)
	}
	if decisionSource != ScopeDecisionRule {
		t.Fatalf("stored decision_source = %q, want %q", decisionSource, ScopeDecisionRule)
	}
}

// Autonomous mode must approve a target that the goal does not name -- that is
// the whole point of the switch -- and record it as its own decision source so
// an unattended grant is never confused with a human one.
func TestAutonomousModeApprovesUnnamedTarget(t *testing.T) {
	d := openScratchDB(t, "scope_policy_autonomous")
	task := createGoalTask(t, d, "find bugs in 11.22.33.44 for rce")

	// Without the switch, an unnamed target stays coverage-only.
	ts, err := d.Assets().AddAgentScope(task, "ip", "99.99.99.99", "discovered", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope: %v", err)
	}
	if ts.ApprovedByOperator {
		t.Fatal("unnamed target was approved with autonomous mode off")
	}

	if err := d.SetSetting(SettingAutonomousMode, "on"); err != nil {
		t.Fatalf("arm autonomous mode: %v", err)
	}
	if !d.AutonomousModeEnabled() {
		t.Fatal("AutonomousModeEnabled() = false after arming")
	}

	ts, err = d.Assets().AddAgentScope(task, "ip", "98.98.98.98", "second target", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope: %v", err)
	}
	if !ts.ApprovedByOperator {
		t.Fatalf("autonomous mode did not approve the unnamed target: %+v", ts)
	}
	if ts.DecisionSource != ScopeDecisionAutonomous {
		t.Fatalf("decision_source = %q, want %q", ts.DecisionSource, ScopeDecisionAutonomous)
	}
	if ts.DecidedBy != ScopeDecidedByAutonomous {
		t.Fatalf("decided_by = %q, want %q", ts.DecidedBy, ScopeDecidedByAutonomous)
	}
}

// The narrow goal-target rule must keep its more precise attribution when both
// policies would approve, so the audit trail still says the target was one the
// operator wrote down, not merely that unattended mode allowed it.
func TestGoalTargetAttributionWinsOverAutonomous(t *testing.T) {
	d := openScratchDB(t, "scope_policy_attr")
	task := createGoalTask(t, d, "find bugs in 11.22.33.44 for rce")
	if err := d.SetSetting(SettingAutonomousMode, "on"); err != nil {
		t.Fatalf("arm: %v", err)
	}
	ts, err := d.Assets().AddAgentScope(task, "ip", "11.22.33.44", "goal target", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope: %v", err)
	}
	if ts.DecisionSource != ScopeDecisionRule {
		t.Fatalf("decision_source = %q, want %q (goal rule must win)", ts.DecisionSource, ScopeDecisionRule)
	}
}

// Arming the switch by any means other than an explicit truthy value must leave
// it off: a typo or half-written migration must never run an engagement
// unattended.
func TestAutonomousModeFailsClosed(t *testing.T) {
	d := openScratchDB(t, "scope_policy_failclosed")
	for _, v := range []string{"", "0", "false", "off", "disabled", "yes please", "ture"} {
		if err := d.SetSetting(SettingAutonomousMode, v); err != nil {
			t.Fatalf("set %q: %v", v, err)
		}
		if d.AutonomousModeEnabled() {
			t.Fatalf("value %q armed autonomous mode", v)
		}
	}
	for _, v := range []string{"on", "true", "1", "enabled", "TRUE", " On "} {
		if err := d.SetSetting(SettingAutonomousMode, v); err != nil {
			t.Fatalf("set %q: %v", v, err)
		}
		if !d.AutonomousModeEnabled() {
			t.Fatalf("value %q did not arm autonomous mode", v)
		}
	}
}
