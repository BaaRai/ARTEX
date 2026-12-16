package db

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"
)

// turboActivity returns the metadata of the turbo_changed activities of an
// exploration, oldest first, as one JSON array.
func turboActivity(t *testing.T, d *DB, explorationID int64) string {
	t.Helper()
	var got string
	if err := d.QueryRow(`SELECT COALESCE(jsonb_agg(metadata ORDER BY id), '[]')::text
		FROM activity WHERE exploration_id=$1 AND kind='turbo_changed'`, explorationID).Scan(&got); err != nil {
		t.Fatal(err)
	}
	return got
}

func normJSON(t *testing.T, d *DB, raw string) string {
	t.Helper()
	var out string
	if err := d.QueryRow(`SELECT $1::jsonb::text`, raw).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func gateColumns(t *testing.T, d *DB, id int64) string {
	t.Helper()
	var gate, optOut, turbo bool
	if err := d.QueryRow(`SELECT target_gate, target_gate_opt_out, turbo FROM tasks WHERE id=$1`, id).Scan(&gate, &optOut, &turbo); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("target_gate=%v opt_out=%v turbo=%v", gate, optOut, turbo)
}

// K. UpdateTask records one turbo_changed activity per real switch, none for a
// repeat or another field, and never touches the gate columns. A task created
// in Turbo mode stores it and records the activity; the default is off.
func TestTurboSwitchActivity(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_activity"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	plain, err := d.CreateTaskWithOptions("turbo default", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if plain.Turbo {
		t.Fatal("a new task starts in Turbo mode")
	}
	if stored, err := d.GetTask(plain.ID); err != nil || stored == nil || stored.Turbo {
		t.Fatalf("stored default = %+v, %v; want turbo false", stored, err)
	}
	if got := turboActivity(t, d, plain.ExplorationID); got != "[]" {
		t.Fatalf("activity of a default task = %s, want none", got)
	}

	on, off, gateOn := true, false, true
	if _, err := d.UpdateTask(plain.ID, TaskPatch{TargetGate: &gateOn, ChangedBy: "alice", ClientIP: "192.0.2.5"}); err != nil {
		t.Fatal(err)
	}
	gateBefore := gateColumns(t, d, plain.ID)
	name := "renamed"
	for _, patch := range []TaskPatch{
		{Turbo: &on, ChangedBy: "alice", ClientIP: "192.0.2.5"},
		{Turbo: &on, ChangedBy: "alice", ClientIP: "192.0.2.5"},
		{Name: &name},
		{Turbo: &off, ChangedBy: "bob", ClientIP: "192.0.2.6"},
	} {
		task, err := d.UpdateTask(plain.ID, patch)
		if err != nil || task == nil {
			t.Fatalf("patch %+v: %+v, %v", patch, task, err)
		}
		if patch.Turbo != nil && task.Turbo != *patch.Turbo {
			t.Fatalf("patch %+v returned turbo=%v", patch, task.Turbo)
		}
		if task.TargetGate != true {
			t.Fatalf("patch %+v changed the gate: %+v", patch, task)
		}
	}
	want := normJSON(t, d, fmt.Sprintf(`[
		{"task_id":%[1]d,"changed_by":"alice","client_ip":"192.0.2.5","before":false,"after":true},
		{"task_id":%[1]d,"changed_by":"bob","client_ip":"192.0.2.6","before":true,"after":false}
	]`, plain.ID))
	if got := turboActivity(t, d, plain.ExplorationID); got != want {
		t.Fatalf("turbo activity = %s, want %s", got, want)
	}
	if after := gateColumns(t, d, plain.ID); after != gateBefore {
		t.Fatalf("gate columns = %s, want %s", after, gateBefore)
	}
	var gateChanges int
	if err := d.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND kind='target_gate_changed'`, plain.ExplorationID).Scan(&gateChanges); err != nil || gateChanges != 1 {
		t.Fatalf("target_gate_changed activities = %d, %v; want the one gate switch", gateChanges, err)
	}

	created, err := d.CreateTaskWithOptions("turbo at creation", "goal", TaskCreateOptions{Turbo: true, TurboChangedBy: "carol", TurboClientIP: "192.0.2.7"})
	if err != nil {
		t.Fatal(err)
	}
	if !created.Turbo {
		t.Fatal("the created task does not report Turbo")
	}
	if stored, err := d.GetTask(created.ID); err != nil || stored == nil || !stored.Turbo {
		t.Fatalf("stored = %+v, %v; want turbo true", stored, err)
	}
	want = normJSON(t, d, fmt.Sprintf(`[{"task_id":%d,"changed_by":"carol","client_ip":"192.0.2.7","before":false,"after":true}]`, created.ID))
	if got := turboActivity(t, d, created.ExplorationID); got != want {
		t.Fatalf("creation activity = %s, want %s", got, want)
	}
}

// L. Posture: a Turbo task with the gate on is neither ungated nor an opt-out;
// with the gate explicitly off it is in all three counts; finished and deleted
// Turbo tasks are not counted.
func TestTurboPosture(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_posture"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	check := func(label string, ungated, optOut, turbo int) {
		t.Helper()
		got, err := d.GetTargetGatePosture(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if got.UngatedUnfinishedTasks != ungated || got.ExplicitOptOutTasks != optOut || got.TurboUnfinishedTasks != turbo {
			t.Fatalf("%s: posture = (%d, %d, %d), want (%d, %d, %d)", label,
				got.UngatedUnfinishedTasks, got.ExplicitOptOutTasks, got.TurboUnfinishedTasks, ungated, optOut, turbo)
		}
	}
	on, off := true, false
	check("empty", 0, 0, 0)
	gated, err := d.CreateTaskWithOptions("turbo gated", "goal", TaskCreateOptions{TargetGate: &on, Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	check("turbo, gate on", 0, 0, 1)
	ungated, err := d.CreateTaskWithOptions("turbo ungated", "goal", TaskCreateOptions{TargetGate: &off, Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateTask(ungated.ID, TaskPatch{TargetGate: &off}); err != nil {
		t.Fatal(err)
	}
	check("turbo, gate explicitly off", 1, 1, 2)
	if err := d.SetStatus(gated.ID, "done"); err != nil {
		t.Fatal(err)
	}
	check("finished turbo task", 1, 1, 1)
	if _, err := d.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, ungated.ID); err != nil {
		t.Fatal(err)
	}
	check("deleted turbo task", 0, 0, 0)
}

// The two deciding functions accept only a pending request of a task whose
// row says Turbo, never a human-only one, and record turbo with no approver.
func TestTurboResolveFunctions(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_resolve"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	on := true
	newTask := func(turbo bool) (int64, string) {
		t.Helper()
		task, err := d.CreateTaskWithOptions("turbo resolve", "goal", TaskCreateOptions{TargetGate: &on, Turbo: turbo})
		if err != nil {
			t.Fatal(err)
		}
		return task.ID, strconv.FormatInt(task.ID, 10)
	}
	classic := func(taskID string, humanOnly bool) int64 {
		t.Helper()
		id, err := d.CreateInterceptPending(0, 0, taskID, "worker", "Bash", []byte(`{"command":"id"}`), "ask",
			&InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started", HumanOnly: humanOnly})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	targetRow := func(taskID int64, host string, humanOnly bool) int64 {
		t.Helper()
		id, created, err := d.FindOrCreateTargetRequest(TargetRequest{
			Scope: TargetScopeRef{TaskID: taskID}, Host: host, Port: 443, AgentName: "worker", ToolName: "WebFetch", Reason: "target",
			Audit: &InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started", HumanOnly: humanOnly,
				Targets: []InterceptTarget{{Host: host, Port: 443, ResolvedIPs: []string{"203.0.113.7"}, Resolver: "system", ResolvedAt: time.Now().UTC(), Outcome: "requested"}}},
		})
		if err != nil || !created {
			t.Fatalf("target row: %d %v %v", id, created, err)
		}
		return id
	}
	pending := func(id int64) {
		t.Helper()
		row, err := d.GetInterceptPending(id)
		if err != nil || row == nil || row.Status != "pending" || row.DecidedBy != "" {
			t.Fatalf("row %d = %+v, %v; want pending", id, row, err)
		}
	}

	offID, off := newTask(false)
	for _, id := range []int64{classic(off, false)} {
		if covers, err := d.TurboCovers(id); err != nil || covers {
			t.Fatalf("TurboCovers off task = %v, %v", covers, err)
		}
		if _, err := d.ResolveInterceptTurbo(id); !errors.Is(err, ErrTurboNotApplied) {
			t.Fatalf("ResolveInterceptTurbo off task = %v", err)
		}
		pending(id)
	}
	offTarget := targetRow(offID, "off.example.com", false)
	if _, _, err := d.ResolveTargetRequestTurbo(offTarget, nil); !errors.Is(err, ErrTurboNotApplied) {
		t.Fatalf("ResolveTargetRequestTurbo off task = %v", err)
	}
	pending(offTarget)

	onID, onTask := newTask(true)
	human := classic(onTask, true)
	if covers, err := d.TurboCovers(human); err != nil || covers {
		t.Fatalf("TurboCovers human-only = %v, %v", covers, err)
	}
	if _, err := d.ResolveInterceptTurbo(human); !errors.Is(err, ErrTurboNotApplied) {
		t.Fatalf("ResolveInterceptTurbo human-only = %v", err)
	}
	pending(human)
	humanTarget := targetRow(onID, "human.example.com", true)
	if _, _, err := d.ResolveTargetRequestTurbo(humanTarget, nil); !errors.Is(err, ErrTurboNotApplied) {
		t.Fatalf("ResolveTargetRequestTurbo human-only = %v", err)
	}
	pending(humanTarget)

	plain := classic(onTask, false)
	if covers, err := d.TurboCovers(plain); err != nil || !covers {
		t.Fatalf("TurboCovers turbo task = %v, %v", covers, err)
	}
	if ok, err := d.ResolveInterceptTurbo(plain); err != nil || !ok {
		t.Fatalf("ResolveInterceptTurbo = %v, %v", ok, err)
	}
	if ok, err := d.ResolveInterceptTurbo(plain); err != nil || ok {
		t.Fatalf("second ResolveInterceptTurbo = %v, %v; want not open", ok, err)
	}
	if row, err := d.GetInterceptDetail(plain); err != nil || row == nil || row.Status != "allowed" || row.DecidedBy != DecidedByTurbo ||
		row.Audit.Approver != "" || row.Audit.ApproverAddr != "" || row.Audit.DecisionReason != "Turbo approved execution" {
		t.Fatalf("classic row = %+v, %v", row, err)
	}
	tgt := targetRow(onID, "turbo.example.com", false)
	pin, ok, err := d.ResolveTargetRequestTurbo(tgt, nil)
	if err != nil || !ok || pin == nil || pin.DecidedBy != DecidedByTurbo || pin.DecidedFrom != "" {
		t.Fatalf("ResolveTargetRequestTurbo = %+v, %v, %v", pin, ok, err)
	}
	if row, err := d.GetInterceptDetail(tgt); err != nil || row == nil || row.Status != "allowed" || row.DecidedBy != DecidedByTurbo ||
		row.Audit.Approver != "" || row.Audit.ApproverAddr != "" || len(row.Audit.Targets) != 1 || row.Audit.Targets[0].Outcome != "pinned" {
		t.Fatalf("target row = %+v, %v", row, err)
	}
	// The human path refuses the turbo actor class.
	if _, err := d.ResolveInterceptBy(classic(onTask, false), "allowed", "allow", "x", DecidedByTurbo, "", ""); err == nil {
		t.Fatal("ResolveInterceptBy accepted decided_by turbo")
	}

	// A deleted task: nothing is decided.
	late := classic(onTask, false)
	if _, err := d.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, onID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ResolveInterceptTurbo(late); !errors.Is(err, ErrTurboNotApplied) {
		t.Fatalf("ResolveInterceptTurbo deleted task = %v", err)
	}
	pending(late)
}

func TestConversationTurboResolveFunctions(t *testing.T) {
	d, err := Open(scratchDSN(t, "conv_turbo"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// Default conversation has Turbo ON.
	convOn, err := d.CreateConversation("auto", "turbo on chat", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !convOn.Turbo {
		t.Fatal("default conversation should have turbo=true")
	}
	// Explicit turbo=false conversation.
	convOff, err := d.CreateConversationWithOptions("auto", "turbo off chat", nil, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if convOff.Turbo || !convOff.TargetGate {
		t.Fatalf("convOff = %+v, want turbo=false target_gate=true", convOff)
	}

	classic := func(convID int64, humanOnly bool) int64 {
		t.Helper()
		id, err := d.CreateInterceptPending(0, convID, "", "auto", "Bash", []byte(`{"command":"id"}`), "ask",
			&InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started", HumanOnly: humanOnly})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	targetRow := func(convID int64, host string, humanOnly bool) int64 {
		t.Helper()
		id, created, err := d.FindOrCreateTargetRequest(TargetRequest{
			Scope: TargetScopeRef{ConversationID: convID}, Host: host, Port: 443, AgentName: "auto", ToolName: "WebFetch", Reason: "target",
			Audit: &InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started", HumanOnly: humanOnly,
				Targets: []InterceptTarget{{Host: host, Port: 443, ResolvedIPs: []string{"203.0.113.7"}, Resolver: "system", ResolvedAt: time.Now().UTC(), Outcome: "requested"}}},
		})
		if err != nil || !created {
			t.Fatalf("target row: %d %v %v", id, created, err)
		}
		return id
	}

	// Turbo-off conversation: refuses both classic and target requests.
	offClassic := classic(convOff.ID, false)
	if covers, err := d.TurboCovers(offClassic); err != nil || covers {
		t.Fatalf("TurboCovers off conv = %v, %v", covers, err)
	}
	if _, err := d.ResolveInterceptTurbo(offClassic); !errors.Is(err, ErrTurboNotApplied) {
		t.Fatalf("ResolveInterceptTurbo off conv = %v, want ErrTurboNotApplied", err)
	}
	offTarget := targetRow(convOff.ID, "off.example.com", false)
	if _, _, err := d.ResolveTargetRequestTurbo(offTarget, nil); !errors.Is(err, ErrTurboNotApplied) {
		t.Fatalf("ResolveTargetRequestTurbo off conv = %v, want ErrTurboNotApplied", err)
	}

	// Turbo-on conversation: human-only stays pending; plain classic & target accept.
	humanClassic := classic(convOn.ID, true)
	if covers, err := d.TurboCovers(humanClassic); err != nil || covers {
		t.Fatalf("TurboCovers human-only conv = %v, %v", covers, err)
	}
	if _, err := d.ResolveInterceptTurbo(humanClassic); !errors.Is(err, ErrTurboNotApplied) {
		t.Fatalf("ResolveInterceptTurbo human-only conv = %v", err)
	}
	plainClassic := classic(convOn.ID, false)
	if covers, err := d.TurboCovers(plainClassic); err != nil || !covers {
		t.Fatalf("TurboCovers on conv = %v, %v", covers, err)
	}
	if ok, err := d.ResolveInterceptTurbo(plainClassic); err != nil || !ok {
		t.Fatalf("ResolveInterceptTurbo on conv = %v, %v", ok, err)
	}
	if row, err := d.GetInterceptDetail(plainClassic); err != nil || row == nil || row.Status != "allowed" || row.DecidedBy != DecidedByTurbo {
		t.Fatalf("conv classic row = %+v, %v", row, err)
	}
	onTarget := targetRow(convOn.ID, "chat.example.com", false)
	pin, ok, err := d.ResolveTargetRequestTurbo(onTarget, nil)
	if err != nil || !ok || pin == nil || pin.DecidedBy != DecidedByTurbo || pin.ConversationID == nil || *pin.ConversationID != convOn.ID {
		t.Fatalf("ResolveTargetRequestTurbo conv = %+v, %v, %v", pin, ok, err)
	}

	// Toggle convOff -> turbo=true via UpdateConversationTurbo and verify it accepts now.
	updated, err := d.UpdateConversationTurbo(convOff.ID, true)
	if err != nil || updated == nil || !updated.Turbo {
		t.Fatalf("UpdateConversationTurbo = %+v, %v", updated, err)
	}
	if ok, err := d.ResolveInterceptTurbo(offClassic); err != nil || !ok {
		t.Fatalf("ResolveInterceptTurbo after toggle on = %v, %v", ok, err)
	}
}

func TestTurboScopeAutoPromotionAndHardDenies(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_scope_auto"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	on := true
	turboTask, err := d.CreateTaskWithOptions("turbo scope task", "goal", TaskCreateOptions{TargetGate: &on, Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().CreateTaskInterceptRule(turboTask.ID, "block", "exact_domain", "blocked.example.com", "blocked", true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().CreateTaskInterceptRule(turboTask.ID, "block", "cidr", "198.51.100.0/24", "blocked range", true); err != nil {
		t.Fatal(err)
	}

	// 1. AddAgentScope on a Turbo task promotes normal targets to approved_by_operator=true, source='turbo'.
	if ts, err := d.Assets().AddAgentScope(turboTask.ID, "subdomain", "app.example.com", "agent", "agent"); err != nil || !ts.ApprovedByOperator || ts.Source != DecidedByTurbo {
		t.Fatalf("AddAgentScope domain on turbo task = %+v, %v; want approved source=turbo", ts, err)
	}
	if ts, err := d.Assets().AddAgentScope(turboTask.ID, "ip", "203.0.113.10", "agent", "agent"); err != nil || !ts.ApprovedByOperator || ts.Source != DecidedByTurbo || ts.Kind != "ip" {
		t.Fatalf("AddAgentScope ip on turbo task = %+v, %v; want approved ip source=turbo", ts, err)
	}
	if ts, err := d.Assets().AddAgentScope(turboTask.ID, "ip", "10.20.30.40", "lab target", "agent"); err != nil || !ts.ApprovedByOperator || ts.Source != DecidedByTurbo {
		t.Fatalf("AddAgentScope rfc1918 lab ip on turbo task = %+v, %v; want approved source=turbo", ts, err)
	}

	// 2. AddAutoScope on a Turbo task promotes normal targets to approved_by_operator=true, source='turbo'.
	if err := d.Assets().AddAutoScope(turboTask.ID, "subdomain", "auto.example.com", "", ""); err != nil {
		t.Fatalf("AddAutoScope: %v", err)
	}

	// 3. Hard-denied prefixes (loopback, IMDS, 0.0.0.0/0, managementnet) and block rules (.gov, task block) MUST NOT be promoted.
	for _, tc := range []struct{ kind, val string }{
		{"ip", "127.0.0.1"},
		{"ip", "169.254.169.254"},
		{"ip", "::1"},
		{"ip", "100.64.1.2"},
		{"cidr", "0.0.0.0/0"},
		{"subdomain", "portal.gov"},
		{"subdomain", "blocked.example.com"},
		{"ip", "198.51.100.42"},
	} {
		ts, err := d.Assets().AddAgentScope(turboTask.ID, tc.kind, tc.val, "should not promote", "agent")
		if err != nil {
			t.Fatalf("AddAgentScope(%s, %s): %v", tc.kind, tc.val, err)
		}
		if ts.ApprovedByOperator {
			t.Fatalf("AddAgentScope(%s, %s) was auto-promoted despite hard-deny/block rule: %+v", tc.kind, tc.val, ts)
		}
	}

	// 4. ResolveTargetRequestTurbo promotes normal target into task_scope and refuses loopback.
	openTgt := func(host string, ips []string) int64 {
		id, created, err := d.FindOrCreateTargetRequest(TargetRequest{
			Scope: TargetScopeRef{TaskID: turboTask.ID}, Host: host, Port: 443, AgentName: "worker", ToolName: "WebFetch", Reason: "target",
			Audit: &InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started",
				Targets: []InterceptTarget{{Host: host, Port: 443, ResolvedIPs: ips, Resolver: "system", ResolvedAt: time.Now().UTC(), Outcome: "requested"}}},
		})
		if err != nil || !created {
			t.Fatalf("FindOrCreateTargetRequest(%s): id=%d created=%v err=%v", host, id, created, err)
		}
		return id
	}
	if _, ok, err := d.ResolveTargetRequestTurbo(openTgt("pin.example.com", []string{"203.0.113.20"}), nil); err != nil || !ok {
		t.Fatalf("ResolveTargetRequestTurbo domain: ok=%v err=%v", ok, err)
	}
	if _, ok, err := d.ResolveTargetRequestTurbo(openTgt("203.0.113.21", []string{"203.0.113.21"}), nil); err != nil || !ok {
		t.Fatalf("ResolveTargetRequestTurbo ip: ok=%v err=%v", ok, err)
	}
	if _, ok, err := d.ResolveTargetRequestTurbo(openTgt("127.0.0.1", []string{"127.0.0.1"}), nil); err != nil || !ok {
		t.Fatalf("ResolveTargetRequestTurbo loopback: ok=%v err=%v", ok, err)
	}

	grants, err := d.TaskEgressGrants(turboTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	grantSet := map[string]bool{}
	for _, g := range grants {
		grantSet[g.Kind+":"+g.Value] = true
	}
	for _, want := range []string{
		"domain:app.example.com",
		"domain:auto.example.com",
		"domain:pin.example.com",
		"cidr:203.0.113.10/32",
		"cidr:10.20.30.40/32",
		"cidr:203.0.113.21/32",
	} {
		if !grantSet[want] {
			t.Fatalf("missing expected Turbo grant %q in %+v", want, grants)
		}
	}
	for _, forbid := range []string{
		"cidr:127.0.0.1/32",
		"cidr:169.254.169.254/32",
		"cidr:::1/128",
		"cidr:100.64.1.2/32",
		"cidr:0.0.0.0/0",
		"domain:portal.gov",
		"domain:blocked.example.com",
		"cidr:198.51.100.42/32",
	} {
		if grantSet[forbid] {
			t.Fatalf("forbidden grant %q leaked into Turbo egress grants: %+v", forbid, grants)
		}
	}

	// 5. Non-Turbo task toggled to Turbo promotes existing unapproved safe rows while keeping blocked/hard-denied rows unapproved and preserving manual source.
	plainTask, err := d.CreateTaskWithOptions("toggle turbo", "goal", TaskCreateOptions{TargetGate: &on, Turbo: false})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().CreateTaskInterceptRule(plainTask.ID, "block", "exact_domain", "nope.example.com", "blocked", true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().AddOperatorScope(plainTask.ID, "subdomain", "manual.example.com", "operator"); err != nil {
		t.Fatal(err)
	}
	if ts, err := d.Assets().AddAgentScope(plainTask.ID, "subdomain", "pending.example.com", "agent", "agent"); err != nil || ts.ApprovedByOperator {
		t.Fatalf("non-turbo AddAgentScope = %+v, %v; want unapproved", ts, err)
	}
	if _, err := d.Assets().AddAgentScope(plainTask.ID, "subdomain", "nope.example.com", "agent", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().AddAgentScope(plainTask.ID, "ip", "127.0.0.1", "agent", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateTask(plainTask.ID, TaskPatch{Turbo: &on, ChangedBy: "tester"}); err != nil {
		t.Fatal(err)
	}
	rows, err := d.Assets().ListTaskScope(plainTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]TaskScope{}
	for _, r := range rows {
		if r.Domain != "" {
			byKey[r.Domain] = r
		} else if r.Net != "" {
			byKey[r.Net] = r
		}
	}
	if r := byKey["manual.example.com"]; !r.ApprovedByOperator || r.Source != "manual" {
		t.Fatalf("manual row altered: %+v", r)
	}
	if r := byKey["pending.example.com"]; !r.ApprovedByOperator || r.Source != DecidedByTurbo || r.Expanded {
		t.Fatalf("pending safe row not promoted on turbo toggle: %+v", r)
	}
	if r := byKey["nope.example.com"]; r.ApprovedByOperator {
		t.Fatalf("blocked domain promoted on turbo toggle: %+v", r)
	}
	if r := byKey["127.0.0.1/32"]; r.ApprovedByOperator {
		t.Fatalf("loopback IP promoted on turbo toggle: %+v", r)
	}
}
