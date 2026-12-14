package agent

import (
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Audit R5: under a stalled egress the planner re-proposed the identical probe
// every round (~20x per goal). An exact-summary duplicate over a LIVE intent
// folds into the existing node instead of stacking copies; once that intent is
// done, the same summary may be planned again.
func TestAddOneIntentFoldsLiveDuplicateSummary(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("dedup", "fold duplicate intents", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := d.Exploration(task.ExplorationID)
	tsx := NewToolSet(ts, "planner")

	id1, err := tsx.addOneIntent(intentItem{Summary: "probe admin endpoint"})
	if err != nil {
		t.Fatal(err)
	}
	id2, err := tsx.addOneIntent(intentItem{Summary: "  Probe ADMIN endpoint  "})
	if err != nil {
		t.Fatal(err)
	}
	if id1 != id2 {
		t.Fatalf("duplicate summary created a second intent: %d vs %d", id1, id2)
	}
	intents, err := ts.ListByKind(db.KindIntent, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 1 {
		t.Fatalf("expected exactly 1 live intent node, got %d", len(intents))
	}

	// Once the first one is done, the same summary may be planned afresh.
	if err := ts.SetNodeState(id1, "done"); err != nil {
		t.Fatal(err)
	}
	id3, err := tsx.addOneIntent(intentItem{Summary: "probe admin endpoint"})
	if err != nil {
		t.Fatal(err)
	}
	if id3 == id1 {
		t.Fatalf("a done intent must not absorb a fresh plan (both %d)", id3)
	}

	// Every other finished state must release the summary too; folding into
	// one of them would swallow the new plan, since those intents never run again.
	prev := id3
	for _, state := range []string{"blocked", "exhausted", "stopped", "deleted"} {
		if err := ts.SetNodeState(prev, state); err != nil {
			t.Fatal(err)
		}
		next, err := tsx.addOneIntent(intentItem{Summary: "probe admin endpoint"})
		if err != nil {
			t.Fatal(err)
		}
		if next == prev {
			t.Fatalf("a %s intent absorbed a fresh plan (both %d)", state, next)
		}
		prev = next
	}
	// A paused intent still runs, so it keeps absorbing duplicates.
	if err := ts.SetNodeState(prev, "paused"); err != nil {
		t.Fatal(err)
	}
	if again, err := tsx.addOneIntent(intentItem{Summary: "probe admin endpoint"}); err != nil || again != prev {
		t.Fatalf("a paused intent must absorb its duplicate: got %d want %d (%v)", again, prev, err)
	}
}

// #1193: in one round the planner dispatched the same kernel-LPE PoC twice, and
// later restated it while the first was running, so two workers ran one PoC. A
// restatement on the targets a live intent covers folds into it; another CVE,
// another host or a finished first attempt still gets its own intent.
func TestAddIntentFoldsRestatedLiveDirection(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("dedup-1193", "no duplicate PoC workers", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	var hosts []int64
	for _, name := range []string{"lpe-a-", "lpe-b-"} {
		id, err := d.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: name + suffix + ".example", TaskID: task.ID})
		if err != nil {
			t.Fatal(err)
		}
		hosts = append(hosts, id)
	}
	t.Cleanup(func() { _, _ = d.Assets().DeleteByIDs(hosts) })
	ts := d.Exploration(task.ExplorationID)
	tsx := NewToolSet(ts, "planner")
	add := func(summary string, assets ...int64) int64 {
		t.Helper()
		raw := make([]json.RawMessage, len(assets))
		for i, a := range assets {
			raw[i] = json.RawMessage(strconv.FormatInt(a, 10))
		}
		id, err := tsx.addOneIntent(intentItem{Summary: summary, AssetIDs: raw})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	const poc = "Exploit kernel LPE CVE-2026-99477 PoC on host 10.0.0.5 to get root"

	// Same round: one add_intent batch carrying the direction twice.
	res := callGuardTool(t, tsx.addIntent(), fmt.Sprintf(`{"intents":[{"summary":%q,"asset_ids":[%d]},{"summary":%q,"asset_ids":[%d]}]}`,
		poc, hosts[0], "exploit kernel LPE  CVE-2026-99477 PoC on host 10.0.0.5, to get root.", hosts[0]))
	var out struct {
		IDs []int64 `json:"ids"`
	}
	if res.IsError || json.Unmarshal([]byte(res.Flatten()), &out) != nil || len(out.IDs) != 2 || out.IDs[0] == 0 {
		t.Fatalf("add_intent batch: %s", res.Flatten())
	}
	first := out.IDs[0]
	if out.IDs[1] != first {
		t.Fatalf("one batch dispatched the same PoC twice: ids %v", out.IDs)
	}

	// A later round restates it while a worker runs it.
	if err := ts.SetNodeState(first, "running"); err != nil {
		t.Fatal(err)
	}
	if again := add("Exploit kernel LPE CVE-2026-99477 PoC on host 10.0.0.5 to get root.", hosts[0]); again != first {
		t.Fatalf("restated running PoC became intent %d, want it folded into %d", again, first)
	}

	// Other work stays separate: another CVE, the same sentence on another
	// host, or a plan that also covers a host the running intent does not.
	for _, other := range []int64{
		add("Exploit kernel LPE CVE-2026-99478 PoC on host 10.0.0.5 to get root", hosts[0]),
		add(poc, hosts[1]),
		add(poc, hosts[0], hosts[1]),
	} {
		if other == first {
			t.Fatalf("a different direction or target was folded into running intent %d", first)
		}
	}

	// Once the first attempt is finished, the direction may run again.
	if err := ts.SetNodeState(first, "done"); err != nil {
		t.Fatal(err)
	}
	if retry := add(poc, hosts[0]); retry == first {
		t.Fatalf("a done intent absorbed a fresh plan (both %d)", retry)
	}
}
