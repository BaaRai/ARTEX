package db

import (
	"context"
	"testing"
)

func TestRecentIntentTurns(t *testing.T) {
	p := newPuctTask(t)
	other := newPuctTask(t)
	intent := func(state string, age int) int64 { // age: minutes since its end, 0 = under way
		t.Helper()
		id := addReadyIntent(t, p.s, 5, map[string]any{"summary": "probe"})
		p.exec(`UPDATE exploration_nodes SET state=$2, completed_at=CASE WHEN $3>0 THEN now()-$3*INTERVAL '1 minute' END WHERE id=$1`, id, state, age)
		return id
	}
	turns := func(q *puctTask, id int64, n, age int, kind string) {
		t.Helper()
		q.exec(`INSERT INTO activity(exploration_id,node_id,kind,created_at) SELECT $1,$2,$3,now()-$4*INTERVAL '1 minute' FROM generate_series(1,$5)`,
			q.s.ID(), id, kind, age, n)
	}
	gains := func(id int64, kind string, age int, payload map[string]any) {
		t.Helper()
		p.exec(`UPDATE exploration_nodes SET created_at=now()-$2*INTERVAL '1 minute' WHERE id=$1`, p.node(id, kind, "confirmed", payload), age)
	}

	old := intent("done", 60)
	turns(p, old, 9, 70, "usage")
	running := intent("running", 0)
	turns(p, running, 4, 5, "usage")
	turns(p, running, 30, 5, "tool_use") // a turn has one usage row, whatever it did
	turns(other, running, 50, 5, "usage")
	dead := intent("exhausted", 10)
	turns(p, dead, 20, 15, "usage")
	gains(dead, KindFact, 12, map[string]any{"summary": "seen", "outcome": "observed"})
	gains(dead, KindFact, 12, map[string]any{"summary": "no", "outcome": "negative"})
	gained := intent("done", 20)
	turns(p, gained, 7, 40, "usage")
	gains(gained, KindFact, 35, map[string]any{"summary": "yes", "outcome": "verified"})
	turns(p, gained, 3, 25, "usage")
	found := intent("stopped", 30)
	turns(p, found, 5, 33, "usage")
	gains(found, KindFinding, 31, map[string]any{"summary": "bug"})
	intent("open", 0)
	intent("deleted", 0)

	got, err := p.s.RecentIntentTurns(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []IntentTurns{
		{&Node{ID: running, State: "running"}, 4, false},
		{&Node{ID: dead, State: "exhausted"}, 20, false},
		{&Node{ID: gained, State: "done"}, 3, true},
		{&Node{ID: found, State: "stopped"}, 0, true},
		{&Node{ID: old, State: "done"}, 9, false},
	}
	if len(got) != len(want) {
		t.Fatalf("%d intents, want %d", len(got), len(want))
	}
	for i, w := range want {
		g := got[i]
		if g.Intent.ID != w.Intent.ID || g.Intent.State != w.Intent.State || g.Turns != w.Turns || g.Gained != w.Gained || len(g.Intent.Payload) == 0 {
			t.Errorf("%d: intent %d (%s) with %d turns, gained %v; want %+v of intent %d", i, g.Intent.ID, g.Intent.State, g.Turns, g.Gained, w, w.Intent.ID)
		}
	}
}
