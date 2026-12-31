package db

import (
	"strings"
	"testing"
)

func TestRetargetTaskFollowsThePort(t *testing.T) {
	d := openTargetDB(t)
	for _, c := range []struct{ oldHost, newURL, want string }{
		{"127.0.0.1", "http://127.0.0.1:31002", "http://127.0.0.1:31002"},
		{"old.example.test", "http://new.example.test:31002", "http://new.example.test:31002"},
	} {
		task, err := d.CreateTaskWithOptions("Exploit http://"+c.oldHost+":31001/login", "Exploit http://"+c.oldHost+":31001/login", TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		var exp int64
		if err := d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, task.ID).Scan(&exp); err != nil {
			t.Fatal(err)
		}
		text := "stay on " + c.oldHost + ":31001, 10.0.0.7:31001, " + c.oldHost + ":31001"
		if _, err := d.Exec(`INSERT INTO task_constraints(exploration_id, kind, text) VALUES($1,'allow',$2)`, exp, text); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO exploration_nodes(exploration_id, kind, payload) VALUES($1,'goal',jsonb_build_object('text',$2::text,'ref',9007199254740993))`, exp, text); err != nil {
			t.Fatal(err)
		}
		res, err := d.RetargetTask(t.Context(), task.ID, c.oldHost, c.newURL)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(res.UpdatedGoal, c.want) || strings.Contains(res.UpdatedGoal, "31001") {
			t.Errorf("retarget to %s: goal = %q", c.newURL, res.UpdatedGoal)
		}
		var constraint, node, ref string
		if err := d.QueryRow(`SELECT text FROM task_constraints WHERE exploration_id=$1`, exp).Scan(&constraint); err != nil {
			t.Fatal(err)
		}
		if err := d.QueryRow(`SELECT payload->>'text', payload->>'ref' FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' ORDER BY id DESC LIMIT 1`, exp).Scan(&node, &ref); err != nil {
			t.Fatal(err)
		}
		target := strings.TrimPrefix(c.want, "http://")
		if want := "stay on " + target + ", 10.0.0.7:31001, " + target; constraint != want || node != want {
			t.Errorf("retarget to %s: constraint = %q, goal node = %q, want %q", c.newURL, constraint, node, want)
		}
		// 2^53+1: a float64 cannot hold it.
		if ref != "9007199254740993" {
			t.Errorf("retarget to %s: the goal node's ref became %s", c.newURL, ref)
		}
	}
}
