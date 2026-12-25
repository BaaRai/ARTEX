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
		res, err := d.RetargetTask(t.Context(), task.ID, c.oldHost, c.newURL)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(res.UpdatedGoal, c.want) || strings.Contains(res.UpdatedGoal, "31001") {
			t.Errorf("retarget to %s: goal = %q", c.newURL, res.UpdatedGoal)
		}
	}
}
