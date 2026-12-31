package db

import (
	"errors"
	"testing"
)

// A task creation rejected for a missing category uses up an exploration id but
// no task id, so the ids of later tasks differ. The tool-execution history is
// filtered and labelled by task id.
func TestCommandsUseTaskID(t *testing.T) {
	t.Parallel()
	d := openScratchMigratedDB(t, "commands_task")

	missing := int64(1 << 40)
	if _, err := d.CreateTaskWithOptions("rejected", "goal", TaskCreateOptions{CategoryID: &missing}); !errors.Is(err, ErrTaskCategoryNotFound) {
		t.Fatalf("create with a missing category: %v", err)
	}
	tasks := map[string]*Task{}
	for _, name := range []string{"first", "second"} {
		task, err := d.CreateTask(name, "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if task.ID == task.ExplorationID {
			t.Fatalf("task %d has the same exploration id", task.ID)
		}
		if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Worker: "w1", Kind: "tool_use", Tool: "Tool-" + name, ToolUseID: "call_0", Detail: name}); err != nil {
			t.Fatal(err)
		}
		tasks[name] = task
	}

	for name, task := range tasks {
		commands, total, err := d.ListCommands(&task.ID, "", 0, 50)
		if err != nil {
			t.Fatal(err)
		}
		if total != 1 || len(commands) != 1 || commands[0].Command != name || commands[0].TaskID != task.ID {
			t.Errorf("ListCommands(task %d) = %+v, total %d, want the call of the %s task", task.ID, commands, total, name)
		}
		stats, err := d.ToolStats(&task.ID, "")
		if err != nil {
			t.Fatal(err)
		}
		if len(stats) != 1 || stats[0].Tool != "Tool-"+name || stats[0].Total != 1 {
			t.Errorf("ToolStats(task %d) = %+v, want one call of Tool-%s", task.ID, stats, name)
		}
	}

	commands, total, err := d.ListCommands(nil, "", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(commands) != 2 {
		t.Fatalf("ListCommands(all) = %d rows, total %d, want 2 and 2", len(commands), total)
	}
	for _, c := range commands {
		if want := tasks[c.Command].ID; c.TaskID != want {
			t.Errorf("the call of the %s task has task id %d, want %d", c.Command, c.TaskID, want)
		}
	}
}
