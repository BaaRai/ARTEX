package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/gitpolicy"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/hook"
)

func TestPostToolUseRecordsOnlyTheGitWrapperIncident(t *testing.T) {
	line := gitpolicy.NewIncident([]string{"core.fsmonitor"}, false).Line()
	var got []db.Activity
	ctx := intercept.WithTaskContext(context.Background(), "1", "worker", func(a db.Activity) {
		got = append(got, a)
	})
	g := New()

	echoInput, err := json.Marshal(map[string]string{"command": "echo " + line})
	if err != nil {
		t.Fatal(err)
	}
	echoResult, err := json.Marshal(line + "\n")
	if err != nil {
		t.Fatal(err)
	}
	g.postToolUse(ctx, hook.Event{
		ToolName: "Bash",
		Input:    echoInput,
		Result:   echoResult,
	})
	if len(got) != 0 {
		t.Fatalf("echo recorded an incident: %+v", got)
	}

	gitResult, err := json.Marshal("On branch main\n" + line + "\n")
	if err != nil {
		t.Fatal(err)
	}
	g.postToolUse(ctx, hook.Event{
		ToolName: "Bash",
		Input:    json.RawMessage(`{"command":"git status"}`),
		Result:   gitResult,
	})
	if len(got) != 1 || got[0].Kind != "runtime_incident" || got[0].Summary == "" {
		t.Fatalf("git wrapper incident = %+v", got)
	}
}
