package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/gitpolicy"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

func TestSandboxGitIncidentRequiresSupervisorEvent(t *testing.T) {
	line := gitpolicy.IncidentDiagnostic + "\n" + gitpolicy.Sentinel + `{"reason":"git_config_neutralized","keys":["core.fsmonitor"]}`
	var got []db.Activity
	ctx := intercept.WithTaskContext(context.Background(), "1", "worker", func(a db.Activity) {
		got = append(got, a)
	})
	resp := sandbox.ExecResponse{Stdout: line + "\n", Stderr: line + "\n"}
	// Worker text remains diagnostic even when it exactly matches the marker.
	recordGitIncidents(ctx, gitpolicy.IncidentSourceSandbox, resp.GitIncidents...)
	if len(got) != 0 {
		t.Fatalf("stderr-only marker produced a wrapper incident: %+v", got)
	}

	resp.GitIncidents = []gitpolicy.Incident{gitpolicy.NewIncident(gitpolicy.IncidentSourceSandbox, []string{"core.fsmonitor"}, false)}
	recordGitIncidents(ctx, gitpolicy.IncidentSourceSandbox, resp.GitIncidents...)
	if len(got) != 1 || got[0].Kind != "runtime_incident" || got[0].Summary == "" {
		t.Fatalf("trusted supervisor incident = %+v", got)
	}
}

func TestGitIncidentActivityOmitsIdentifyingMetadata(t *testing.T) {
	var got []db.Activity
	ctx := intercept.WithTaskContext(context.Background(), "1", "worker", func(a db.Activity) {
		got = append(got, a)
	})
	var old gitpolicy.Incident
	if err := json.Unmarshal([]byte(`{"reason":"git_config_neutralized","host":"private-host","user":"private-user","cwd":"/private/path","env_names":["PRIVATE_ENV"],"parents":["private-process"],"keys":["credential.private.example.helper"],"hooks_disabled":true}`), &old); err != nil {
		t.Fatal(err)
	}
	recordGitIncidents(ctx, gitpolicy.IncidentSourceSandbox, old)
	RecordGitIncident(ctx, []string{"remote.private-name.proxy"}, false)
	want := []string{
		`{"reason":"git_config_neutralized","source":"sandbox","keys":["credential"],"hooks_disabled":true}`,
		`{"reason":"git_config_neutralized","source":"host","keys":["remote"],"hooks_disabled":false}`,
	}
	if len(got) != len(want) {
		t.Fatalf("activity count = %d, want %d", len(got), len(want))
	}
	for i, activity := range got {
		if activity.Kind != "runtime_incident" || activity.Detail != want[i] || activity.Summary == "" {
			t.Fatalf("incident activity %d = %+v", i, activity)
		}
	}
}
