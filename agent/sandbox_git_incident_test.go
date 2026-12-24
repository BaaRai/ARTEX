package agent

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/gitpolicy"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

func TestSandboxGitIncidentRequiresSupervisorEvent(t *testing.T) {
	line := gitpolicy.NewIncident([]string{"core.fsmonitor"}, false).Line()
	var got []db.Activity
	ctx := intercept.WithTaskContext(context.Background(), "1", "worker", func(a db.Activity) {
		got = append(got, a)
	})
	resp := sandbox.ExecResponse{Stdout: line + "\n", Stderr: line + "\n"}
	// Worker text remains diagnostic even when it exactly matches the marker.
	recordGitIncidents(ctx, resp.GitIncidents...)
	if len(got) != 0 {
		t.Fatalf("stderr-only marker produced a wrapper incident: %+v", got)
	}

	resp.GitIncidents = []gitpolicy.Incident{gitpolicy.NewIncident([]string{"core.fsmonitor"}, false)}
	recordGitIncidents(ctx, resp.GitIncidents...)
	if len(got) != 1 || got[0].Kind != "runtime_incident" || got[0].Summary == "" {
		t.Fatalf("trusted supervisor incident = %+v", got)
	}
}
