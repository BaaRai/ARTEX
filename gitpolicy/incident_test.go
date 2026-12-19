package gitpolicy

import (
	"strings"
	"testing"
)

func TestIncidentLineOmitsEnvValues(t *testing.T) {
	t.Setenv("ARTEX_TEST_SECRET", "hunter2")
	inc := NewIncident([]string{"core.fsmonitor"}, true)
	line := inc.Line()
	if strings.Contains(line, "hunter2") {
		t.Fatalf("incident line contains an env value: %s", line)
	}
	if !strings.Contains(line, "ARTEX_TEST_SECRET") {
		t.Fatalf("incident line dropped the env name: %s", line)
	}
	if !strings.Contains(line, "git_config_neutralized") || !strings.Contains(inc.Summary(), "not evidence of RCE") {
		t.Fatalf("incident = %s summary %s", line, inc.Summary())
	}
}

func TestIncidentsForCommandIgnoresEcho(t *testing.T) {
	line := NewIncident([]string{"core.sshcommand"}, false).Line()
	echoed := []byte("note\n" + line + "\n")
	if got := IncidentsForCommand("echo "+line, echoed); got != nil {
		t.Fatalf("echo forged an incident: %+v", got)
	}
	if got := IncidentsForCommand("bash -c 'echo ARTEX_INCIDENT'", echoed); got != nil {
		t.Fatalf("bash echo forged an incident: %+v", got)
	}
	got := IncidentsForCommand("GIT_DIR=/workspace/repo/.git git status", echoed)
	if len(got) != 1 || got[0].Reason != "git_config_neutralized" || len(got[0].Keys) != 1 {
		t.Fatalf("git command incidents = %+v", got)
	}
	if got := IncidentsForCommand("/usr/bin/git status", []byte("On branch main\n")); got != nil {
		t.Fatalf("git output without the wrapper line was an incident: %+v", got)
	}
}
