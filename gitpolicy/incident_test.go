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
	wantName := false
	for _, name := range envNames() {
		if name == "ARTEX_TEST_SECRET" {
			wantName = true
			break
		}
	}
	if wantName != strings.Contains(line, "ARTEX_TEST_SECRET") {
		t.Fatalf("incident line dropped the env name: %s", line)
	}
	if !strings.Contains(line, "git_config_neutralized") || !strings.Contains(inc.Summary(), "not evidence of RCE") {
		t.Fatalf("incident = %s summary %s", line, inc.Summary())
	}
}
