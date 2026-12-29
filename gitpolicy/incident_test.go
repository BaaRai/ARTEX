package gitpolicy

import (
	"encoding/json"
	"testing"
)

func TestIncidentContainsOnlyNonIdentifyingFields(t *testing.T) {
	t.Setenv("ARTEX_PRIVATE_ENV", "private-value")
	inc := NewIncident(IncidentSourceHost, []string{
		"remote.account-private.url", "core.fsmonitor", "credential.private.example.helper", "remote.second.proxy", "unknown-private.key",
	}, true)
	payload, err := json.Marshal(inc)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"reason":"git_config_neutralized","source":"host","keys":["core","credential","other","remote"],"hooks_disabled":true}`
	if string(payload) != want {
		t.Fatalf("incident = %s, want %s", payload, want)
	}
	if got := IncidentDiagnostic; got != "ARTEX_INCIDENT git_config_neutralized" {
		t.Fatalf("diagnostic = %q", got)
	}
	if inc.Summary() == "" {
		t.Fatal("incident lost the operator-facing summary")
	}
}

func TestIncidentReportsHooksWithoutKeys(t *testing.T) {
	payload, err := json.Marshal(NewIncident(IncidentSourceSandbox, nil, true))
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"reason":"git_config_neutralized","source":"sandbox","hooks_disabled":true}`
	if string(payload) != want {
		t.Fatalf("incident = %s, want %s", payload, want)
	}
}
