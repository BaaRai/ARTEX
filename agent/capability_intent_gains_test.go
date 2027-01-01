package agent

import (
	"strings"
	"testing"
)

func TestAddIntentAdvertisesCapabilityGains(t *testing.T) {
	desc := addIntentToolDescription
	for _, phrase := range []string{"gains", "consumes", "capability fact ids", "Example batch item"} {
		if !strings.Contains(desc, phrase) {
			t.Fatalf("add_intent description missing %q", phrase)
		}
	}
}

func TestAddIntentReturnsCapabilityWarnings(t *testing.T) {
	store := guardTaskStore(t)
	tools := NewToolSet(store, "planner")
	SetCapabilityStrictMode(false)
	t.Cleanup(ResetCapabilityStrictMode)

	batch := callGuardTool(t, tools.addIntent(), `{"intents":[{"summary":"Inspect the fixture and verify the response."},{"summary":"Check the alternate fixture response.","gains":[{"verb":"read","object":"fixture"}]}]}`)
	if batch.IsError {
		t.Fatalf("batch add_intent failed: %s", batch.Flatten())
	}
	if text := batch.Flatten(); !strings.Contains(text, `"warnings"`) || !strings.Contains(text, "no capability gains") {
		t.Fatalf("batch result missing capability warning: %s", text)
	}

	single := callGuardTool(t, tools.addIntent(), `{"summary":"Inspect a second independent fixture response."}`)
	if single.IsError {
		t.Fatalf("single add_intent failed: %s", single.Flatten())
	}
	if text := single.Flatten(); !strings.Contains(text, "warning:") || !strings.Contains(text, "no capability gains") {
		t.Fatalf("single result missing capability warning: %s", text)
	}

	withGains := callGuardTool(t, tools.addIntent(), `{"summary":"Read the fixture with an explicit capability gain.","gains":[{"verb":"read","object":"fixture"}]}`)
	if withGains.IsError || strings.Contains(withGains.Flatten(), "no capability gains") {
		t.Fatalf("valid gains should not warn: %s", withGains.Flatten())
	}
}
