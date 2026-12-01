package intercept

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestMatchTargetBuiltinIgnoresPersistenceAsk(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{
		{ID: 1, Name: "[built-in] Persistent change: skill", Enabled: true, Priority: 95,
			MatchTarget: "tool_name", MatchType: "regex", Action: "ask",
			Pattern: `^(?:create_skill|Bash)$`, Message: "skill"},
		{ID: 2, Name: "[built-in] Python deserializer load", Enabled: true, Priority: 70,
			MatchTarget: "tool_input", MatchType: "regex", Action: "ask",
			Pattern: `(?i)\bpickle\s*\.\s*loads?\s*\(`, Message: "pickle runs code"},
	})
	if _, ok := ic.MatchTargetBuiltin("Bash", []byte(`{"command":"ls"}`)); ok {
		t.Fatal("a tool_name persistence ask was applied to Bash")
	}
	dec, ok := ic.MatchTargetBuiltin("Bash", []byte(`{"command":"python -c \"pickle.load(f)\""}`))
	if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] Python deserializer load" {
		t.Fatalf("pickle = %+v ok=%v", dec, ok)
	}
	if _, ok := ic.MatchBuiltin("Bash", []byte(`{"command":"python -c \"pickle.load(f)\""}`)); ok {
		t.Fatal("MatchBuiltin treated an ask as a deny")
	}
}
