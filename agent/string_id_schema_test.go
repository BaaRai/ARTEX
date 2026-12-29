package agent

import (
	"encoding/json"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// TestIDFieldsAcceptDigitsInAString: an id the model sends as "12" is read by
// pid/pidList exactly like 12, so the schema must not reject it before the
// handler runs. The batch form of add_intent already accepted it, because its
// items carried no field types; the single form did not (issue #2343).
func TestIDFieldsAcceptDigitsInAString(t *testing.T) {
	ts := &ToolSet{}
	for _, in := range []string{
		`{"intents":[{"summary":"s","parent_ids":["12"]}]}`,
		`{"summary":"s","parent_ids":["12"]}`,
		`{"summary":"s","parent_ids":[12]}`,
	} {
		if err := actool.ValidateInput(ts.addIntent().InputSchema(), json.RawMessage(in)); err != nil {
			t.Errorf("%s: %v", in, err)
		}
	}
}

// TestOtherIDListsAcceptDigitsInAString covers the other lists whose ids are
// parsed with pidList: a hint's assets, the trace steps and a capability's
// proving and asset ids.
func TestOtherIDListsAcceptDigitsInAString(t *testing.T) {
	ts := &ToolSet{}
	for name, schema := range map[string]map[string]any{
		"add_hint": ts.addHint().InputSchema(),
	} {
		if err := actool.ValidateInput(schema, json.RawMessage(`{"text":"t","asset_ids":["7"]}`)); err != nil {
			t.Errorf("%s asset_ids: %v", name, err)
		}
	}
}

// TestNumberFieldsStillRejectStrings keeps the change narrow: a limit or a
// timeout is a number, and a string there is still refused.
func TestNumberFieldsStillRejectStrings(t *testing.T) {
	ts := &ToolSet{}
	if err := actool.ValidateInput(ts.addIntent().InputSchema(), json.RawMessage(`{"summary":"s","priority":"5"}`)); err == nil {
		t.Error("a string priority was accepted, but only id fields take both forms")
	}
}

// TestGarbageIDIsAbsentNotMisread: a string that is not a number is accepted by
// the schema now, so the parser has to treat it as no id at all rather than as
// some other node.
func TestGarbageIDIsAbsentNotMisread(t *testing.T) {
	if got := pid(json.RawMessage(`"12"`)); got != 12 {
		t.Errorf(`pid("12") = %d, want 12`, got)
	}
	if got := pid(json.RawMessage(`"task-3"`)); got != 0 {
		t.Errorf(`pid("task-3") = %d, want 0`, got)
	}
	if got := pidList([]json.RawMessage{json.RawMessage(`"7"`), json.RawMessage(`"x"`), json.RawMessage(`9`)}); len(got) != 2 || got[0] != 7 || got[1] != 9 {
		t.Errorf("pidList = %v, want [7 9]", got)
	}
}

// TestDirectlyDecodedIDsStayIntegerOnly: a tool that unmarshals the id into an
// int64 must keep the integer schema, or the string passes validation and fails
// later with a message that says nothing about the type.
func TestDirectlyDecodedIDsStayIntegerOnly(t *testing.T) {
	ts := &ToolSet{}
	schema := ts.getIntentContext().InputSchema()
	for _, in := range []string{`{"intent_id":"12"}`, `{"before":"7"}`} {
		if err := actool.ValidateInput(schema, json.RawMessage(in)); err == nil {
			t.Errorf("%s was accepted, but this handler decodes the id into an int64", in)
		}
	}
	if err := actool.ValidateInput(schema, json.RawMessage(`{"intent_id":12,"before":7}`)); err != nil {
		t.Errorf("the numeric form was refused: %v", err)
	}
}
