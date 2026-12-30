package db

import "testing"

// Fact identity preserves case and punctuation in recorded values; only
// whitespace variation is normalized away.
func TestNormalizeFactTextPreservesMeaning(t *testing.T) {
	t.Parallel()
	distinct := [][2]string{
		{"offset -1 accepted", "offset 1 accepted"},
		{"/Admin returns 200", "/admin returns 200"},
		{"/a-b returns 200", "/a/b returns 200"},
		{"host example.com", "host example,com"},
	}
	for _, pair := range distinct {
		if NormalizeFactText(pair[0]) == NormalizeFactText(pair[1]) {
			t.Errorf("distinct facts collide: %q vs %q", pair[0], pair[1])
		}
	}
	if NormalizeFactText("  same   fact\nrecorded  twice ") != NormalizeFactText("same fact recorded twice") {
		t.Error("whitespace variants of the same fact must match")
	}
}

// Same text with different proof-relevant fields is a different submission:
// corrected evidence must not merge into the unverified original, and a
// negative/inferred resubmission must not reuse a verified fact's state.
func TestFactProofKeySeparatesProofState(t *testing.T) {
	t.Parallel()
	verified := factProofKey([]byte(`{"summary":"s","detail":"d","source":"tool_output","provenance":"recorded_activity","confidence":"observed","evidence":"line"}`))
	cases := map[string]string{
		"identical":            `{"summary":"s","detail":"d","source":"tool_output","provenance":"recorded_activity","confidence":"observed","evidence":"line"}`,
		"volatile provenance":  `{"summary":"s","detail":"d","source":"tool_output","provenance":"recorded_activity","confidence":"observed","evidence":"line","provenance_activity_id":99,"provenance_note":"x"}`,
		"negative outcome":     `{"summary":"s","detail":"d","source":"inference","provenance":"unverified","confidence":"inferred","outcome":"negative"}`,
		"corrected evidence":   `{"summary":"s","detail":"d","source":"tool_output","provenance":"recorded_activity","confidence":"observed","evidence":"other line"}`,
		"unverified original":  `{"summary":"s","detail":"d","source":"inference","provenance":"unverified","confidence":"inferred"}`,
		"different checkpoint": `{"summary":"s","detail":"d","source":"tool_output","provenance":"recorded_activity","confidence":"observed","evidence":"line","checkpoint":"later"}`,
	}
	for name, raw := range cases {
		same := factProofKey([]byte(raw)) == verified
		wantSame := name == "identical" || name == "volatile provenance"
		if same != wantSame {
			t.Errorf("%s: proof key same=%v, want %v", name, same, wantSame)
		}
	}
}
