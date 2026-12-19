package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClipToolJSONRuneSafe(t *testing.T) {
	prefix := strings.Repeat("a", ghidraMaxToolBytes-1)
	out := clipToolJSON(json.RawMessage(prefix + "€tail"))
	notice := "\n... result truncated at "
	kept, _, ok := strings.Cut(out, notice)
	if !ok {
		t.Fatalf("result has no truncation notice")
	}
	if !utf8.ValidString(out) {
		t.Fatalf("result is not valid UTF-8")
	}
	if len(kept) > ghidraMaxToolBytes {
		t.Fatalf("kept prefix is %d bytes, want at most %d", len(kept), ghidraMaxToolBytes)
	}
}

func TestClipToolJSONShortUnchanged(t *testing.T) {
	raw := json.RawMessage(`{"status":"done","message":"готово"}`)
	if got := clipToolJSON(raw); got != string(raw) {
		t.Fatalf("clipToolJSON changed a short payload: got %q, want %q", got, raw)
	}
}

func TestTriageFirstLineRuneSafe(t *testing.T) {
	in := []byte(strings.Repeat("a", 199) + "€tail")
	got := triageFirstLine(in)
	if !utf8.ValidString(got) {
		t.Fatalf("result is not valid UTF-8")
	}
	if len(got) > 200 {
		t.Fatalf("result is %d bytes, want at most 200", len(got))
	}
}
