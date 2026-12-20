package intercept

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Seeded built-in patterns, copied from db: rule 6 is the v1 seed
// "[built-in] Shutdown / reboot", rule 22 the v2 seed "[built-in] Destructive
// system commands" (db.destructiveSystemCommandsPattern). They are copied, not
// referenced, because db keeps them unexported; a change there must be made
// here on purpose.
const (
	seedRule6Pattern  = `\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`
	seedRule22Pattern = `(?i)\b(?:rm\s+(?:-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*|-[a-z]*r[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*f[a-z]*|-[a-z]*f[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*r[a-z]*)\s+/|mkfs|dd\s+if=|shutdown|reboot)|:\(\)\s*\{|>[|&]?\s*(?:\\?"|')?/dev/(?:(?:sd[a-z]{1,3}|x?vd[a-z]{1,2}|hd[a-z])\d*\b|nvme\d|mmcblk\d)`
)

func seededMatchSpanRules() []db.InterceptRule {
	return []db.InterceptRule{
		{ID: 6, Name: "[built-in] Shutdown / reboot", Enabled: true, Priority: 100,
			MatchTarget: "tool_input", MatchType: "regex", Pattern: seedRule6Pattern, Action: "deny",
			Message: "Executing shutdown or reboot commands is forbidden"},
		{ID: 22, Name: "[built-in] Destructive system commands", Enabled: true, Priority: 100,
			MatchTarget: "tool_input", MatchType: "regex", Pattern: seedRule22Pattern, Action: "deny",
			Message: "Destructive command rejected (rm -rf / / mkfs / dd / fork bomb / shutdown-reboot / overwriting disk devices)"},
	}
}

func matchSpanInterceptor() *Interceptor {
	ic := New(nil)
	ic.SetRulesForTest(seededMatchSpanRules())
	return ic
}

// auditMatchFields marshals the audit of dec as the intercept row stores it and
// returns the match_* keys present in the JSON.
func auditMatchFields(t *testing.T, dec Decision, input []byte, status string) map[string]any {
	t.Helper()
	raw, err := json.Marshal(auditFor(context.Background(), dec, input, status))
	if err != nil {
		t.Fatalf("marshal audit: %v", err)
	}
	var all map[string]any
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatalf("unmarshal audit: %v", err)
	}
	got := map[string]any{}
	for k, v := range all {
		if strings.HasPrefix(k, "match_") {
			got[k] = v
		}
	}
	return got
}

func assertMatchDetail(t *testing.T, dec Decision, ruleID int64, subject, span string, offset int) {
	t.Helper()
	if dec.Action != "deny" || dec.RuleID != ruleID {
		t.Fatalf("decision %+v, want deny by rule %d", dec, ruleID)
	}
	if dec.MatchSubject != subject || dec.MatchSpan != span || dec.MatchOffset != offset {
		t.Fatalf("match detail = (%q, %q, %d), want (%q, %q, %d)",
			dec.MatchSubject, dec.MatchSpan, dec.MatchOffset, subject, span, offset)
	}
}

// A grep pattern that names reboot is denied by rule 6 on the raw input; the
// match detail names the word and where it sits in the JSON the rule read.
func TestMatchSpanRawGrepPattern(t *testing.T) {
	input := []byte(`{"command":"grep -rn reboot src/"}`)
	dec, ok := matchSpanInterceptor().Match("Bash", input)
	if !ok {
		t.Fatal("rule 6 did not match")
	}
	// `{"command":"` is 12 bytes, `grep -rn ` 9 more.
	assertMatchDetail(t, dec, 6, "raw", "reboot", 21)
	if dec.Message != "Executing shutdown or reboot commands is forbidden" {
		t.Fatalf("deny message changed: %q", dec.Message)
	}
	got := auditMatchFields(t, dec, input, "denied")
	want := map[string]any{"match_subject": "raw", "match_span": "reboot", "match_offset": float64(21)}
	if len(got) != len(want) || got["match_subject"] != want["match_subject"] ||
		got["match_span"] != want["match_span"] || got["match_offset"] != want["match_offset"] {
		t.Fatalf("audit match fields = %v, want %v", got, want)
	}
}

// Twin of the raw case: a backslash-escaped word does not match the raw input,
// only the input the shell decodes, so the subject is "decoded" and the offset
// is in the decoded JSON {"command":"reboot"}.
func TestMatchSpanDecodedEscapedWord(t *testing.T) {
	input := []byte(`{"command":"r\\eboot"}`)
	dec, ok := matchSpanInterceptor().Match("Bash", input)
	if !ok {
		t.Fatal("rule 6 did not match the decoded command")
	}
	assertMatchDetail(t, dec, 6, "decoded", "reboot", 12)
}

// Twin on another tool: Markdown content written by Write. Rule 6 is case
// sensitive, so "Reboot" in the heading is not the match; the lowercase word
// later is.
func TestMatchSpanWriteContent(t *testing.T) {
	input := []byte(`{"content":"# Reboot notes ... reboot"}`)
	dec, ok := matchSpanInterceptor().Match("Write", input)
	if !ok {
		t.Fatal("rule 6 did not match the Write content")
	}
	// `{"content":"` is 12 bytes, `# Reboot notes ... ` 19 more.
	assertMatchDetail(t, dec, 6, "raw", "reboot", 31)
}

// Negative: a long token on both sides of the match stays out of the span.
// The span is the regex match only, "dd if=", 6 bytes.
func TestMatchSpanExcludesSurroundingInput(t *testing.T) {
	before, after := strings.Repeat("A", 200), strings.Repeat("B", 200)
	input := []byte(`{"command":"` + before + ` dd if=` + after + `"}`)
	dec, ok := matchSpanInterceptor().Match("Bash", input)
	if !ok {
		t.Fatal("rule 22 did not match dd if=")
	}
	assertMatchDetail(t, dec, 22, "raw", "dd if=", 12+200+1)
	if len(dec.MatchSpan) != 6 {
		t.Fatalf("span length %d, want 6", len(dec.MatchSpan))
	}
}

// Positive twin: an input no rule matches has no detail, and its audit has
// no match_* field at all.
func TestMatchSpanAllowedHasNone(t *testing.T) {
	input := []byte(`{"command":"ls -la src/"}`)
	dec, ok := matchSpanInterceptor().Match("Bash", input)
	if ok {
		t.Fatalf("matched %+v, want no rule", dec)
	}
	if dec.MatchSubject != "" || dec.MatchSpan != "" {
		t.Fatalf("no-match decision carries detail: %+v", dec)
	}
	if got := auditMatchFields(t, dec, input, "allowed"); len(got) != 0 {
		t.Fatalf("allowed audit has match fields %v, want none", got)
	}
}

// An allow rule that matches carries no detail either: only deny and ask do.
func TestMatchSpanAllowRuleHasNone(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{ID: 3, Name: "allow ls", Enabled: true, Priority: 10,
		MatchTarget: "tool_input", MatchType: "regex", Pattern: `\bls\b`, Action: "allow"}})
	input := []byte(`{"command":"ls src/"}`)
	dec, ok := ic.Match("Bash", input)
	if !ok || dec.Action != "allow" || dec.RuleID != 3 {
		t.Fatalf("got %+v ok=%v, want the allow rule", dec, ok)
	}
	if dec.MatchSubject != "" || dec.MatchSpan != "" || dec.MatchOffset != -1 {
		t.Fatalf("allow decision carries detail: %+v", dec)
	}
	if got := auditMatchFields(t, dec, input, "allowed"); len(got) != 0 {
		t.Fatalf("allow audit has match fields %v, want none", got)
	}
}

// A match longer than the cap is cut to 64 bytes of the match itself.
func TestMatchSpanCappedAt64Bytes(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{ID: 4, Name: "long run", Enabled: true, Priority: 10,
		MatchTarget: "tool_input", MatchType: "regex", Pattern: `X{70,}`, Action: "deny"}})
	input := []byte(`{"command":"echo ` + strings.Repeat("X", 100) + `"}`)
	dec, ok := ic.Match("Bash", input)
	if !ok {
		t.Fatal("long-run rule did not match")
	}
	assertMatchDetail(t, dec, 4, "raw", strings.Repeat("X", 64), 17)
}

// An argv rule's span is the program words it matched; it has no offset, so
// the audit has subject and span and no match_offset.
func TestMatchSpanArgvRule(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{ID: 5, Name: "argv deny reboot", Enabled: true, Priority: 10,
		MatchTarget: "tool_input", MatchType: "argv", Pattern: `["reboot"]`, Action: "deny"}})
	input := []byte(`{"command":"sudo reboot now"}`)
	dec, ok := ic.Match("Bash", input)
	if !ok {
		t.Fatal("argv rule did not match")
	}
	assertMatchDetail(t, dec, 5, "argv", "reboot", -1)
	got := auditMatchFields(t, dec, input, "denied")
	if len(got) != 2 || got["match_subject"] != "argv" || got["match_span"] != "reboot" {
		t.Fatalf("argv audit match fields = %v, want subject and span only", got)
	}
}
