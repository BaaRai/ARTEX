package llmreplay

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const canaryValue = "ZZCANARYZZ"

const baseFixture = `{
  "schema": "artex.llmreplay/v1",
  "id": "unit-base",
  "description": "unit test base",
  "provenance": {"kind": "synthetic"},
  "dialect": "openai-chat",
  "usage": {"mode": "scripted"},
  "tools_allowed": ["list_facts"],
  "lanes": [
    {"name": "worker-alpha",
     "match": {"session_role": "worker", "contains": "FIXTURE-INTENT-ALPHA"},
     "per_session": true,
     "on_exhausted": "end_turn",
     "steps": [
       {"respond": {"tool_calls": [{"name": "list_facts", "input": {}}], "stop": "tool_use"},
        "usage": {"input": 1200, "output": 40}},
       {"fault": {"kind": "http_status", "status": 429, "retry_after_s": 0, "body": "rate limit"}},
       {"respond": {"text": "done", "stop": "end_turn"}, "usage": {"input": 1500, "output": 8}}
     ]}
  ],
  "default": {"action": "fail"}
}`

// edit replaces the first occurrence of old in base; the test fails when old
// is not there, so a case cannot silently stop testing what it names.
func edit(t *testing.T, base, old, repl string) string {
	t.Helper()
	if !strings.Contains(base, old) {
		t.Fatalf("test case is stale: %q not in base", old)
	}
	return strings.Replace(base, old, repl, 1)
}

func TestLoadAcceptsBaseFixture(t *testing.T) {
	f, err := Load([]byte(baseFixture))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if f.ID != "unit-base" || f.Provenance.Kind != "synthetic" || f.Usage.Mode != "scripted" {
		t.Fatalf("header not decoded: %+v", f)
	}
	if !reflect.DeepEqual([]string(f.Dialect), []string{"openai-chat"}) {
		t.Fatalf("dialect = %v", f.Dialect)
	}
	if len(f.Lanes) != 1 || len(f.Lanes[0].Steps) != 3 {
		t.Fatalf("lanes/steps = %d/%d", len(f.Lanes), len(f.Lanes[0].Steps))
	}
	l := f.Lanes[0]
	if l.Match.SessionRole != "worker" || l.Match.Contains != "FIXTURE-INTENT-ALPHA" || !l.PerSession {
		t.Fatalf("lane = %+v", l)
	}
	if got := l.Steps[0].Respond.ToolCalls[0].Name; got != "list_facts" {
		t.Fatalf("tool call = %q", got)
	}
	if l.Steps[1].Fault == nil || l.Steps[1].Fault.Status != 429 || l.Steps[1].Fault.RetryAfterS == nil {
		t.Fatalf("fault = %+v", l.Steps[1].Fault)
	}
	if l.Steps[2].Respond.Text.Text != "done" || l.Steps[2].Usage.Input != 1500 {
		t.Fatalf("step 2 = %+v", l.Steps[2])
	}
}

func TestLoadFileSchemaExample(t *testing.T) {
	f, err := LoadFile(filepath.Join("testdata", "fixtures", "schema-example.json"))
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if f.Schema != SchemaV1 || len(f.Lanes) == 0 {
		t.Fatalf("not decoded: %+v", f)
	}
	var sawGenerate, sawLab bool
	for _, l := range f.Lanes {
		for _, s := range l.Steps {
			if s.Respond == nil {
				continue
			}
			sawGenerate = sawGenerate || s.Respond.Text.Generate != nil
			for _, c := range s.Respond.ToolCalls {
				sawLab = sawLab || strings.Contains(string(c.Input), "{{LAB_A}}")
			}
		}
	}
	if !sawGenerate || !sawLab {
		t.Fatalf("example does not show generate (%v) and a lab placeholder (%v)", sawGenerate, sawLab)
	}
}

func TestLoadDialectStringOrList(t *testing.T) {
	both := edit(t, baseFixture, `"dialect": "openai-chat"`, `"dialect": ["openai-chat", "anthropic-messages"]`)
	f, err := Load([]byte(both))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !reflect.DeepEqual([]string(f.Dialect), []string{"openai-chat", "anthropic-messages"}) {
		t.Fatalf("dialect = %v", f.Dialect)
	}
	one := edit(t, baseFixture, `"dialect": "openai-chat"`, `"dialect": "anthropic-messages"`)
	f, err = Load([]byte(one))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !reflect.DeepEqual([]string(f.Dialect), []string{"anthropic-messages"}) {
		t.Fatalf("dialect = %v", f.Dialect)
	}
}

func TestLoadRoundTrip(t *testing.T) {
	f, err := LoadFile(filepath.Join("testdata", "fixtures", "schema-example.json"))
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	out, err := json.Marshal(f)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	g, err := Load(out)
	if err != nil {
		t.Fatalf("reload of marshalled fixture: %v", err)
	}
	if !reflect.DeepEqual(f, g) {
		t.Fatalf("round trip changed the fixture")
	}
}

func TestLaneExhaustedDefaultsToFail(t *testing.T) {
	if got := (Lane{}).Exhausted(); got != "fail" {
		t.Fatalf("default = %q, want fail", got)
	}
	if got := (Lane{OnExhausted: "end_turn"}).Exhausted(); got != "end_turn" {
		t.Fatalf("got %q", got)
	}
}

func TestLoadRejects(t *testing.T) {
	b := baseFixture
	cases := []struct {
		name string
		doc  string
		path string // fragment the error position must contain
	}{
		{"unknown top-level field", edit(t, b, `"id": "unit-base",`, `"id": "unit-base", "`+canaryValue+`": 1,`), ""},
		{"unknown nested field", edit(t, b, `"per_session": true,`, `"per_session": true, "`+canaryValue+`": 1,`), ""},
		{"trailing data", b + ` {}`, ""},
		{"syntax error", edit(t, b, `"id": "unit-base",`, `"id": ,`), ""},
		{"not an object", `[]`, ""},
		{"duplicate key", edit(t, b, `"id": "unit-base",`, `"id": "unit-base", "id": "other",`), "id"},
		{"duplicate key in tool input", edit(t, b, `"input": {}`, `"input": {"a": 1, "a": 2}`), ""},
		{"wrong schema", edit(t, b, `artex.llmreplay/v1`, canaryValue), "schema"},
		{"missing id", edit(t, b, `"id": "unit-base",`, ``), "id"},
		{"bad id", edit(t, b, `"unit-base"`, `"`+canaryValue+` x"`), "id"},
		{"description too long", edit(t, b, `"unit test base"`, `"`+strings.Repeat("d", 3000)+`"`), "description"},
		{"bad provenance kind", edit(t, b, `"kind": "synthetic"`, `"kind": "`+canaryValue+`"`), "provenance.kind"},
		{"bad dialect", edit(t, b, `"openai-chat"`, `"`+canaryValue+`"`), "dialect"},
		{"empty dialect list", edit(t, b, `"dialect": "openai-chat"`, `"dialect": []`), "dialect"},
		{"duplicate dialect", edit(t, b, `"dialect": "openai-chat"`, `"dialect": ["openai-chat", "openai-chat"]`), "dialect"},
		{"dialect of wrong type", edit(t, b, `"dialect": "openai-chat"`, `"dialect": 3`), "dialect"},
		{"bad usage mode", edit(t, b, `"mode": "scripted"`, `"mode": "`+canaryValue+`"`), "usage.mode"},
		{"no lanes", `{"schema": "artex.llmreplay/v1", "id": "x", "provenance": {"kind": "synthetic"}, "dialect": "openai-chat", "usage": {"mode": "absent"}, "lanes": []}`, "lanes"},
		{"lane name missing", edit(t, b, `"name": "worker-alpha",`, ``), "lanes[0].name"},
		{"lane name bad", edit(t, b, `"worker-alpha"`, `"`+canaryValue+`"`), "lanes[0].name"},
		{"catch-all lane", edit(t, b, `"match": {"session_role": "worker", "contains": "FIXTURE-INTENT-ALPHA"}`, `"match": {}`), "lanes[0].match"},
		{"no_session with role", edit(t, b, `"session_role": "worker"`, `"session_role": "worker", "no_session": true`), "lanes[0].match"},
		{"tools_present and tools_absent", edit(t, b, `"session_role": "worker"`, `"session_role": "worker", "tools_present": true, "tools_absent": true`), "lanes[0].match"},
		{"contains too long", edit(t, b, `"FIXTURE-INTENT-ALPHA"`, `"`+strings.Repeat("c", 300)+`"`), "lanes[0].match.contains"},
		{"bad on_exhausted", edit(t, b, `"end_turn",
     "steps"`, `"`+canaryValue+`",
     "steps"`), "lanes[0].on_exhausted"},
		{"bad default action", edit(t, b, `"action": "fail"`, `"action": "`+canaryValue+`"`), "default.action"},
		{"step with respond and fault", edit(t, b, `{"fault": {"kind": "http_status", "status": 429, "retry_after_s": 0, "body": "rate limit"}}`,
			`{"fault": {"kind": "empty"}, "respond": {"text": "x", "stop": "end_turn"}}`), "lanes[0].steps[1]"},
		{"step with neither", edit(t, b, `{"fault": {"kind": "http_status", "status": 429, "retry_after_s": 0, "body": "rate limit"}}`, `{}`), "lanes[0].steps[1]"},
		{"empty respond", edit(t, b, `{"text": "done", "stop": "end_turn"}`, `{"stop": "end_turn"}`), "lanes[0].steps[2].respond"},
		{"bad stop", edit(t, b, `"stop": "end_turn"`, `"stop": "`+canaryValue+`"`), "lanes[0].steps[2].respond.stop"},
		{"tool_use without calls", edit(t, b, `{"text": "done", "stop": "end_turn"}`, `{"text": "done", "stop": "tool_use"}`), "lanes[0].steps[2].respond.stop"},
		{"calls with end_turn", edit(t, b, `"stop": "tool_use"`, `"stop": "end_turn"`), "lanes[0].steps[0].respond.stop"},
		{"tool name bad", edit(t, b, `"name": "list_facts"`, `"name": "`+canaryValue+` x"`), "lanes[0].steps[0].respond.tool_calls[0].name"},
		{"tool name missing", edit(t, b, `"name": "list_facts", "input": {}`, `"input": {}`), "lanes[0].steps[0].respond.tool_calls[0].name"},
		{"tool input not an object", edit(t, b, `"input": {}`, `"input": ["`+canaryValue+`"]`), "lanes[0].steps[0].respond.tool_calls[0].input"},
		{"thinking and thinking_bytes", edit(t, b, `{"text": "done", "stop": "end_turn"}`, `{"thinking": "t", "thinking_bytes": 5, "stop": "end_turn"}`), "lanes[0].steps[2].respond"},
		{"thinking_bytes too large", edit(t, b, `{"text": "done", "stop": "end_turn"}`, `{"thinking_bytes": 2000000, "stop": "end_turn"}`), "thinking_bytes"},
		{"negative usage", edit(t, b, `"input": 1200`, `"input": -1`), "lanes[0].steps[0].usage.input"},
		{"usage on a fault step", edit(t, b, `"body": "rate limit"}}`, `"body": "rate limit"}, "usage": {"input": 1, "output": 1}}`), "lanes[0].steps[1]"},
		{"step usage under absent mode", edit(t, b, `"mode": "scripted"`, `"mode": "absent"`), "lanes[0].steps[0].usage"},
		{"step usage under reported_zero mode", edit(t, b, `"mode": "scripted"`, `"mode": "reported_zero"`), "lanes[0].steps[0].usage"},
		{"fault kind bad", edit(t, b, `"kind": "http_status"`, `"kind": "`+canaryValue+`"`), "lanes[0].steps[1].fault.kind"},
		{"http_status out of range", edit(t, b, `"status": 429`, `"status": 99`), "lanes[0].steps[1].fault.status"},
		{"http_status missing", edit(t, b, `"status": 429, `, ``), "lanes[0].steps[1].fault.status"},
		{"http_status with success code", edit(t, b, `"status": 429`, `"status": 200`), "lanes[0].steps[1].fault.status"},
		{"retry_after too large", edit(t, b, `"retry_after_s": 0`, `"retry_after_s": 99999`), "lanes[0].steps[1].fault.retry_after_s"},
		{"fault body too long", edit(t, b, `"body": "rate limit"`, `"body": "`+strings.Repeat("b", 5000)+`"`), "lanes[0].steps[1].fault.body"},
		{"stall over cap", edit(t, b, `{"kind": "http_status", "status": 429, "retry_after_s": 0, "body": "rate limit"}`, `{"kind": "stall", "ms": 5001}`), "lanes[0].steps[1].fault.ms"},
		{"stall without ms", edit(t, b, `{"kind": "http_status", "status": 429, "retry_after_s": 0, "body": "rate limit"}`, `{"kind": "stall"}`), "lanes[0].steps[1].fault.ms"},
		{"truncate without after_events", edit(t, b, `{"kind": "http_status", "status": 429, "retry_after_s": 0, "body": "rate limit"}`, `{"kind": "truncate_stream"}`), "lanes[0].steps[1].fault.after_events"},
		{"field of another fault kind", edit(t, b, `{"kind": "http_status", "status": 429, "retry_after_s": 0, "body": "rate limit"}`, `{"kind": "reset", "status": 500}`), "lanes[0].steps[1].fault.status"},
		{"stamp bad commit", edit(t, b, `"provenance": {"kind": "synthetic"}`, `"provenance": {"kind": "recorded", "stamp": {"source_commit": "`+canaryValue+`"}}`), "provenance.stamp.source_commit"},
		{"stamp bad flag name", edit(t, b, `"provenance": {"kind": "synthetic"}`, `"provenance": {"kind": "recorded", "stamp": {"flags": {"`+canaryValue+`": "1"}}}`), "provenance.stamp.flags"},
		{"stamp bad date", edit(t, b, `"provenance": {"kind": "synthetic"}`, `"provenance": {"kind": "recorded", "stamp": {"date": "yesterday"}}`), "provenance.stamp.date"},
		{"stamp lane digest bad", edit(t, b, `"provenance": {"kind": "synthetic"}`, `"provenance": {"kind": "recorded", "stamp": {"lanes": {"worker-alpha": {"system_digest": "xyz", "tool_schema_digest": "xyz"}}}}`), "provenance.stamp.lanes"},
		{"invalid utf-8", edit(t, b, `"unit test base"`, "\"unit \xff base\""), ""},
		{"generate with extra key", edit(t, b, `{"text": "done", "stop": "end_turn"}`, `{"text": {"generate": {"pattern": "A", "bytes": 10}, "x": 1}, "stop": "end_turn"}`), "lanes[0].steps[2].respond.text"},
		{"generate zero bytes", edit(t, b, `{"text": "done", "stop": "end_turn"}`, `{"text": {"generate": {"pattern": "A", "bytes": 0}}, "stop": "end_turn"}`), "lanes[0].steps[2].respond.text"},
		{"generate value over cap", edit(t, b, `{"text": "done", "stop": "end_turn"}`, `{"text": {"generate": {"pattern": "A", "bytes": 16777217}}, "stop": "end_turn"}`), "lanes[0].steps[2].respond.text"},
		{"generate pattern empty", edit(t, b, `{"text": "done", "stop": "end_turn"}`, `{"text": {"generate": {"pattern": "", "bytes": 10}}, "stop": "end_turn"}`), "lanes[0].steps[2].respond.text"},
		{"generate pattern not ascii", edit(t, b, `{"text": "done", "stop": "end_turn"}`, `{"text": {"generate": {"pattern": "é", "bytes": 10}}, "stop": "end_turn"}`), "lanes[0].steps[2].respond.text"},
		{"generate unknown field", edit(t, b, `{"text": "done", "stop": "end_turn"}`, `{"text": {"generate": {"pattern": "A", "bytes": 10, "`+canaryValue+`": 1}}, "stop": "end_turn"}`), ""},
		{"text of wrong type", edit(t, b, `"text": "done"`, `"text": 3`), "text"},
		{"generate in tool input with extra key", edit(t, b, `"input": {}`, `"input": {"note": {"generate": {"pattern": "A", "bytes": 10}, "x": 1}}`), "lanes[0].steps[0].respond.tool_calls[0].input"},
		{"generate in tool input zero", edit(t, b, `"input": {}`, `"input": {"note": {"generate": {"pattern": "A", "bytes": 0}}}`), "lanes[0].steps[0].respond.tool_calls[0].input"},
		{"from_request empty pointer", edit(t, b, `"input": {}`, `"input": {"id": {"from_request": {"pointer": ""}}}`), "lanes[0].steps[0].respond.tool_calls[0].input"},
		{"from_request without slash", edit(t, b, `"input": {}`, `"input": {"id": {"from_request": {"pointer": "messages"}}}`), "lanes[0].steps[0].respond.tool_calls[0].input"},
		{"from_request extra key", edit(t, b, `"input": {}`, `"input": {"id": {"from_request": {"pointer": "/a", "x": 1}}}`), "lanes[0].steps[0].respond.tool_calls[0].input"},
		{"from_request with sibling", edit(t, b, `"input": {}`, `"input": {"id": {"from_request": {"pointer": "/a"}, "x": 1}}`), "lanes[0].steps[0].respond.tool_calls[0].input"},
		{"input nested too deep", edit(t, b, `"input": {}`, `"input": `+strings.Repeat(`{"a":`, 40)+`1`+strings.Repeat(`}`, 40)), "lanes[0].steps[0].respond.tool_calls[0].input"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, err := Load([]byte(c.doc))
			if err == nil {
				t.Fatalf("Load accepted the document (fixture %v)", f != nil)
			}
			var le *LoadError
			if !errors.As(err, &le) {
				t.Fatalf("error is %T, want *LoadError: %v", err, err)
			}
			msg := err.Error()
			if strings.Contains(msg, canaryValue) {
				t.Fatalf("error repeats a value from the file: %q", msg)
			}
			if le.Path == "" || le.Reason == "" {
				t.Fatalf("error has no position or reason: %+v", le)
			}
			if c.path != "" && !strings.Contains(le.Path, c.path) {
				t.Fatalf("position %q does not contain %q (reason %q)", le.Path, c.path, le.Reason)
			}
		})
	}
}

func TestLoadCountCaps(t *testing.T) {
	lane := func(i int) string {
		return fmt.Sprintf(`{"name": "lane-%d", "match": {"contains": "M-%d"}, "steps": []}`, i, i)
	}
	lanes := func(n int) string {
		var parts []string
		for i := 0; i < n; i++ {
			parts = append(parts, lane(i))
		}
		return strings.Join(parts, ",")
	}
	doc := func(lanesJSON string) []byte {
		return []byte(fmt.Sprintf(`{"schema": "artex.llmreplay/v1", "id": "caps", "provenance": {"kind": "synthetic"},
		  "dialect": "openai-chat", "usage": {"mode": "absent"}, "lanes": [%s]}`, lanesJSON))
	}
	if _, err := Load(doc(lanes(MaxLanes))); err != nil {
		t.Fatalf("%d lanes must load: %v", MaxLanes, err)
	}
	if _, err := Load(doc(lanes(MaxLanes + 1))); err == nil {
		t.Fatalf("%d lanes must be rejected", MaxLanes+1)
	}
	steps := func(n int) string {
		return `{"name": "w", "match": {"contains": "M"}, "steps": [` + strings.TrimSuffix(strings.Repeat(`{"respond": {"text": "x", "stop": "end_turn"}},`, n), ",") + `]}`
	}
	if _, err := Load(doc(steps(MaxStepsPerLane))); err != nil {
		t.Fatalf("%d steps must load: %v", MaxStepsPerLane, err)
	}
	if _, err := Load(doc(steps(MaxStepsPerLane + 1))); err == nil {
		t.Fatalf("%d steps must be rejected", MaxStepsPerLane+1)
	}
	calls := func(n int) string {
		c := strings.TrimSuffix(strings.Repeat(`{"name": "list_facts"},`, n), ",")
		return `{"name": "w", "match": {"contains": "M"}, "steps": [{"respond": {"tool_calls": [` + c + `], "stop": "tool_use"}}]}`
	}
	if _, err := Load(doc(calls(MaxToolCallsPerStep))); err != nil {
		t.Fatalf("%d tool calls must load: %v", MaxToolCallsPerStep, err)
	}
	if _, err := Load(doc(calls(MaxToolCallsPerStep + 1))); err == nil {
		t.Fatalf("%d tool calls must be rejected", MaxToolCallsPerStep+1)
	}
}

func TestLoadGenerateTotals(t *testing.T) {
	gen := func(n int, bytes int64) string {
		var parts []string
		for i := 0; i < n; i++ {
			parts = append(parts, fmt.Sprintf(`{"respond": {"text": {"generate": {"pattern": "A", "bytes": %d}}, "stop": "end_turn"}}`, bytes))
		}
		return strings.Join(parts, ",")
	}
	doc := func(steps string) []byte {
		return []byte(fmt.Sprintf(`{"schema": "artex.llmreplay/v1", "id": "gen", "provenance": {"kind": "synthetic"},
		  "dialect": "openai-chat", "usage": {"mode": "absent"},
		  "lanes": [{"name": "w", "match": {"contains": "M"}, "steps": [%s]}]}`, steps))
	}
	// 4 x 16 MiB is exactly the per-fixture cap; one more byte is over.
	if _, err := Load(doc(gen(4, MaxGenerateValueBytes))); err != nil {
		t.Fatalf("exactly the fixture cap must load: %v", err)
	}
	over := gen(4, MaxGenerateValueBytes) + "," + gen(1, 1)
	_, err := Load(doc(over))
	if err == nil {
		t.Fatal("generated bytes over the fixture cap must be rejected")
	}
	var le *LoadError
	if !errors.As(err, &le) {
		t.Fatalf("error is %T: %v", err, err)
	}
	// Generate inside tool input counts toward the same total.
	inInput := `{"respond": {"tool_calls": [{"name": "Write", "input": {"content": {"generate": {"pattern": "A", "bytes": 1}}}}], "stop": "tool_use"}}`
	if _, err := Load(doc(gen(4, MaxGenerateValueBytes) + "," + inInput)); err == nil {
		t.Fatal("generate inside a tool input must count toward the cap")
	}
	// thinking_bytes counts as generated filler.
	thinking := `{"respond": {"thinking_bytes": 1, "stop": "end_turn"}}`
	if _, err := Load(doc(gen(4, MaxGenerateValueBytes) + "," + thinking)); err == nil {
		t.Fatal("thinking_bytes must count toward the cap")
	}
}

func TestLoadFileSizeCaps(t *testing.T) {
	dir := t.TempDir()
	big := func(kind string, textBytes int) []byte {
		return []byte(fmt.Sprintf(`{"schema": "artex.llmreplay/v1", "id": "big", "provenance": {"kind": %q},
		  "dialect": "openai-chat", "usage": {"mode": "absent"},
		  "lanes": [{"name": "w", "match": {"contains": "M"}, "steps": [{"respond": {"text": %q, "stop": "end_turn"}}]}]}`,
			kind, strings.Repeat("x", textBytes)))
	}
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := LoadFile(write("syn-ok.json", big("synthetic", MaxFileBytes-1024))); err != nil {
		t.Fatalf("synthetic under the cap must load: %v", err)
	}
	if _, err := LoadFile(write("syn-big.json", big("synthetic", MaxFileBytes))); err == nil {
		t.Fatal("synthetic over 256 KiB must be rejected")
	}
	if _, err := LoadFile(write("rec-ok.json", big("recorded", MaxFileBytes+1024))); err != nil {
		t.Fatalf("recorded between 256 KiB and 1 MiB must load: %v", err)
	}
	if _, err := LoadFile(write("rec-big.json", big("recorded", MaxRecordedFileBytes))); err == nil {
		t.Fatal("recorded over 1 MiB must be rejected")
	}
	if _, err := LoadFile(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("a missing file must be an error")
	}
}

func TestLoadAcceptsDirectives(t *testing.T) {
	in := `{"path": "{{WORKDIR}}/a.txt", "content": {"generate": {"pattern": "AB", "bytes": 100}}, "id": {"from_request": {"pointer": "/messages/0/content"}}}`
	doc := edit(t, baseFixture, `"input": {}`, `"input": `+in)
	if _, err := Load([]byte(doc)); err != nil {
		t.Fatalf("directives in a tool input must load: %v", err)
	}
	doc = edit(t, baseFixture, `{"text": "done", "stop": "end_turn"}`, `{"text": {"generate": {"pattern": "AB", "bytes": 100}}, "thinking": "short", "stop": "end_turn"}`)
	f, err := Load([]byte(doc))
	if err != nil {
		t.Fatalf("generate as text must load: %v", err)
	}
	g := f.Lanes[0].Steps[2].Respond.Text.Generate
	if g == nil || g.Pattern != "AB" || g.Bytes != 100 {
		t.Fatalf("generate = %+v", g)
	}
}

func TestGenerateRender(t *testing.T) {
	b := NewGenerateBudget(100)
	got, err := Generate{Pattern: "AB", Bytes: 5}.Render(b)
	if err != nil {
		t.Fatal(err)
	}
	if got != "ABABA" {
		t.Fatalf("Render = %q", got)
	}
	got, err = Generate{Pattern: "xyz", Bytes: 3}.Render(b)
	if err != nil || got != "xyz" {
		t.Fatalf("Render = %q, %v", got, err)
	}
	got, err = Generate{Pattern: "A", Bytes: 1000}.Render(NewGenerateBudget(0))
	if err != nil || len(got) != 1000 {
		t.Fatalf("with the default budget: len %d, %v", len(got), err)
	}
	for _, g := range []Generate{{Pattern: "", Bytes: 1}, {Pattern: "A", Bytes: 0}, {Pattern: "A", Bytes: -1}, {Pattern: "é", Bytes: 2}, {Pattern: "A", Bytes: MaxGenerateValueBytes + 1}} {
		if _, err := g.Render(NewGenerateBudget(0)); err == nil {
			t.Fatalf("Render accepted %+v", g)
		}
	}
}

func TestGenerateBudget(t *testing.T) {
	b := NewGenerateBudget(10)
	if err := b.Reserve(6); err != nil {
		t.Fatal(err)
	}
	if err := b.Reserve(5); !errors.Is(err, ErrGenerateBudget) {
		t.Fatalf("over budget: %v", err)
	}
	// A refused reservation takes nothing: the exact remainder still fits.
	if err := b.Reserve(4); err != nil {
		t.Fatalf("remainder: %v", err)
	}
	if err := b.Reserve(1); !errors.Is(err, ErrGenerateBudget) {
		t.Fatalf("exhausted: %v", err)
	}
	if err := b.Reserve(-1); err == nil {
		t.Fatal("a negative reservation must be an error")
	}
	if _, err := (Generate{Pattern: "A", Bytes: 11}).Render(NewGenerateBudget(10)); !errors.Is(err, ErrGenerateBudget) {
		t.Fatalf("Render over budget: %v", err)
	}
}

func TestGenerateBudgetConcurrent(t *testing.T) {
	const limit, workers, each = 1000, 50, 50
	b := NewGenerateBudget(limit)
	var wg sync.WaitGroup
	var mu sync.Mutex
	granted := 0
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < each; j++ {
				if b.Reserve(1) == nil {
					mu.Lock()
					granted++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if granted != limit {
		t.Fatalf("granted %d, want exactly %d", granted, limit)
	}
}

func TestDefaultGenerateBudgetIsRunCap(t *testing.T) {
	b := NewGenerateBudget(0)
	if err := b.Reserve(MaxGenerateRunBytes); err != nil {
		t.Fatalf("run cap must be reservable: %v", err)
	}
	if err := b.Reserve(1); !errors.Is(err, ErrGenerateBudget) {
		t.Fatalf("one byte over the run cap: %v", err)
	}
}

func TestPlaceholders(t *testing.T) {
	got := Placeholders("a {{LAB_A}}/x {{WORKDIR}}/y {{LAB_A}} {{ nope }} {{lower}}")
	want := []string{"LAB_A", "WORKDIR", "LAB_A"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Placeholders = %v, want %v", got, want)
	}
	out, err := ExpandPlaceholders("{{LAB_A}}/p and {{WORKDIR}}/q", map[string]string{"LAB_A": "http://127.0.0.1:1", "WORKDIR": "/tmp/w"})
	if err != nil || out != "http://127.0.0.1:1/p and /tmp/w/q" {
		t.Fatalf("ExpandPlaceholders = %q, %v", out, err)
	}
	if out, err := ExpandPlaceholders("no placeholder", nil); err != nil || out != "no placeholder" {
		t.Fatalf("plain text changed: %q, %v", out, err)
	}
	_, err = ExpandPlaceholders("{{LAB_B}}/x", map[string]string{"LAB_A": "http://127.0.0.1:1"})
	if err == nil {
		t.Fatal("a placeholder without a value must be an error")
	}
	if strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("error repeats a value: %v", err)
	}
	// A value is inserted as is and not expanded again.
	out, err = ExpandPlaceholders("{{LAB_A}}", map[string]string{"LAB_A": "{{WORKDIR}}", "WORKDIR": "/tmp/w"})
	if err != nil || out != "{{WORKDIR}}" {
		t.Fatalf("expansion is not single-pass: %q, %v", out, err)
	}
}
