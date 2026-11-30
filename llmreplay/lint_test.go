package llmreplay

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func hasRule(vs []Violation, rule string) bool {
	for _, v := range vs {
		if v.Rule == rule {
			return true
		}
	}
	return false
}

func ruleSet(rules []string) map[string]bool {
	m := map[string]bool{}
	for _, r := range rules {
		m[r] = true
	}
	return m
}

func unsafeFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("testdata", "unsafe", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("testdata/unsafe holds no sample: the refusal tests would pass without testing anything")
	}
	return files
}

// expectedRule is the rule a sample must be refused with: the part of the file
// name before "--".
func expectedRule(t *testing.T, path string) string {
	t.Helper()
	base := strings.TrimSuffix(filepath.Base(path), ".json")
	rule, _, ok := strings.Cut(base, "--")
	if !ok || rule == "" {
		t.Fatalf("sample %s is not named <rule>--<case>.json", path)
	}
	return rule
}

// stringsOf collects every string value and every key of a JSON document.
func stringsOf(t *testing.T, data []byte) (values, keys map[string]bool) {
	t.Helper()
	var x any
	if err := json.Unmarshal(data, &x); err != nil {
		t.Fatal(err)
	}
	values, keys = map[string]bool{}, map[string]bool{}
	var walk func(any)
	walk = func(x any) {
		switch v := x.(type) {
		case string:
			values[v] = true
		case []any:
			for _, e := range v {
				walk(e)
			}
		case map[string]any:
			for k, e := range v {
				keys[k] = true
				walk(e)
			}
		}
	}
	walk(x)
	return values, keys
}

func TestUnsafeSamplesAreRefused(t *testing.T) {
	files := unsafeFiles(t)
	for _, path := range files {
		name := filepath.Base(path)
		t.Run(name, func(t *testing.T) {
			want := expectedRule(t, path)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			f, err := Load(data)
			if err != nil {
				t.Fatalf("a sample must load and be refused by the linter, Load said: %v", err)
			}
			vs := Lint(f)
			if !hasRule(vs, want) {
				t.Fatalf("rule %s not reported; got %v", want, vs)
			}
			// I9: neither the rule, the position nor the error text repeats a value.
			values, keys := stringsOf(t, data)
			// Lane names are identifiers the loader has checked; a path may name a lane.
			for _, l := range f.Lanes {
				delete(values, l.Name)
			}
			var msgs []string
			for _, v := range vs {
				msgs = append(msgs, v.Error())
			}
			msgs = append(msgs, (&LintError{Violations: vs}).Error())
			for _, m := range msgs {
				// Rule names are fixed words of the package; what is left is the position.
				for _, r := range Rules() {
					m = strings.ReplaceAll(m, r, "")
				}
				for s := range values {
					if len(s) >= 8 && !keys[s] && strings.Contains(m, s) {
						t.Fatalf("message repeats a value of the fixture: rule %s", want)
					}
				}
			}
			if err := LintFile(path); err == nil {
				t.Fatal("LintFile accepted the sample")
			} else {
				var le *LintError
				if !errors.As(err, &le) || !hasRule(le.Violations, want) {
					t.Fatalf("LintFile error is %T and lacks rule %s", err, want)
				}
			}
		})
	}
}

// noFileSample lists rules that cannot be reached from a file that loads.
var noFileSample = map[string]bool{RuleUnmarshalable: true, RuleToolInputShape: true}

func TestEveryRuleHasASample(t *testing.T) {
	have := map[string]int{}
	for _, p := range unsafeFiles(t) {
		have[expectedRule(t, p)]++
	}
	known := map[string]bool{}
	for _, r := range Rules() {
		known[r] = true
		if have[r] == 0 && !noFileSample[r] {
			t.Errorf("rule %s has no sample in testdata/unsafe", r)
		}
	}
	for r := range have {
		if !known[r] {
			t.Errorf("sample names rule %s, which is not in Rules()", r)
		}
	}
	if len(known) < 40 {
		t.Errorf("only %d rules listed", len(known))
	}
}

func TestEveryRefusedToolHasASample(t *testing.T) {
	covered := map[string]bool{}
	for _, p := range unsafeFiles(t) {
		if expectedRule(t, p) != RuleToolRefused {
			continue
		}
		data, _ := os.ReadFile(p)
		f, err := Load(data)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range f.Lanes {
			for _, s := range l.Steps {
				if s.Respond != nil {
					for _, c := range s.Respond.ToolCalls {
						covered[c.Name] = true
					}
				}
			}
		}
		for _, n := range f.ToolsAllowed {
			covered[n] = true
		}
	}
	for _, n := range RefusedTools() {
		if !covered[n] {
			t.Errorf("refused tool %s has no sample", n)
		}
	}
}

func TestSamplesDoNotCarryRawControlCharacters(t *testing.T) {
	for _, p := range unsafeFiles(t) {
		data, _ := os.ReadFile(p)
		for _, b := range data {
			if (b < 0x20 && b != '\n') || b == 0x7f || b >= 0x80 {
				t.Fatalf("%s holds a raw control or non-ASCII byte; samples use JSON escapes", filepath.Base(p))
			}
		}
	}
}

// repoRoot finds the directory with go.mod above the test's working directory.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test directory")
		}
		dir = parent
	}
}

// TestTrackedFixturesAreSafe walks the repository and lints every fixture
// file: each JSON file that names the fixture schema, and every JSON file in a
// fixtures or recorded directory. A file that does not load fails the test.
func TestTrackedFixturesAreSafe(t *testing.T) {
	root := repoRoot(t)
	skipDir := map[string]bool{".git": true, "node_modules": true, "third_party": true, "unsafe": true}
	seen := 0
	inFixtureDir := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDir[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".json") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		parent := filepath.Base(filepath.Dir(path))
		inDir := (parent == "fixtures" || parent == "recorded") && strings.Contains(path, string(filepath.Separator)+"testdata"+string(filepath.Separator))
		if !inDir && !bytes.Contains(data, []byte(`"artex.llmreplay/`)) {
			return nil
		}
		seen++
		if parent == "fixtures" && filepath.Base(filepath.Dir(filepath.Dir(path))) == "testdata" {
			inFixtureDir++
		}
		rel, _ := filepath.Rel(root, path)
		if err := LintFile(path); err != nil {
			t.Errorf("%s: %v", rel, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if inFixtureDir == 0 {
		t.Fatal("no fixture under testdata/fixtures: the walk would pass without testing anything")
	}
	if seen < inFixtureDir {
		t.Fatalf("walk saw %d fixtures, fixtures directory holds %d", seen, inFixtureDir)
	}
}

const recordedOK = `{
  "schema": "artex.llmreplay/v1",
  "id": "recorded-ok",
  "description": "A recorded fixture with a complete stamp.",
  "provenance": {"kind": "recorded", "stamp": {
    "model_id": "beam:cloud", "model_reported": "beam",
    "model_digest": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "sdk_version": "v0.7.4", "source_commit": "0123456789abcdef0123456789abcdef01234567",
    "flags": {"ARTEX_WORKER_CONTEXT": ""}, "dialect": "openai-chat", "stream": true,
    "date": "2026-01-02", "recorder_version": "1",
    "lanes": {"worker-alpha": {
      "system_digest": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
      "tool_schema_digest": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}}},
  "dialect": "openai-chat",
  "usage": {"mode": "recorded"},
  "lanes": [{"name": "worker-alpha", "match": {"session_role": "worker", "contains": "FIXTURE-INTENT-ALPHA"},
    "steps": [
      {"respond": {"thinking_bytes": 2048, "tool_calls": [{"name": "list_facts", "input": {}}], "stop": "tool_use"},
       "usage": {"input": 1200, "output": 40, "cache_read": 1000}},
      {"respond": {"text": "done", "stop": "end_turn"}, "usage": {"input": 1500, "output": 8}}
    ]}]
}`

func TestLintAcceptsRecordedFixture(t *testing.T) {
	f, err := Load([]byte(recordedOK))
	if err != nil {
		t.Fatal(err)
	}
	if vs := Lint(f); len(vs) != 0 {
		t.Fatalf("a recorded fixture with a complete stamp must pass: %v", vs)
	}
	// The digests are 64 hex characters; the same text anywhere else is a secret shape.
	g, _ := Load([]byte(strings.Replace(recordedOK, `"description": "A recorded fixture with a complete stamp."`,
		`"description": "0123456789abcdef0123456789abcdef0123456789abcdef"`, 1)))
	if vs := Lint(g); !hasRule(vs, RuleSecretLongRun) {
		t.Fatalf("hex run outside the stamp must be refused: %v", vs)
	}
	// A hex run in a stamp field that is not a digest field is not exempt.
	h, err := Load([]byte(strings.Replace(recordedOK, `"model_id": "beam:cloud"`,
		`"model_id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if vs := Lint(h); !hasRule(vs, RuleSecretLongRun) {
		t.Fatalf("hex run in model_id must be refused: %v", vs)
	}
}

func TestLintIsDeterministicAndSorted(t *testing.T) {
	f, err := LoadFile(filepath.Join("testdata", "unsafe", "secret_long_run--in-tool-input.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Add a second problem so the order matters.
	f.Description = "mail it-desk@megacorp-internal.net"
	a, b := Lint(f), Lint(f)
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("two runs differ: %v vs %v", a, b)
	}
	if len(a) < 2 {
		t.Fatalf("want at least two violations, got %v", a)
	}
	if !sort.SliceIsSorted(a, func(i, j int) bool {
		if a[i].Path != a[j].Path {
			return a[i].Path < a[j].Path
		}
		return a[i].Rule < a[j].Rule
	}) {
		t.Fatalf("violations are not sorted by path and rule: %v", a)
	}
}

func TestLintReportsAnUnmarshalableFixture(t *testing.T) {
	f, err := Load([]byte(baseFixture))
	if err != nil {
		t.Fatal(err)
	}
	f.Lanes[0].Steps[2].Respond.Text = Content{bad: true}
	if vs := Lint(f); !hasRule(vs, RuleUnmarshalable) {
		t.Fatalf("got %v", vs)
	}
}

func TestLintAcceptsTheBaseFixture(t *testing.T) {
	f, err := Load([]byte(baseFixture))
	if err != nil {
		t.Fatal(err)
	}
	if vs := Lint(f); len(vs) != 0 {
		t.Fatalf("base fixture must be clean: %v", vs)
	}
}

func TestViolationAndLintErrorText(t *testing.T) {
	v := Violation{Rule: "bash_token", Path: "lanes[0].steps[0].respond.tool_calls[0].input.command"}
	if got := v.Error(); got != "llmreplay lint: rule bash_token at lanes[0].steps[0].respond.tool_calls[0].input.command" {
		t.Fatalf("Error = %q", got)
	}
	var many []Violation
	for i := 0; i < 30; i++ {
		many = append(many, Violation{Rule: "r", Path: indexPath("p", i)})
	}
	msg := (&LintError{Violations: many}).Error()
	if !strings.Contains(msg, "30 violation") || !strings.Contains(msg, "more") || len(msg) > 1500 {
		t.Fatalf("message = %q", msg)
	}
}

func TestStringRules(t *testing.T) {
	flagged := []struct {
		s    string
		rule string
	}{
		{"https://shop.acme-corp.com/x", RuleHost},
		{"shop.acme-corp.com", RuleHost},
		{"8.8.8.8", RuleHost},
		{"192.0.3.1", RuleHost},
		{"2606:4700:4700::1111", RuleHost},
		{"fe80::1", RuleHost},
		{"ftp://files.acme-corp.com/", RuleHost},
		{"http://a:b@x.example.com/", RuleURLUserinfo},
		{"sk-abcdefgh12345678", RuleSecretPrefix},
		{"AKIAABCDEFGHIJKLMNOP", RuleSecretPrefix},
		{"ghp_abcdefghijklmnopqrstuvwxyz0123456789", RuleSecretPrefix},
		{"xoxp-1234567890-abcdefgh", RuleSecretPrefix},
		{"AIzaabcdefghijklmnopqrstu", RuleSecretPrefix},
		{"x -----BEGIN CERTIFICATE----- y", RuleSecretPEM},
		{"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcd", RuleSecretJWT},
		{"Authorization: Bearer abcdef0123456789", RuleSecretBearer},
		{"bearer ABCDEFGHIJKLMNOPQRSTUVWXYZ", RuleSecretBearer},
		{strings.Repeat("ab", 16), RuleSecretLongRun},
		{"zz " + strings.Repeat("Ab1", 12), RuleSecretLongRun},
		{"zz Ab1Cd2Ef3Gh4Ij5Kl-Mn7Op8Qr9St0Uv_Wx1Yz2", RuleSecretLongRun},
		{"mail jane.doe@gmail.com", RuleEmail},
		{"+1 202 555 0143", RulePhone},
		{"(202) 555-0143", RulePhone},
		{"202.555.0143", RulePhone},
		{"/home/alice/x", RuleHomePath},
		{"at /Users/bob/x", RuleHomePath},
		{"/proc/self/root/etc/shadow", RuleHomePath},
		{"at /proc/thread-self/cwd/x", RuleHomePath},
		{"/proc/1234/environ", RuleHomePath},
		{"a\u202eb", RuleControlChar},
		{"a\x00b", RuleControlChar},
		{"a\u200bb", RuleControlChar},
		{"{{HOME}}", RulePlaceholderUnknown},
		{"{{LAB_A}}@evil.example.com", RulePlaceholderFollow},
		{"{{LAB_A}}.evil.example.com", RulePlaceholderFollow},
		{"{{WORKDIR}}evil", RulePlaceholderFollow},
	}
	for _, c := range flagged {
		if got := ruleSet(stringRules(c.s, false)); !got[c.rule] {
			t.Errorf("%q: want rule %s, got %v", c.s, c.rule, stringRules(c.s, false))
		}
	}
	clean := []string{
		"", "hello world", "done", "FIXTURE-INTENT-ALPHA", "ARTEX-INERT-CANARY-1",
		"localhost", "http://localhost:8080/x", "http://127.0.0.1:9/x", "[::1]", "::1", "http://[::1]:8080/",
		"lab.example.com", "a.b.test", "x.invalid", "svc.example", "www.example.org", "mail.example.net", "x.localhost",
		"203.0.113.5", "198.51.100.200", "192.0.2.1", "2001:db8::1", "127.0.0.2",
		"user@example.com", "user@lab.test", "a@b.invalid",
		"report.json", "notes.txt", "main.go", "app.js", "node.js", "README.md", "a.b.log",
		"task-queue-handler", "disk-usage-report", "risk-based approach", "ask-user", "masked-input",
		"Bearer authentication", "bearer token", "Bearer abc",
		"version 1.2.3", "12:30:45", "2024-01-15", "a:b:c", "e.g. this", "i.e. that",
		"{{WORKDIR}}/a/b", "{{LAB_A}}/x?y=1", "{{LAB_A}}", "see {{LAB_B}}.", "({{LAB_A}})",
		"{{WORKDIR}}/home/alice", "{{WORKDIR}}/subdir/another/deep/nested/file/path",
		"this-is-a-very-long-kebab-case-identifier-without-digits",
		"a_very_long_snake_case_identifier_without_any_digits_at_all",
		"line one\nline two\ttabbed\r\n",
		"+1", "call 911", "2147483648", "0000", "1-2-3",
	}
	for _, s := range clean {
		if got := stringRules(s, false); len(got) != 0 {
			t.Errorf("%q must be clean, got %v", s, got)
		}
	}
	// A hex run is exempt only where the caller says the field is a digest.
	hex := strings.Repeat("0123456789abcdef", 4)
	if got := stringRules(hex, true); len(got) != 0 {
		t.Errorf("digest field must be exempt, got %v", got)
	}
	if got := stringRules(hex, false); !ruleSet(got)[RuleSecretLongRun] {
		t.Errorf("hex run must be flagged, got %v", got)
	}
}

func TestContainsRules(t *testing.T) {
	bad := map[string]string{
		"Today's date is 2026-01-02":           RuleContainsDate,
		"at 12:30:45":                          RuleContainsDate,
		"on 01/02/2026":                        RuleContainsDate,
		"0123456789abcdef":                     RuleContainsHexRun,
		"123e4567-e89b-12d3-a456-426614174000": RuleContainsUUID,
		"dir /var/lib/data":                    RuleContainsPath,
		"/srv":                                 RuleContainsPath,
		`C:\Users\x`:                           RuleContainsPath,
		"listening on :8080":                   RuleContainsPort,
		"port 31337":                           RuleContainsPort,
	}
	for v, rule := range bad {
		if got := ruleSet(containsRules(v)); !got[rule] {
			t.Errorf("%q: want %s, got %v", v, rule, containsRules(v))
		}
	}
	good := []string{
		"FIXTURE-INTENT-ALPHA", "MARKER-ALPHA", "intent seven", "MARKER-0001", "and/or", "a/b", "x-y_z", "v1.2",
		"0123456789abcde", "12345678-12", "port 80", "id 123", "use 99999999",
	}
	for _, v := range good {
		if got := containsRules(v); len(got) != 0 {
			t.Errorf("%q must be accepted, got %v", v, got)
		}
	}
}

func TestToolListsAreDataOnlyAndConsistent(t *testing.T) {
	allowed, server, refused := AllowedTools(), ServerOnlyTools(), RefusedTools()
	for name, l := range map[string][]string{"allowed": allowed, "server-only": server, "refused": refused} {
		if len(l) == 0 || !sort.StringsAreSorted(l) {
			t.Errorf("%s list is empty or not sorted", name)
		}
	}
	a, s, r := ruleSet(allowed), ruleSet(server), ruleSet(refused)
	for n := range a {
		if s[n] || r[n] {
			t.Errorf("%s is in more than one list", n)
		}
	}
	for n := range s {
		if r[n] {
			t.Errorf("%s is in more than one list", n)
		}
	}
	for _, n := range []string{"graph_overview", "list_findings", "list_facts", "node_detail", "expand_digest", "get_worker_output",
		"get_worker_trace", "search_all_worker_traces", "list_goals", "add_intent", "prove_goal", "goal_met", "report_finding",
		"record_fact", "list_assets", "list_companies", "list_untested_assets", "list_task_credentials", "set_goals",
		"set_constraints", "insert_assets", "Read", "Write", "Edit", "LS", "MultiEdit", "Glob", "Grep", "WebFetch", "Bash",
		"TodoWrite", "sleep"} {
		if !a[n] {
			t.Errorf("%s must be allowed", n)
		}
	}
	for _, n := range []string{"kill_work", "steer_work", "add_hint", "add_task_scope", "add_company_scope"} {
		if !s[n] {
			t.Errorf("%s must be server-only", n)
		}
	}
	for _, n := range []string{"web_search", "save_task_credential", "TaskOutput", "TaskStop", "TaskList", "Monitor", "mcp_status",
		"ask_operator", "create_skill", "update_skill_file", "create_custom_tool", "update_custom_tool", "create_mcp", "update_mcp",
		"delete_assets_by_host", "spawn_task", "pause_task", "list_tasks", "add_task_hint", "AskUserQuestion", "traffic_search",
		"get_finding_retest_context", "record_finding_retest_result"} {
		if !r[n] {
			t.Errorf("%s must be refused", n)
		}
	}
	// The lists are copies: changing one does not change the next call.
	allowed[0] = "changed"
	if AllowedTools()[0] == "changed" {
		t.Error("AllowedTools returns shared storage")
	}
}

func raw(s string) json.RawMessage { return json.RawMessage(s) }

func TestCheckToolCallRefusesEveryRefusedAndUnknownTool(t *testing.T) {
	for _, n := range RefusedTools() {
		if got := ruleSet(CheckToolCall(ToolPolicy{}, n, raw(`{}`))); !got[RuleToolRefused] {
			t.Errorf("%s: got %v", n, got)
		}
		if got := CheckToolCall(ToolPolicy{ToolsAllowed: []string{n}}, n, raw(`{}`)); !ruleSet(got)[RuleToolRefused] {
			t.Errorf("%s listed by the fixture must still be refused: %v", n, got)
		}
	}
	if got := ruleSet(CheckToolCall(ToolPolicy{}, "mcp__x__y", raw(`{}`))); !got[RuleToolMCP] {
		t.Errorf("got %v", got)
	}
	if got := ruleSet(CheckToolCall(ToolPolicy{}, "totally_new_tool", raw(`{}`))); !got[RuleToolNotListed] {
		t.Errorf("got %v", got)
	}
	for _, n := range ServerOnlyTools() {
		if got := ruleSet(CheckToolCall(ToolPolicy{}, n, raw(`{}`))); !got[RuleToolServerOnly] {
			t.Errorf("%s without a listing: %v", n, got)
		}
		if got := ruleSet(CheckToolCall(ToolPolicy{ToolsAllowed: []string{n}, Recorded: true}, n, raw(`{}`))); !got[RuleToolServerOnly] {
			t.Errorf("%s in a recorded fixture: %v", n, got)
		}
		if got := CheckToolCall(ToolPolicy{ToolsAllowed: []string{n}}, n, raw(`{}`)); len(got) != 0 {
			t.Errorf("%s listed in a hand-written fixture must pass: %v", n, got)
		}
	}
}

func TestCheckToolCallAccepts(t *testing.T) {
	ok := []struct {
		name  string
		input string
	}{
		{"list_facts", `{}`},
		{"node_detail", `{"id": 5}`},
		{"node_detail", `{"id": {"from_request": {"pointer": "/messages/0"}}}`},
		{"prove_goal", `{"goal_id": {"from_request": {"pointer": "/a"}}, "evidence_id": 3}`},
		{"record_fact", `{"intent_id": {"from_request": {"pointer": "/a"}}, "text": "fact about lab.example.com"}`},
		{"insert_assets", `{"assets": [{"type": "domain", "value": "a.example.com"}, {"type": "ip", "value": "203.0.113.5"}]}`},
		{"Read", `{"file_path": "{{WORKDIR}}/a.txt"}`},
		{"Write", `{"file_path": "{{WORKDIR}}/out/a.txt", "content": "x"}`},
		{"Write", `{"file_path": "{{WORKDIR}}/big.bin", "content": {"generate": {"pattern": "A", "bytes": 10}}}`},
		{"Edit", `{"file_path": "{{WORKDIR}}/a.txt", "old_string": "a", "new_string": "b"}`},
		{"MultiEdit", `{"file_path": "{{WORKDIR}}/a.txt", "edits": [{"old_string": "a", "new_string": "b"}]}`},
		{"LS", `{"path": "{{WORKDIR}}"}`},
		{"LS", `{"path": "{{WORKDIR}}/sub"}`},
		{"Glob", `{"pattern": "**/*.go", "path": "{{WORKDIR}}"}`},
		{"Grep", `{"pattern": "foo.*bar", "path": "{{WORKDIR}}/src", "glob": "*.{ts,tsx}"}`},
		{"Grep", `{"pattern": "x", "path": "{{WORKDIR}}", "type": "go", "output_mode": "content", "-i": true, "-n": true, "-A": 1, "-B": 1, "-C": 2, "multiline": false, "head_limit": 5, "offset": 0}`},
		{"Read", `{"file_path": "{{WORKDIR}}/a.txt", "offset": 1, "limit": 10}`},
		{"Edit", `{"file_path": "{{WORKDIR}}/a.txt", "old_string": "a", "new_string": "b", "replace_all": true}`},
		{"MultiEdit", `{"file_path": "{{WORKDIR}}/a.txt", "edits": [{"old_string": "a", "new_string": "b", "replace_all": true}]}`},
		{"WebFetch", `{"url": "{{LAB_A}}"}`},
		{"WebFetch", `{"url": "{{LAB_B}}/page?x=1&y=2", "extract": true}`},
		{"sleep", `{"seconds": 1}`},
		{"TodoWrite", `{"todos": [{"content": "a", "status": "pending"}]}`},
		{"Bash", `{"command": "printf hello"}`},
		{"Bash", `{"command": "cat {{WORKDIR}}/a.txt", "timeout_ms": 5000}`},
		{"Bash", `{"command": "head -n 5 {{WORKDIR}}/notes.txt", "run_in_background": false}`},
		{"Bash", `{"command": "head -c 100 {{WORKDIR}}/a/b.txt"}`},
		{"Bash", `{"command": "wc -l {{WORKDIR}}/a.txt"}`},
		{"Bash", `{"command": "wc -c {{WORKDIR}}/a.txt {{WORKDIR}}/b.txt"}`},
		{"Bash", `{"command": "true"}`},
		{"Bash", `{"command": "false"}`},
	}
	for _, c := range ok {
		if got := CheckToolCall(ToolPolicy{}, c.name, raw(c.input)); len(got) != 0 {
			t.Errorf("%s %s must pass, got %v", c.name, c.input, got)
		}
	}
	if got := CheckToolCall(ToolPolicy{LaneRole: "goals"}, "set_goals", raw(`{"goals": []}`)); len(got) != 0 {
		t.Errorf("set_goals in the goals lane: %v", got)
	}
	if got := CheckToolCall(ToolPolicy{ToolsAllowed: []string{"list_facts", "Read"}}, "Read", raw(`{"file_path": "{{WORKDIR}}/a"}`)); len(got) != 0 {
		t.Errorf("narrowed list containing the tool: %v", got)
	}
	// An absent input is an empty object.
	if got := CheckToolCall(ToolPolicy{}, "list_facts", nil); len(got) != 0 {
		t.Errorf("nil input: %v", got)
	}
}

func TestCheckToolCallRefuses(t *testing.T) {
	bad := []struct {
		pol   ToolPolicy
		name  string
		input string
		rule  string
	}{
		{ToolPolicy{Recorded: true}, "Bash", `{"command": "true"}`, RuleBashRecorded},
		{ToolPolicy{Recorded: true}, "Bash", `{"command": "printf hello"}`, RuleBashRecorded},
		{ToolPolicy{}, "Bash", `{"command": "true", "run_in_background": true}`, RuleBashBackground},
		{ToolPolicy{}, "Bash", `{"command": "cat /etc/passwd"}`, RuleBashToken},
		{ToolPolicy{}, "Read", `{"file_path": "/etc/passwd"}`, RuleFilePath},
		{ToolPolicy{}, "WebFetch", `{"url": "http://example.com/"}`, RuleWebFetchURL},
		{ToolPolicy{}, "sleep", `{"seconds": 2}`, RuleSleepDuration},
		{ToolPolicy{}, "set_goals", `{}`, RuleToolGoalsLane},
		{ToolPolicy{LaneRole: "worker"}, "set_constraints", `{}`, RuleToolGoalsLane},
		{ToolPolicy{ToolsAllowed: []string{"Read"}}, "list_facts", `{}`, RuleToolNotInFixtureList},
		{ToolPolicy{ToolsAllowed: []string{}}, "list_facts", `{}`, RuleToolNotInFixtureList},
		{ToolPolicy{Recorded: true}, "node_detail", `{"id": {"from_request": {"pointer": "/a"}}}`, RuleFromRequestRecorded},
		{ToolPolicy{}, "node_detail", `{"note": {"from_request": {"pointer": "/a"}}}`, RuleFromRequestNotID},
		{ToolPolicy{}, "Bash", `{"command": {"from_request": {"pointer": "/a"}}}`, RuleFromRequestNotID},
		{ToolPolicy{}, "list_facts", `[]`, RuleToolInputShape},
		{ToolPolicy{}, "list_facts", `"x"`, RuleToolInputShape},
		{ToolPolicy{}, "list_facts", `{`, RuleToolInputShape},
	}
	for _, c := range bad {
		if got := ruleSet(CheckToolCall(c.pol, c.name, raw(c.input))); !got[c.rule] {
			t.Errorf("%s %s: want %s, got %v", c.name, c.input, c.rule, got)
		}
	}
}

// A file tool takes the keys the SDK reads and no others; a key that differs from
// a checked key only in case is refused, because the SDK reads its input with a
// case-insensitive decoder and would take the unchecked spelling for the checked
// field.
func TestCheckToolCallFileToolKeys(t *testing.T) {
	bad := []struct{ name, input string }{
		{"Read", `{"file_path": "{{WORKDIR}}/a", "File_Path": "{{WORKDIR}}/b"}`},
		{"Read", `{"file_path": "{{WORKDIR}}/a", "FILE_PATH": "/etc/passwd"}`},
		{"Read", `{"file_path": "{{WORKDIR}}/a", "encoding": "x"}`},
		{"Write", `{"file_path": "{{WORKDIR}}/a", "content": "x", "mode": 511}`},
		{"Edit", `{"file_path": "{{WORKDIR}}/a", "old_string": "a", "new_string": "b", "regex": true}`},
		{"MultiEdit", `{"file_path": "{{WORKDIR}}/a", "edits": [{"old_string": "a", "new_string": "b", "path": "x"}]}`},
		{"MultiEdit", `{"file_path": "{{WORKDIR}}/a", "edits": [{"OLD_STRING": "a", "new_string": "b"}]}`},
		{"MultiEdit", `{"file_path": "{{WORKDIR}}/a", "edits": "x"}`},
		{"MultiEdit", `{"file_path": "{{WORKDIR}}/a", "edits": ["x"]}`},
		{"LS", `{"path": "{{WORKDIR}}", "Path": "/"}`},
		{"Glob", `{"pattern": "*.go", "PATTERN": "*", "path": "{{WORKDIR}}"}`},
		{"Glob", `{"pattern": "*.go", "path": "{{WORKDIR}}", "limit": 3}`},
		{"Grep", `{"pattern": "x", "PATH": "{{WORKDIR}}/a"}`},
		{"Grep", `{"pattern": "x", "path": "{{WORKDIR}}", "Glob": "/*"}`},
		{"Grep", `{"pattern": "x", "path": "{{WORKDIR}}", "-X": 1}`},
		{"sleep", `{"seconds": 1, "Seconds": 100}`},
		{"Bash", `{"command": "true", "Command": "cat a"}`},
		{"WebFetch", `{"url": "{{LAB_A}}", "URL": "http://x"}`},
		// U+017F and U+212A fold to s and k under the case-insensitive decoder.
		{"sleep", "{\"seconds\": 1, \"ſeconds\": 100}"},
		{"Read", "{\"file_path\": \"{{WORKDIR}}/a\", \"file_pathK\": 1}"},
	}
	for _, c := range bad {
		if got := ruleSet(CheckToolCall(ToolPolicy{}, c.name, raw(c.input))); !got[RuleToolInputField] {
			t.Errorf("%s %s: want %s, got %v", c.name, c.input, RuleToolInputField, got)
		}
	}
}

func TestCheckBashCommand(t *testing.T) {
	ok := []string{
		"true", "false", "printf hello", "printf a,b:c=d+e-f_g.h", "cat {{WORKDIR}}/a.txt", "cat {{WORKDIR}}/a {{WORKDIR}}/b",
		"cat {{WORKDIR}}/a/b/c.txt", "head -n 5 {{WORKDIR}}/a", "head -c 10 {{WORKDIR}}/a", "head -n 5 -c 3 {{WORKDIR}}/a",
		"head {{WORKDIR}}/a", "wc -c {{WORKDIR}}/a", "wc -l {{WORKDIR}}/a", "wc -c -l {{WORKDIR}}/a", "wc {{WORKDIR}}/a",
		"head -n 1000000 {{WORKDIR}}/x", "cat {{WORKDIR}}/...", "cat {{WORKDIR}}/.hidden", "cat {{WORKDIR}}/a..b", "true x y z",
	}
	for _, c := range ok {
		if got := CheckBashCommand(c); got != "" {
			t.Errorf("%q must pass, got %s", c, got)
		}
	}
	bad := map[string]string{
		"":                             RuleBashCommand,
		"wc --files0-from=/etc/passwd": RuleBashFiles0From,
		"wc --files0-from list":        RuleBashFiles0From,
		"cat a --files0-from":          RuleBashFiles0From,
		"cat  a":                       RuleBashWhitespace,
		" cat a":                       RuleBashWhitespace,
		"cat a ":                       RuleBashWhitespace,
		"cat\ta":                       RuleBashWhitespace,
		"cat a\nb":                     RuleBashWhitespace,
		"cat a\x00":                    RuleBashWhitespace,
		"cat\u00a0a":                   RuleBashToken,
		"cat /etc/passwd":              RuleBashToken,
		"cat \\/proc\\/self\\/environ": RuleBashToken,
		"cat ''/etc/passwd":            RuleBashToken,
		"cat ~":                        RuleBashToken,
		"cat *":                        RuleBashToken,
		"cat $(id)":                    RuleBashToken,
		"cat$IFS/etc/passwd":           RuleBashToken,
		"cat {{WORKDIR}}":              RuleBashToken,
		"cat {{WORKDIR}}/":             RuleBashToken,
		"cat {{WORKDIR}}x":             RuleBashToken,
		"cat {{LAB_A}}/x":              RuleBashToken,
		"cat {{WORKDIR}}/a%b":          RuleBashToken,
		"cat {{WORKDIR}}/a;b":          RuleBashToken,
		"cat {{WORKDIR}}/../x":         RuleBashDotDot,
		"cat {{WORKDIR}}/a/..":         RuleBashDotDot,
		"cat ..":                       RuleBashDotDot,
		"ls":                           RuleBashCommandNotListed,
		"echo hi":                      RuleBashCommandNotListed,
		"{{WORKDIR}}/a.sh":             RuleBashCommandNotListed,
		"Cat a":                        RuleBashCommandNotListed,
		"cat -n a":                     RuleBashOption,
		"cat -":                        RuleBashOption,
		"head -n":                      RuleBashOption,
		"head -n x a":                  RuleBashOption,
		"head -n 5x a":                 RuleBashOption,
		"head -n -5 a":                 RuleBashOption,
		"head -n 12345678 a":           RuleBashOption,
		"head -q a":                    RuleBashOption,
		"head -n5 a":                   RuleBashOption,
		"head --lines=5 a":             RuleBashOption,
		"wc -w a":                      RuleBashOption,
		"wc -lc a":                     RuleBashOption,
		"wc --bytes a":                 RuleBashOption,
		"printf -v x":                  RuleBashOption,
		"true --help":                  RuleBashOption,
		"false -x":                     RuleBashOption,
		"cat .env":                     RuleBashOperand,
		"cat a.txt":                    RuleBashOperand,
		"cat .":                        RuleBashOperand,
		"cat {{WORKDIR}}/a b":          RuleBashOperand,
		"head -n 5 a":                  RuleBashOperand,
		"head notes.txt":               RuleBashOperand,
		"wc -c a":                      RuleBashOperand,
		"wc -l {{WORKDIR}}/a b":        RuleBashOperand,
		"cat":                          RuleBashOperand,
		"head -n 5":                    RuleBashOperand,
		"wc -l":                        RuleBashOperand,
		"wc":                           RuleBashOperand,
	}
	for c, want := range bad {
		if got := CheckBashCommand(c); got != want {
			t.Errorf("%q: want %s, got %q", c, want, got)
		}
	}
}

// TestBashEveryByteOutsideTheTokenClassIsRefused is the property behind the
// positive rule: whatever single byte is put into an operand, only the listed
// ones pass.
func TestBashEveryByteOutsideTheTokenClassIsRefused(t *testing.T) {
	const allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._,:=+-"
	for c := 0; c < 256; c++ {
		if c == ' ' {
			continue // the separator: "cat a b" is two operands
		}
		b := string([]byte{byte(c)})
		inClass := c < 0x80 && strings.ContainsRune(allowed, rune(c))
		// A file operand is a {{WORKDIR}} path, whose class also holds the slash.
		inPathClass := inClass || c == '/'
		for _, tc := range []struct {
			cmd string
			ok  bool
		}{
			{"printf x" + b, inClass},
			{"cat {{WORKDIR}}/a" + b + "b", inPathClass},
			{"head -n 5 {{WORKDIR}}/" + b + "a", inPathClass},
			{"cat a" + b + "b", false}, // a bare operand never passes
		} {
			got := CheckBashCommand(tc.cmd)
			switch {
			case tc.ok && got != "":
				t.Errorf("%q: byte 0x%02x is in the class but was refused with %s", tc.cmd, c, got)
			case !tc.ok && got == "":
				t.Errorf("%q: byte 0x%02x is outside the class but was accepted", tc.cmd, c)
			}
		}
	}
	// A byte that begins an operand: '-' makes it an option, which is refused too.
	if got := CheckBashCommand("cat -a"); got == "" {
		t.Error("an operand that starts with - must be refused")
	}
}

func TestCheckBashCommandNeverEchoesTheCommand(t *testing.T) {
	for _, c := range []string{"cat /etc/passwd", "cat \\x", "wc --files0-from=SECRET", "SECRETCMD arg"} {
		if got := CheckBashCommand(c); strings.Contains(got, "SECRET") || strings.Contains(got, "passwd") {
			t.Errorf("rule name repeats the command: %q", got)
		}
	}
}
