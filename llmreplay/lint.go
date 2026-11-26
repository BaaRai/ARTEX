package llmreplay

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Rule names. A violation carries one of these and a position, never a value.
const (
	RuleUnmarshalable        = "fixture_unmarshalable"
	RuleControlChar          = "control_char"
	RulePlaceholderUnknown   = "placeholder_unknown"
	RulePlaceholderFollow    = "placeholder_follow"
	RuleHost                 = "host_not_reserved"
	RuleURLUserinfo          = "url_userinfo"
	RuleEmail                = "personal_email"
	RulePhone                = "personal_phone"
	RuleHomePath             = "personal_home_path"
	RuleSecretPrefix         = "secret_key_prefix"
	RuleSecretPEM            = "secret_pem"
	RuleSecretJWT            = "secret_jwt"
	RuleSecretBearer         = "secret_bearer"
	RuleSecretLongRun        = "secret_long_run"
	RuleStampIncomplete      = "stamp_incomplete"
	RuleStampOnSynthetic     = "stamp_on_synthetic"
	RuleStampLaneUnknown     = "stamp_lane_unknown"
	RuleUsageModeProvenance  = "usage_mode_provenance"
	RuleRecordedThinkingText = "recorded_thinking_text"
	RuleToolRefused          = "tool_refused"
	RuleToolMCP              = "tool_mcp"
	RuleToolNotListed        = "tool_not_listed"
	RuleToolNotInFixtureList = "tool_not_in_fixture_list"
	RuleToolServerOnly       = "tool_server_only"
	RuleToolGoalsLane        = "tool_goals_lane"
	RuleToolInputShape       = "tool_input_shape"
	RuleToolInputField       = "tool_input_field"
	RuleBashRecorded         = "bash_recorded"
	RuleBashBackground       = "bash_background"
	RuleBashCommand          = "bash_command"
	RuleBashCommandNotListed = "bash_command_not_listed"
	RuleBashFiles0From       = "bash_files0_from"
	RuleBashWhitespace       = "bash_whitespace"
	RuleBashToken            = "bash_token"
	RuleBashDotDot           = "bash_dotdot"
	RuleBashOption           = "bash_option"
	RuleBashOperand          = "bash_operand"
	RuleFilePath             = "file_path"
	RuleFilePathDotDot       = "file_path_dotdot"
	RuleFilePattern          = "file_pattern"
	RuleWebFetchURL          = "webfetch_url"
	RuleSleepDuration        = "sleep_duration"
	RuleFromRequestNotID     = "from_request_not_id_field"
	RuleFromRequestRecorded  = "from_request_recorded"
	RuleContainsDate         = "contains_date"
	RuleContainsHexRun       = "contains_hex_run"
	RuleContainsUUID         = "contains_uuid"
	RuleContainsPath         = "contains_path"
	RuleContainsPort         = "contains_port"
)

var allRules = []string{
	RuleUnmarshalable, RuleControlChar, RulePlaceholderUnknown, RulePlaceholderFollow, RuleHost, RuleURLUserinfo,
	RuleEmail, RulePhone, RuleHomePath, RuleSecretPrefix, RuleSecretPEM, RuleSecretJWT, RuleSecretBearer,
	RuleSecretLongRun, RuleStampIncomplete, RuleStampOnSynthetic, RuleStampLaneUnknown, RuleUsageModeProvenance,
	RuleRecordedThinkingText, RuleToolRefused, RuleToolMCP, RuleToolNotListed, RuleToolNotInFixtureList,
	RuleToolServerOnly, RuleToolGoalsLane, RuleToolInputShape, RuleToolInputField, RuleBashRecorded,
	RuleBashBackground, RuleBashCommand, RuleBashCommandNotListed, RuleBashFiles0From, RuleBashWhitespace,
	RuleBashToken, RuleBashDotDot, RuleBashOption, RuleBashOperand, RuleFilePath, RuleFilePathDotDot,
	RuleFilePattern, RuleWebFetchURL, RuleSleepDuration, RuleFromRequestNotID, RuleFromRequestRecorded,
	RuleContainsDate, RuleContainsHexRun, RuleContainsUUID, RuleContainsPath, RuleContainsPort,
}

// Rules lists every rule name, sorted.
func Rules() []string {
	out := append([]string(nil), allRules...)
	sort.Strings(out)
	return out
}

// Violation is one safety finding: the rule and where it was found. Path is a
// JSON path into the fixture; neither field holds a value from the fixture.
type Violation struct {
	Rule string
	Path string
}

func (v Violation) Error() string {
	p := v.Path
	if p == "" {
		p = "fixture"
	}
	return "llmreplay lint: rule " + v.Rule + " at " + p
}

// LintError is the error form of a list of violations.
type LintError struct {
	Violations []Violation
}

const maxListedViolations = 8

func (e *LintError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "llmreplay lint: %d violation(s)", len(e.Violations))
	for i, v := range e.Violations {
		if i == maxListedViolations {
			fmt.Fprintf(&b, "; and %d more", len(e.Violations)-i)
			break
		}
		p := v.Path
		if p == "" {
			p = "fixture"
		}
		b.WriteString("; rule " + v.Rule + " at " + p)
	}
	return b.String()
}

// LintFile loads a fixture file and lints it. It returns the loader's error or
// a *LintError.
func LintFile(path string) error {
	f, err := LoadFile(path)
	if err != nil {
		return err
	}
	if vs := Lint(f); len(vs) > 0 {
		return &LintError{Violations: vs}
	}
	return nil
}

// ---- tool lists (data only; the comparison with the tools an agent really
// offers is made by the harness, not here)

var allowedTools = []string{
	// graph tools
	"graph_overview", "list_findings", "list_facts", "node_detail", "expand_digest", "get_worker_output",
	"get_worker_trace", "search_all_worker_traces", "list_goals", "add_intent", "prove_goal", "goal_met",
	"report_finding", "record_fact", "list_assets", "list_companies", "list_untested_assets", "list_task_credentials",
	"insert_assets",
	// goals lane only
	"set_goals", "set_constraints",
	// file tools, WORKDIR paths only
	"Read", "Write", "Edit", "LS", "MultiEdit", "Glob", "Grep",
	// lab URLs only
	"WebFetch",
	// positive token rule
	"Bash",
	"TodoWrite", "sleep",
}

// serverOnlyTools act on other runs; a hand-written fixture may script them
// when it lists them in its own tools_allowed, a recorded one never.
var serverOnlyTools = []string{"kill_work", "steer_work", "add_hint", "add_task_scope", "add_company_scope"}

var refusedTools = []string{
	// leaves the host by itself
	"web_search",
	// writes a credential
	"save_task_credential",
	// background tasks: with the background option of Bash refused there is nothing to act on
	"TaskOutput", "TaskStop", "TaskList", "Monitor",
	// platform tools
	"mcp_status", "ask_operator", "create_skill", "update_skill_file", "create_custom_tool", "update_custom_tool",
	"create_mcp", "update_mcp", "delete_assets_by_host",
	// cross-task tools
	"list_tasks", "list_llm_profiles", "spawn_task", "pause_task", "get_task_graph", "list_task_findings",
	"add_task_hint", "get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
	"get_task_node_detail", "update_finding_report", "get_finding_traffic", "bind_finding_traffic",
	// the logic behind list_task_worker_traces under its name in code; no agent is offered it
	"list_worker_traces",
	// finding retest tools
	"get_finding_retest_context", "record_finding_retest_result",
	// traffic tools
	"traffic_search", "traffic_get", "traffic_blob",
	"AskUserQuestion",
}

func sortedCopy(l []string) []string {
	out := append([]string(nil), l...)
	sort.Strings(out)
	return out
}

// AllowedTools returns the tool names a fixture may script, sorted.
func AllowedTools() []string { return sortedCopy(allowedTools) }

// ServerOnlyTools returns the tool names a hand-written fixture may script
// only when it lists them in its own tools_allowed, sorted.
func ServerOnlyTools() []string { return sortedCopy(serverOnlyTools) }

// RefusedTools returns the tool names that are refused always, sorted. Any
// other name, any mcp__ name and any custom tool is refused as well.
func RefusedTools() []string { return sortedCopy(refusedTools) }

func toSet(l []string) map[string]bool {
	m := make(map[string]bool, len(l))
	for _, s := range l {
		m[s] = true
	}
	return m
}

var (
	allowedSet    = toSet(allowedTools)
	serverOnlySet = toSet(serverOnlyTools)
	refusedSet    = toSet(refusedTools)
)

// idFields are the id-typed top-level fields of graph tools, the only places
// a from_request directive may fill.
var idFields = map[string]map[string]bool{
	"node_detail":       {"id": true},
	"expand_digest":     {"id": true},
	"get_worker_output": {"intent_id": true},
	"get_worker_trace":  {"intent_id": true},
	"kill_work":         {"intent_id": true},
	"steer_work":        {"intent_id": true},
	"prove_goal":        {"goal_id": true, "evidence_id": true},
	"report_finding":    {"intent_id": true, "evidence_hint_id": true},
	"record_fact":       {"intent_id": true},
}

// ---- tool call rules

// ToolPolicy says in which setting a tool call is checked.
type ToolPolicy struct {
	// Recorded is true for model output and recorded fixtures: Bash,
	// server-only tools and from_request are refused.
	Recorded bool
	// ToolsAllowed is the fixture's own list. Nil means no narrowing; an empty
	// list allows no tool.
	ToolsAllowed []string
	// LaneRole is the session_role of the lane the call belongs to.
	LaneRole string
}

// CheckToolCall returns the rules a tool call breaks (sorted, no duplicates).
// It is the check the recorder runs on every model answer before ARTEX sees it.
func CheckToolCall(p ToolPolicy, name string, input json.RawMessage) []string {
	set := map[string]bool{}
	for _, v := range toolCallViolations(p, name, input) {
		set[v.Rule] = true
	}
	return sortedRules(set)
}

func sortedRules(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// toolNameRule classifies a tool name; "" means this fixture may script it.
func toolNameRule(p ToolPolicy, name string) string {
	switch {
	case refusedSet[name]:
		return RuleToolRefused
	case strings.HasPrefix(name, "mcp__"):
		return RuleToolMCP
	case allowedSet[name]:
		return ""
	case serverOnlySet[name]:
		if p.Recorded || !contains(p.ToolsAllowed, name) {
			return RuleToolServerOnly
		}
		return ""
	}
	return RuleToolNotListed
}

var (
	labURLRe      = regexp.MustCompile(`^\{\{LAB_[A-Z]\}\}(?:/[A-Za-z0-9._~%+,:=/-]*)?(?:\?[A-Za-z0-9._~%+,:=&/-]*)?$`)
	workdirPathRe = regexp.MustCompile(`^\{\{WORKDIR\}\}(?:/[A-Za-z0-9._,:=+/-]*)?$`)
	globPatternRe = regexp.MustCompile(`^[A-Za-z0-9._*?,:=+/{}\[\]-]{1,256}$`)
)

func hasDotDotSegment(s string) bool {
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func isFromRequest(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	_, ok = m["from_request"]
	return ok
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// toolCallViolations returns violations with paths relative to the tool call
// ("name", "input", "input.command", ...).
func toolCallViolations(p ToolPolicy, name string, input json.RawMessage) []Violation {
	var out []Violation
	add := func(rule, rel string) { out = append(out, Violation{Rule: rule, Path: rel}) }

	if r := toolNameRule(p, name); r != "" {
		add(r, "name")
		return out
	}
	if p.ToolsAllowed != nil && !contains(p.ToolsAllowed, name) {
		add(RuleToolNotInFixtureList, "name")
	}
	if (name == "set_goals" || name == "set_constraints") && p.LaneRole != "goals" {
		add(RuleToolGoalsLane, "name")
	}
	if name == "Bash" && p.Recorded {
		add(RuleBashRecorded, "name")
		return out
	}

	in := bytes.TrimSpace(input)
	if len(in) == 0 {
		in = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(in))
	dec.UseNumber()
	var x any
	if err := dec.Decode(&x); err != nil {
		add(RuleToolInputShape, "input")
		return out
	}
	if _, err := dec.Token(); err != io.EOF {
		add(RuleToolInputShape, "input")
		return out
	}
	obj, ok := x.(map[string]any)
	if !ok {
		add(RuleToolInputShape, "input")
		return out
	}

	// from_request may fill an id-typed top-level field of a graph tool, in a
	// hand-written fixture, and nowhere else.
	var walk func(x any, rel, direct string)
	walk = func(x any, rel, direct string) {
		switch t := x.(type) {
		case map[string]any:
			if _, ok := t["from_request"]; ok {
				switch {
				case p.Recorded:
					add(RuleFromRequestRecorded, rel)
				case direct == "" || !idFields[name][direct]:
					add(RuleFromRequestNotID, rel)
				}
				return
			}
			for _, k := range sortedKeys(t) {
				walk(t[k], keyPath(rel, k), "")
			}
		case []any:
			for i, e := range t {
				walk(e, indexPath(rel, i), "")
			}
		}
	}
	for _, k := range sortedKeys(obj) {
		walk(obj[k], keyPath("input", k), k)
	}

	field := func(k string) string { return keyPath("input", k) }
	for _, k := range sortedKeys(obj) {
		if foldedKey(name, k) {
			add(RuleToolInputField, field(k))
		}
	}
	if keys, ok := inputKeys[name]; ok {
		for _, k := range sortedKeys(obj) {
			if !keys[k] {
				add(RuleToolInputField, field(k))
			}
		}
	}
	switch name {
	case "Bash":
		for _, k := range sortedKeys(obj) {
			if k != "command" && k != "timeout_ms" && k != "run_in_background" {
				add(RuleToolInputField, field(k))
			}
		}
		if v, ok := obj["run_in_background"]; ok {
			if b, isBool := v.(bool); !isBool || b {
				add(RuleBashBackground, field("run_in_background"))
			}
		}
		if v, ok := obj["timeout_ms"]; ok {
			n, isNum := v.(json.Number)
			i, err := n.Int64()
			if !isNum || err != nil || i < 1 || i > 600000 {
				add(RuleToolInputField, field("timeout_ms"))
			}
		}
		switch cmd := obj["command"].(type) {
		case string:
			if r := CheckBashCommand(cmd); r != "" {
				add(r, field("command"))
			}
		default:
			if !isFromRequest(cmd) {
				add(RuleBashCommand, field("command"))
			}
		}
	case "WebFetch":
		for _, k := range sortedKeys(obj) {
			if k != "url" && k != "extract" {
				add(RuleToolInputField, field(k))
			}
		}
		if v, ok := obj["extract"]; ok {
			if _, isBool := v.(bool); !isBool {
				add(RuleToolInputField, field("extract"))
			}
		}
		if u, ok := obj["url"].(string); !ok || !labURLRe.MatchString(u) {
			if !isFromRequest(obj["url"]) {
				add(RuleWebFetchURL, field("url"))
			}
		}
	case "Read", "Write", "Edit":
		workdirPath(obj, "file_path", true, add, field)
	case "MultiEdit":
		workdirPath(obj, "file_path", true, add, field)
		multiEditItems(obj, add, field)
	case "LS":
		workdirPath(obj, "path", true, add, field)
	case "Glob":
		workdirPath(obj, "path", true, add, field)
		globPattern(obj, "pattern", true, add, field)
	case "Grep":
		workdirPath(obj, "path", true, add, field)
		globPattern(obj, "glob", false, add, field)
	case "sleep":
		// The SDK sleeps at least one second, so one second is the closest
		// the integer field comes to the limit of 100 ms.
		if v, ok := obj["seconds"]; ok {
			n, isNum := v.(json.Number)
			i, err := n.Int64()
			if !isNum || err != nil || i < 0 || i > 1 {
				add(RuleSleepDuration, field("seconds"))
			}
		}
	}
	return out
}

// inputKeys are the keys the SDK reads for each file tool; any other key is refused. The
// SDK decodes a tool input with a case-insensitive decoder, so a key that only differs in
// case from a key the linter checks would reach the tool as that key.
var inputKeys = map[string]map[string]bool{
	"Read":      toSet([]string{"file_path", "offset", "limit"}),
	"Write":     toSet([]string{"file_path", "content"}),
	"Edit":      toSet([]string{"file_path", "old_string", "new_string", "replace_all"}),
	"MultiEdit": toSet([]string{"file_path", "edits"}),
	"LS":        toSet([]string{"path"}),
	"Glob":      toSet([]string{"pattern", "path"}),
	"Grep": toSet([]string{"pattern", "path", "glob", "type", "output_mode", "-i", "-n", "-A", "-B", "-C",
		"multiline", "head_limit", "offset"}),
}

var multiEditItemKeys = toSet([]string{"old_string", "new_string", "replace_all"})

// checkedKeys are the keys the linter reads of a tool that has no key list above and is not
// Bash or WebFetch, whose own key checks refuse every other spelling.
var checkedKeys = map[string][]string{
	"sleep": {"seconds"},
}

// foldedKey reports whether k is a spelling of a checked key that is not the key itself:
// equal under case folding, as the SDK decoder reads it, but not identical.
func foldedKey(tool, k string) bool {
	for _, c := range checkedKeys[tool] {
		if k != c && strings.EqualFold(k, c) {
			return true
		}
	}
	return false
}

// multiEditItems checks the edits of a MultiEdit call: a list of objects with the keys of one edit.
func multiEditItems(obj map[string]any, add func(rule, rel string), field func(string) string) {
	v, present := obj["edits"]
	if !present || isFromRequest(v) {
		return
	}
	list, ok := v.([]any)
	if !ok {
		add(RuleToolInputField, field("edits"))
		return
	}
	for i, e := range list {
		if isFromRequest(e) {
			continue
		}
		item, ok := e.(map[string]any)
		if !ok {
			add(RuleToolInputField, indexPath(field("edits"), i))
			continue
		}
		for _, k := range sortedKeys(item) {
			if !multiEditItemKeys[k] {
				add(RuleToolInputField, keyPath(indexPath(field("edits"), i), k))
			}
		}
	}
}

// workdirPath checks a path field: it starts with {{WORKDIR}} and has no ..
// segment.
func workdirPath(obj map[string]any, key string, required bool, add func(rule, rel string), field func(string) string) {
	v, present := obj[key]
	if !present {
		if required {
			add(RuleFilePath, field(key))
		}
		return
	}
	if isFromRequest(v) {
		return
	}
	s, ok := v.(string)
	if !ok || !workdirPathRe.MatchString(s) {
		add(RuleFilePath, field(key))
		return
	}
	if hasDotDotSegment(s) {
		add(RuleFilePathDotDot, field(key))
	}
}

// globPattern checks a Glob pattern or Grep glob: relative, no .. segment, no
// placeholder.
func globPattern(obj map[string]any, key string, required bool, add func(rule, rel string), field func(string) string) {
	v, present := obj[key]
	if !present {
		if required {
			add(RuleFilePattern, field(key))
		}
		return
	}
	if isFromRequest(v) {
		return
	}
	s, ok := v.(string)
	if !ok || !globPatternRe.MatchString(s) || strings.HasPrefix(s, "/") || strings.Contains(s, "{{") || hasDotDotSegment(s) {
		add(RuleFilePattern, field(key))
	}
}

// ---- Bash

var (
	bareTokenRe    = regexp.MustCompile(`^[A-Za-z0-9._,:=+-]+$`)
	workdirTokenRe = regexp.MustCompile(`^\{\{WORKDIR\}\}/[A-Za-z0-9._,:=+/-]+$`)
	countRe        = regexp.MustCompile(`^[0-9]{1,7}$`)
)

const workdirTokenPrefix = "{{WORKDIR}}/"

// CheckBashCommand applies the positive shell rule to the raw command string
// and returns the rule it breaks, or "". The string is split on single
// spaces; every token is a plain word or a {{WORKDIR}} path, the first token
// is one of printf, head, cat, true, false, wc, and only head -n N, head -c N,
// wc -c and wc -l are options. A file operand of cat, head and wc is a {{WORKDIR}}
// path, never a bare word. Nothing here is a deny-list of characters.
func CheckBashCommand(cmd string) string {
	if cmd == "" {
		return RuleBashCommand
	}
	if strings.Contains(cmd, "--files0-from") {
		return RuleBashFiles0From
	}
	for i := 0; i < len(cmd); i++ {
		if c := cmd[i]; c != ' ' && (c < 0x20 || c == 0x7f) {
			return RuleBashWhitespace
		}
	}
	toks := strings.Split(cmd, " ")
	for _, t := range toks {
		if t == "" { // leading, trailing or double space
			return RuleBashWhitespace
		}
	}
	for _, t := range toks {
		switch {
		case bareTokenRe.MatchString(t):
			if t == ".." {
				return RuleBashDotDot
			}
		case workdirTokenRe.MatchString(t):
			if hasDotDotSegment(t[len(workdirTokenPrefix):]) {
				return RuleBashDotDot
			}
		default:
			return RuleBashToken
		}
	}
	args := toks[1:]
	switch toks[0] {
	case "printf", "true", "false":
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				return RuleBashOption
			}
		}
	case "cat":
		return operands(args, nil)
	case "wc":
		return operands(args, map[string]bool{"-c": true, "-l": true})
	case "head":
		n := 0
		for i := 0; i < len(args); i++ {
			switch a := args[i]; {
			case a == "-n" || a == "-c":
				if i+1 >= len(args) || !countRe.MatchString(args[i+1]) {
					return RuleBashOption
				}
				i++
			case strings.HasPrefix(a, "-"):
				return RuleBashOption
			default:
				if !workdirTokenRe.MatchString(a) {
					return RuleBashOperand
				}
				n++
			}
		}
		if n == 0 {
			return RuleBashOperand
		}
	default:
		return RuleBashCommandNotListed
	}
	return ""
}

// operands checks the arguments of a command whose only options are the given
// flags and which needs at least one file operand (so it never reads stdin).
func operands(args []string, flags map[string]bool) string {
	n := 0
	for _, a := range args {
		switch {
		case flags[a]:
		case strings.HasPrefix(a, "-"):
			return RuleBashOption
		default:
			if !workdirTokenRe.MatchString(a) {
				return RuleBashOperand
			}
			n++
		}
	}
	if n == 0 {
		return RuleBashOperand
	}
	return ""
}

// ---- string rules

func isForbiddenRune(r rune) bool {
	switch {
	case r == '\n' || r == '\t' || r == '\r':
		return false
	case r == ' ' || r == ' ':
		return true
	}
	return unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r)
}

var (
	placeholderAnyRe   = regexp.MustCompile(`\{\{[^{}]*\}\}`)
	placeholderValidRe = regexp.MustCompile(`^\{\{(?:WORKDIR|LAB_[A-Z])\}\}$`)
	// What may follow a placeholder: a path, a query, the end of a word or a
	// sentence. Anything else (@host, .domain, :port, more name) would change
	// what the expanded text points at.
	placeholderFollowRe = regexp.MustCompile("^(?:$|[/?#\\s\"'),;<>\\]}]|\\.(?:$|\\s))")

	urlRe       = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://([^\s/?#"'<>\\]*)`)
	ipv4Re      = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`)
	ipv6Re      = regexp.MustCompile(`(?i)[0-9a-f:]*:[0-9a-f:]*:[0-9a-f:.]*`)
	bareHostRe  = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_.@-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?:[^a-z0-9_-]|$)`)
	emailRe     = regexp.MustCompile(`[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)`)
	phoneIntlRe = regexp.MustCompile(`\+[0-9][0-9 ()-]{7,}[0-9]`)
	phoneNatRe  = regexp.MustCompile(`(?:\([0-9]{3}\)\s?|\b[0-9]{3}[-. ])[0-9]{3}[-. ][0-9]{3,4}\b`)
	homePathRe  = regexp.MustCompile(`(?:^|[^A-Za-z0-9_\x00])(?:/(?:home|Users)/[^/\s]+|/proc/(?:self|thread-self|[0-9]+)/(?:root|cwd|exe|environ|fd|mem|maps|task)\b)`)

	keyPrefixRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{8,}|AKIA[A-Z0-9]{12,}|gh[opusr]_[A-Za-z0-9]{20,}|xox[A-Za-z]?[-_][A-Za-z0-9-]{6,}|AIza[A-Za-z0-9_-]{20,})`)
	jwtRe       = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}`)
	bearerRe    = regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{8,})`)
	hexRunRe    = regexp.MustCompile(`[0-9A-Fa-f]{32,}`)
	b64RunRe    = regexp.MustCompile(`[A-Za-z0-9+/]{32,}`)
	urlSafeRe   = regexp.MustCompile(`[A-Za-z0-9_-]{32,}`)
)

// fileExtensions are last labels that name a file, not a host: "notes.txt" is
// not a host name. An extension that is also a country code (sh, py, md) is
// listed because source and note files with those names are common; a real
// host in such a domain written bare in a fixture is the accepted gap.
var fileExtensions = toSet(strings.Fields(`txt json md go log yaml yml xml csv conf cfg ini tmp out html htm css js ts tsx jsx
	c h bin dat pdf png jpg jpeg gif svg lock toml env sql sh py`))

var documentationPrefixes = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func addrAllowed(a netip.Addr) bool {
	a = a.Unmap()
	if a.IsLoopback() {
		return true
	}
	for _, p := range documentationPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// hostAllowed reports whether a host name or address is reserved: localhost,
// loopback and documentation addresses, and names under .test, .example,
// .invalid, .localhost and example.com/.net/.org.
func hostAllowed(h string) bool {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if h == "" {
		return false
	}
	if a, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return addrAllowed(a)
	}
	if h == "localhost" {
		return true
	}
	for _, s := range []string{"test", "example", "invalid", "localhost", "example.com", "example.net", "example.org"} {
		if h == s || strings.HasSuffix(h, "."+s) {
			return true
		}
	}
	return false
}

// urlHost extracts the host of an authority ("user@host:port", "[::1]:80").
func urlHost(auth string) string {
	if i := strings.LastIndex(auth, "@"); i >= 0 {
		auth = auth[i+1:]
	}
	if strings.HasPrefix(auth, "[") {
		if i := strings.Index(auth, "]"); i > 0 {
			return auth[1:i]
		}
		return auth
	}
	if i := strings.LastIndex(auth, ":"); i >= 0 {
		if _, err := strconv.Atoi(auth[i+1:]); err == nil || auth[i+1:] == "" {
			return auth[:i]
		}
	}
	return auth
}

// mixedCase reports whether s has an upper-case letter, a lower-case letter
// and a digit, as a random token has and a path or an identifier seldom does.
func mixedCase(s string) bool {
	var up, low, dig bool
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= 'A' && c <= 'Z':
			up = true
		case c >= 'a' && c <= 'z':
			low = true
		case c >= '0' && c <= '9':
			dig = true
		}
	}
	return up && low && dig
}

// stringRules returns the rules one string breaks. exemptHex is true for the
// stamp fields that hold a digest or a commit; the loader has already checked
// their shape. Rule names only: nothing of s is returned.
func stringRules(s string, exemptHex bool) []string {
	if s == "" {
		return nil
	}
	set := map[string]bool{}
	for _, r := range s {
		if isForbiddenRune(r) {
			set[RuleControlChar] = true
			break
		}
	}

	// Placeholders are checked and then removed (replaced by a NUL, which no
	// pattern below matches), so what is left is what the linter judges.
	clean := s
	if strings.Contains(s, "{{") {
		var b strings.Builder
		last := 0
		for _, m := range placeholderAnyRe.FindAllStringIndex(s, -1) {
			b.WriteString(s[last:m[0]])
			b.WriteByte(0)
			last = m[1]
			if !placeholderValidRe.MatchString(s[m[0]:m[1]]) {
				set[RulePlaceholderUnknown] = true
			} else if !placeholderFollowRe.MatchString(s[m[1]:]) {
				set[RulePlaceholderFollow] = true
			}
		}
		b.WriteString(s[last:])
		clean = b.String()
	}

	for _, m := range urlRe.FindAllStringSubmatch(clean, -1) {
		if strings.Contains(m[1], "@") {
			set[RuleURLUserinfo] = true
		}
		if h := urlHost(m[1]); h != "" && !hostAllowed(h) {
			set[RuleHost] = true
		}
	}
	for _, m := range ipv4Re.FindAllString(clean, -1) {
		if a, err := netip.ParseAddr(m); err == nil && !addrAllowed(a) {
			set[RuleHost] = true
		}
	}
	for _, m := range ipv6Re.FindAllString(clean, -1) {
		if a, err := netip.ParseAddr(m); err == nil && !addrAllowed(a) {
			set[RuleHost] = true
		}
	}
	for _, m := range bareHostRe.FindAllStringSubmatch(clean, -1) {
		h := strings.ToLower(m[1])
		if fileExtensions[h[strings.LastIndex(h, ".")+1:]] {
			continue
		}
		if !hostAllowed(h) {
			set[RuleHost] = true
		}
	}
	for _, m := range emailRe.FindAllStringSubmatch(clean, -1) {
		if !hostAllowed(m[1]) {
			set[RuleEmail] = true
		}
	}
	if homePathRe.MatchString(clean) {
		set[RuleHomePath] = true
	}
	// Dotted quads would look like telephone numbers.
	noIP := ipv4Re.ReplaceAllString(clean, "\x00")
	if phoneIntlRe.MatchString(noIP) || phoneNatRe.MatchString(noIP) {
		set[RulePhone] = true
	}

	if keyPrefixRe.MatchString(clean) {
		set[RuleSecretPrefix] = true
	}
	if strings.Contains(clean, "-----BEGIN ") {
		set[RuleSecretPEM] = true
	}
	if jwtRe.MatchString(clean) {
		set[RuleSecretJWT] = true
	}
	for _, m := range bearerRe.FindAllStringSubmatch(clean, -1) {
		if len(m[1]) >= 20 || strings.ContainsAny(m[1], "0123456789") {
			set[RuleSecretBearer] = true
		}
	}
	if !exemptHex {
		if hexRunRe.MatchString(clean) {
			set[RuleSecretLongRun] = true
		}
		for _, m := range b64RunRe.FindAllString(clean, -1) {
			// A run with a slash and no mix of cases and digits is a path.
			if !strings.Contains(m, "/") || mixedCase(m) {
				set[RuleSecretLongRun] = true
			}
		}
		for _, m := range urlSafeRe.FindAllString(clean, -1) {
			if mixedCase(m) {
				set[RuleSecretLongRun] = true
			}
		}
	}
	return sortedRules(set)
}

// ---- contains

var (
	dateISORe   = regexp.MustCompile(`\b[0-9]{4}-[0-9]{2}-[0-9]{2}\b`)
	dateSlashRe = regexp.MustCompile(`\b[0-9]{1,2}[/.][0-9]{1,2}[/.][0-9]{2,4}\b`)
	timeRe      = regexp.MustCompile(`\b[0-9]{1,2}:[0-9]{2}(?::[0-9]{2})?\b`)
	hexRun16Re  = regexp.MustCompile(`[0-9A-Fa-f]{16,}`)
	uuidRe      = regexp.MustCompile(`[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}`)
	absPathRe   = regexp.MustCompile(`(?:^|[^A-Za-z0-9._~)\]}-])/[A-Za-z0-9._-]+`)
	winPathRe   = regexp.MustCompile(`[A-Za-z]:[\\/]`)
	portColonRe = regexp.MustCompile(`:[0-9]{2,5}\b`)
	portBareRe  = regexp.MustCompile(`\b[1-9][0-9]{3,4}\b`)
)

// containsRules returns the rules a match.contains literal breaks. The value
// is looked for in what the model is sent, so it must be a literal the harness
// chose and not one that changes between runs.
func containsRules(s string) []string {
	set := map[string]bool{}
	if dateISORe.MatchString(s) || dateSlashRe.MatchString(s) || timeRe.MatchString(s) {
		set[RuleContainsDate] = true
	}
	if hexRun16Re.MatchString(s) {
		set[RuleContainsHexRun] = true
	}
	if uuidRe.MatchString(s) {
		set[RuleContainsUUID] = true
	}
	if absPathRe.MatchString(s) || winPathRe.MatchString(s) {
		set[RuleContainsPath] = true
	}
	if portColonRe.MatchString(s) {
		set[RuleContainsPort] = true
	}
	for _, m := range portBareRe.FindAllString(s, -1) {
		if n, err := strconv.Atoi(m); err == nil && n <= 65535 {
			set[RuleContainsPort] = true
		}
	}
	return sortedRules(set)
}

// ---- Lint

type linter struct {
	seen map[Violation]bool
	out  []Violation
}

func (l *linter) add(rule, path string) {
	v := Violation{Rule: rule, Path: path}
	if !l.seen[v] {
		l.seen[v] = true
		l.out = append(l.out, v)
	}
}

// Lint checks a loaded fixture against the safety rules and returns every
// violation, sorted by path and rule. An empty result means the fixture is
// admitted. No violation holds a value from the fixture.
func Lint(f *Fixture) []Violation {
	l := &linter{seen: map[Violation]bool{}}
	data, err := json.Marshal(f)
	if err != nil {
		l.add(RuleUnmarshalable, "")
		return l.out
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var tree any
	if err := dec.Decode(&tree); err != nil {
		l.add(RuleUnmarshalable, "")
		return l.out
	}
	l.walkStrings(tree, "", "", false)
	l.provenance(f)
	l.lanes(f)
	sort.Slice(l.out, func(i, j int) bool {
		if l.out[i].Path != l.out[j].Path {
			return l.out[i].Path < l.out[j].Path
		}
		return l.out[i].Rule < l.out[j].Rule
	})
	return l.out
}

// digestShape lists the stamp fields that hold a hex digest or a commit. The
// long-run rule exempts them when the value has exactly the shape of one.
var digestShape = map[string]*regexp.Regexp{
	"model_digest":       modelDigRe,
	"source_commit":      commitRe,
	"system_digest":      digestRe,
	"tool_schema_digest": digestRe,
}

// walkStrings applies the string rules to every string value and every key.
func (l *linter) walkStrings(x any, path, key string, inStamp bool) {
	switch t := x.(type) {
	case string:
		if path == "schema" && t == SchemaV1 {
			return // the schema name is not a host name
		}
		exempt := false
		if re := digestShape[key]; inStamp && re != nil && re.MatchString(t) {
			exempt = true
		}
		for _, r := range stringRules(t, exempt) {
			l.add(r, path)
		}
	case []any:
		for i, e := range t {
			l.walkStrings(e, indexPath(path, i), "", inStamp)
		}
	case map[string]any:
		for _, k := range sortedKeys(t) {
			kp := keyPath(path, k)
			for _, r := range stringRules(k, false) {
				l.add(r, kp)
			}
			l.walkStrings(t[k], kp, k, inStamp || (path == "provenance" && k == "stamp"))
		}
	}
}

func (l *linter) provenance(f *Fixture) {
	rec := f.Provenance.Kind == provenanceRecorded
	s := f.Provenance.Stamp
	switch {
	case !rec && s != nil:
		l.add(RuleStampOnSynthetic, "provenance.stamp")
	case rec && s == nil:
		l.add(RuleStampIncomplete, "provenance.stamp")
	case rec:
		const p = "provenance.stamp"
		for _, c := range []struct {
			name string
			ok   bool
		}{
			{"model_id", s.ModelID != ""}, {"model_reported", s.ModelReported != ""}, {"model_digest", s.ModelDigest != ""},
			{"sdk_version", s.SDKVersion != ""}, {"source_commit", s.SourceCommit != ""}, {"flags", len(s.Flags) > 0},
			{"dialect", s.Dialect != ""}, {"stream", s.Stream != nil}, {"date", s.Date != ""},
			{"recorder_version", s.RecorderVersion != ""},
		} {
			if !c.ok {
				l.add(RuleStampIncomplete, p+"."+c.name)
			}
		}
		names := map[string]bool{}
		for _, ln := range f.Lanes {
			names[ln.Name] = true
			d, ok := s.Lanes[ln.Name]
			if !ok || d.System == "" || d.ToolSchema == "" {
				l.add(RuleStampIncomplete, keyPath(p+".lanes", ln.Name))
			}
		}
		for name := range s.Lanes {
			if !names[name] {
				l.add(RuleStampLaneUnknown, keyPath(p+".lanes", name))
			}
		}
	}
	if (!rec && f.Usage.Mode == "recorded") || (rec && f.Usage.Mode == "scripted") {
		l.add(RuleUsageModeProvenance, "usage.mode")
	}
}

func (l *linter) lanes(f *Fixture) {
	rec := f.Provenance.Kind == provenanceRecorded
	for i, n := range f.ToolsAllowed {
		p := ToolPolicy{Recorded: rec, ToolsAllowed: f.ToolsAllowed}
		if r := toolNameRule(p, n); r != "" {
			l.add(r, indexPath("tools_allowed", i))
		}
	}
	for i, lane := range f.Lanes {
		lp := indexPath("lanes", i)
		for _, r := range containsRules(lane.Match.Contains) {
			l.add(r, lp+".match.contains")
		}
		pol := ToolPolicy{Recorded: rec, ToolsAllowed: f.ToolsAllowed, LaneRole: lane.Match.SessionRole}
		for j, s := range lane.Steps {
			if s.Respond == nil {
				continue
			}
			rp := indexPath(lp+".steps", j) + ".respond"
			if rec && s.Respond.Thinking != "" {
				l.add(RuleRecordedThinkingText, rp+".thinking")
			}
			for k, c := range s.Respond.ToolCalls {
				cp := indexPath(rp+".tool_calls", k)
				for _, v := range toolCallViolations(pol, c.Name, c.Input) {
					l.add(v.Rule, cp+"."+v.Path)
				}
			}
		}
	}
}
