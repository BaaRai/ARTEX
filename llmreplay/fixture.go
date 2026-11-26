// Package llmreplay is the replay side of the test harness: the fixture format
// (artex.llmreplay/v1), its strict loader and its safety linter. It imports the
// standard library only and starts no connection and no process.
package llmreplay

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// SchemaV1 is the only schema string the loader accepts.
const SchemaV1 = "artex.llmreplay/v1"

// Caps. A fixture that exceeds one is rejected at load.
const (
	MaxFileBytes            = 256 << 10 // synthetic fixtures
	MaxRecordedFileBytes    = 1 << 20   // recorded fixtures
	MaxLanes                = 64
	MaxStepsPerLane         = 500
	MaxToolCallsPerStep     = 32
	MaxGenerateValueBytes   = 16 << 20 // one generated value
	MaxGenerateFixtureBytes = 64 << 20 // all generated values of one fixture
	MaxGenerateRunBytes     = 64 << 20 // all generated values of one test run
	MaxStallMS              = 5000
	MaxThinkingBytes        = 1 << 20

	maxDescriptionBytes     = 2048
	maxContainsBytes        = 256
	maxFaultBodyBytes       = 4096
	maxPointerBytes         = 256
	maxInputDepth           = 32
	maxFlags                = 16
	maxToolsAllowed         = 64
	maxGeneratePatternBytes = 64
	maxRetryAfterSeconds    = 3600
	maxTruncateAfterEvents  = 1000
	maxUsageValue           = 1 << 31
)

const (
	provenanceSynthetic = "synthetic"
	provenanceRecorded  = "recorded"

	dialectOpenAIChat        = "openai-chat"
	dialectAnthropicMessages = "anthropic-messages"
)

// Fixture is one scenario file. A fixture holds provider answers only; tool
// results are produced by the host code during the run.
type Fixture struct {
	Schema      string     `json:"schema"`
	ID          string     `json:"id"`
	Description string     `json:"description"`
	Provenance  Provenance `json:"provenance"`
	Dialect     Dialects   `json:"dialect"`
	Usage       UsageSpec  `json:"usage"`
	// ToolsAllowed can only narrow the linter's global list. Nil (absent)
	// means no narrowing; an empty list means no tool call at all.
	ToolsAllowed []string `json:"tools_allowed"`
	Lanes        []Lane   `json:"lanes"`
	Default      Default  `json:"default,omitzero"`
}

// Provenance says where a fixture came from. A recorded fixture carries the
// record stamp (completeness is a linter rule, the shapes are checked at load).
type Provenance struct {
	Kind  string `json:"kind"`
	Stamp *Stamp `json:"stamp,omitempty"`
}

// Stamp is what a recording was made against. Digests are hex of fixed length.
type Stamp struct {
	ModelID         string                 `json:"model_id"`
	ModelReported   string                 `json:"model_reported"`
	ModelDigest     string                 `json:"model_digest"`
	SDKVersion      string                 `json:"sdk_version"`
	SourceCommit    string                 `json:"source_commit"`
	Flags           map[string]string      `json:"flags"`
	Dialect         string                 `json:"dialect"`
	Stream          *bool                  `json:"stream"`
	Date            string                 `json:"date"`
	RecorderVersion string                 `json:"recorder_version"`
	Lanes           map[string]LaneDigests `json:"lanes"`
}

// LaneDigests are the digests of the first request of a lane, after
// normalisation.
type LaneDigests struct {
	System     string `json:"system_digest"`
	ToolSchema string `json:"tool_schema_digest"`
}

// Dialects lists the wire dialects a fixture can be rendered in. In JSON it is
// one string or a list of strings.
type Dialects []string

func (d *Dialects) UnmarshalJSON(b []byte) error {
	t := bytes.TrimSpace(b)
	switch {
	case len(t) > 0 && t[0] == '"':
		var s string
		if err := json.Unmarshal(t, &s); err != nil {
			return err
		}
		*d = Dialects{s}
		return nil
	case len(t) > 0 && t[0] == '[':
		var l []string
		if err := json.Unmarshal(t, &l); err != nil {
			return &json.UnmarshalTypeError{Value: "array", Type: reflect.TypeFor[Dialects]()}
		}
		*d = Dialects(l)
		return nil
	}
	return &json.UnmarshalTypeError{Value: "value", Type: reflect.TypeFor[Dialects]()}
}

func (d Dialects) MarshalJSON() ([]byte, error) { return json.Marshal([]string(d)) }

// UsageSpec selects how token usage is answered: scripted, recorded, absent or
// reported_zero. There is no mode that derives tokens from request bytes.
type UsageSpec struct {
	Mode string `json:"mode"`
}

// Default says what happens to a request no lane matches. The only action is
// fail (also when the field is absent); nothing is ever invented.
type Default struct {
	Action string `json:"action,omitempty"`
}

// Lane is an ordered selector with a script. A request goes to the first lane
// whose Match holds.
type Lane struct {
	Name        string `json:"name"`
	Match       Match  `json:"match"`
	PerSession  bool   `json:"per_session"`
	OnExhausted string `json:"on_exhausted,omitempty"`
	Steps       []Step `json:"steps"`
}

// Exhausted returns what the lane does when its steps run out: "end_turn" or
// "fail" (the default).
func (l Lane) Exhausted() string {
	if l.OnExhausted == "" {
		return "fail"
	}
	return l.OnExhausted
}

// Match selects requests by their own content, never by arrival order. At
// least one of SessionRole, SessionPrefix, NoSession or Contains is required:
// a lane that selects nothing in particular is a catch-all, which is refused.
// ToolsPresent and ToolsAbsent tell tool-less calls from agent turns.
type Match struct {
	SessionRole   string `json:"session_role,omitempty"`
	SessionPrefix string `json:"session_prefix,omitempty"`
	NoSession     bool   `json:"no_session,omitempty"`
	Contains      string `json:"contains,omitempty"`
	ToolsPresent  bool   `json:"tools_present,omitempty"`
	ToolsAbsent   bool   `json:"tools_absent,omitempty"`
}

// Step is one answer of a lane: a response or a fault, plus the usage numbers
// of a response.
type Step struct {
	Respond *Respond   `json:"respond,omitempty"`
	Fault   *Fault     `json:"fault,omitempty"`
	Usage   *StepUsage `json:"usage,omitempty"`
}

// Respond is an answer in the neutral form, rendered per dialect. Thinking is
// hand-written text; ThinkingBytes is the stored form of a recording (a
// length only, replayed as filler).
type Respond struct {
	Text          Content    `json:"text,omitzero"`
	Thinking      string     `json:"thinking,omitempty"`
	ThinkingBytes int        `json:"thinking_bytes,omitempty"`
	ToolCalls     []ToolCall `json:"tool_calls,omitempty"`
	Stop          string     `json:"stop"`
}

// ToolCall is a scripted tool call. Input is a JSON object that may hold
// generate and from_request directives.
type ToolCall struct {
	Name  string          `json:"name"`
	Input json.RawMessage `json:"input,omitempty"`
}

// Fault is a scripted failure instead of an answer.
type Fault struct {
	Kind        string `json:"kind"`
	Status      int    `json:"status,omitempty"`
	RetryAfterS *int   `json:"retry_after_s,omitempty"`
	Body        string `json:"body,omitempty"`
	MS          int    `json:"ms,omitempty"`
	AfterEvents *int   `json:"after_events,omitempty"`
}

// StepUsage are the numbers a scripted or recorded step reports.
type StepUsage struct {
	Input      int64 `json:"input"`
	Output     int64 `json:"output"`
	CacheRead  int64 `json:"cache_read,omitempty"`
	CacheWrite int64 `json:"cache_write,omitempty"`
}

// Content is a text that is either written out or described by a generate
// directive.
type Content struct {
	Text     string
	Generate *Generate
	// bad is set when the JSON was neither a string nor one generate
	// directive; validation reports it with its position.
	bad bool
}

func (c Content) IsZero() bool { return c.Text == "" && c.Generate == nil && !c.bad }

func (c *Content) UnmarshalJSON(b []byte) error {
	*c = Content{}
	t := bytes.TrimSpace(b)
	if len(t) > 0 && t[0] == '"' {
		return json.Unmarshal(t, &c.Text)
	}
	if len(t) > 0 && t[0] == '{' {
		var o struct {
			Generate *Generate `json:"generate"`
		}
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.DisallowUnknownFields()
		if dec.Decode(&o) == nil && o.Generate != nil {
			c.Generate = o.Generate
			return nil
		}
	}
	c.bad = true
	return nil
}

func (c Content) MarshalJSON() ([]byte, error) {
	switch {
	case c.bad:
		return nil, errors.New("llmreplay: text is neither a string nor a generate directive")
	case c.Generate != nil:
		return json.Marshal(struct {
			Generate *Generate `json:"generate"`
		}{c.Generate})
	}
	return json.Marshal(c.Text)
}

// Generate describes large content: Pattern repeated and cut to Bytes bytes.
type Generate struct {
	Pattern string `json:"pattern"`
	Bytes   int64  `json:"bytes"`
}

// check reports why g is not a valid directive, or "".
func (g Generate) check() string {
	if len(g.Pattern) < 1 || len(g.Pattern) > maxGeneratePatternBytes {
		return "generate pattern must be 1 to 64 bytes"
	}
	for i := 0; i < len(g.Pattern); i++ {
		if c := g.Pattern[i]; c < 0x20 || c > 0x7e {
			return "generate pattern must be printable ASCII"
		}
	}
	if g.Bytes < 1 || g.Bytes > MaxGenerateValueBytes {
		return "generate bytes must be 1 to 16777216"
	}
	return ""
}

// ErrGenerateBudget is returned when a generate request would exceed the budget.
var ErrGenerateBudget = errors.New("llmreplay: generate budget exceeded")

// GenerateBudget counts the generated bytes of one test run.
type GenerateBudget struct {
	mu    sync.Mutex
	used  int64
	limit int64
}

// NewGenerateBudget returns a budget of limit bytes; a limit of zero or less
// means MaxGenerateRunBytes.
func NewGenerateBudget(limit int64) *GenerateBudget {
	if limit <= 0 {
		limit = MaxGenerateRunBytes
	}
	return &GenerateBudget{limit: limit}
}

// Reserve takes n bytes from the budget. A refused reservation takes nothing.
func (b *GenerateBudget) Reserve(n int64) error {
	if n < 0 {
		return errors.New("llmreplay: negative generate reservation")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > b.limit-b.used {
		return ErrGenerateBudget
	}
	b.used += n
	return nil
}

// Render materialises the directive after reserving its size in b.
func (g Generate) Render(b *GenerateBudget) (string, error) {
	if why := g.check(); why != "" {
		return "", errors.New("llmreplay: " + why)
	}
	if b == nil {
		return "", errors.New("llmreplay: generate needs a budget")
	}
	if err := b.Reserve(g.Bytes); err != nil {
		return "", err
	}
	n := int(g.Bytes)
	return strings.Repeat(g.Pattern, n/len(g.Pattern)+1)[:n], nil
}

var placeholderRe = regexp.MustCompile(`\{\{([A-Z][A-Z0-9_]{0,31})\}\}`)

// Placeholders returns the placeholder names ({{NAME}}) found in s, in order.
func Placeholders(s string) []string {
	var names []string
	for _, m := range placeholderRe.FindAllStringSubmatch(s, -1) {
		names = append(names, m[1])
	}
	return names
}

// ExpandPlaceholders replaces every {{NAME}} in s with values[NAME] in one
// pass (a value is not expanded again). A placeholder with no value is an
// error.
func ExpandPlaceholders(s string, values map[string]string) (string, error) {
	var missing string
	out := placeholderRe.ReplaceAllStringFunc(s, func(m string) string {
		name := m[2 : len(m)-2]
		v, ok := values[name]
		if !ok && missing == "" {
			missing = name
		}
		return v
	})
	if missing != "" {
		return "", fmt.Errorf("llmreplay: no value for placeholder {{%s}}", missing)
	}
	return out, nil
}

// LoadError is a loader failure. It names a position and a reason and never
// holds a value from the file.
type LoadError struct {
	File   string
	Path   string
	Reason string
}

func (e *LoadError) Error() string {
	if e.File != "" {
		return fmt.Sprintf("llmreplay: fixture %s: %s: %s", e.File, e.Path, e.Reason)
	}
	return fmt.Sprintf("llmreplay: fixture: %s: %s", e.Path, e.Reason)
}

// LoadFile reads and loads one fixture file.
func LoadFile(path string) (*Fixture, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("llmreplay: open fixture: %w", err)
	}
	defer fh.Close()
	data, err := io.ReadAll(io.LimitReader(fh, MaxRecordedFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("llmreplay: read fixture: %w", err)
	}
	f, err := Load(data)
	var le *LoadError
	if errors.As(err, &le) {
		le.File = filepath.Base(path)
	}
	return f, err
}

// Load decodes one fixture strictly (unknown fields, duplicate keys and
// trailing data are errors) and checks its structure and caps. It does not
// run the safety linter.
func Load(data []byte) (*Fixture, error) {
	if len(data) > MaxRecordedFileBytes {
		return nil, &LoadError{Path: "file", Reason: "file exceeds the size cap"}
	}
	if !utf8.Valid(data) {
		return nil, &LoadError{Path: "file", Reason: "invalid UTF-8"}
	}
	if le := scanStructure(data); le != nil {
		return nil, le
	}
	var f Fixture
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, decodeError(data, dec, err)
	}
	v := &validator{}
	if le := v.fixture(&f, len(data)); le != nil {
		return nil, le
	}
	return &f, nil
}

func decodeError(data []byte, dec *json.Decoder, err error) *LoadError {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) {
		path := te.Field
		if path == "" {
			path = lineCol(data, te.Offset)
		}
		return &LoadError{Path: path, Reason: "value has the wrong type, want " + te.Type.String()}
	}
	if strings.HasPrefix(err.Error(), "json: unknown field") {
		return &LoadError{Path: lineCol(data, dec.InputOffset()), Reason: "unknown field"}
	}
	return &LoadError{Path: lineCol(data, dec.InputOffset()), Reason: "invalid document"}
}

// lineCol turns a byte offset into "line L column C". No message or path of
// this package is built from file content.
func lineCol(data []byte, off int64) string {
	if off < 0 {
		off = 0
	}
	if off > int64(len(data)) {
		off = int64(len(data))
	}
	line, col := 1, 1
	for _, c := range data[:off] {
		if c == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return fmt.Sprintf("line %d column %d", line, col)
}

var safeKeyRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,23}$`)

// keyPath appends an object key to a path. A key is printed only when it is
// short and made of lower-case letters, digits, '_' and '-', so a path never
// carries a secret-shaped key; any other key is shown as {key}.
func keyPath(parent, key string) string {
	if !safeKeyRe.MatchString(key) {
		key = "{key}"
	}
	if parent == "" {
		return key
	}
	return parent + "." + key
}

func indexPath(parent string, i int) string { return fmt.Sprintf("%s[%d]", parent, i) }

// scanStructure checks the JSON syntax, duplicate keys in any object, and that
// exactly one value is present. The standard decoder keeps the last of two
// equal keys silently, so a reviewer and the loader could see different values.
func scanStructure(data []byte) *LoadError {
	type frame struct {
		obj       bool
		keys      map[string]struct{}
		expectKey bool
		idx       int
		path      string // path of this container
		curPath   string // path of the value after the current key
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var stack []*frame
	done := false
	// childPath is the path of the value that starts now.
	childPath := func() string {
		if len(stack) == 0 {
			return ""
		}
		top := stack[len(stack)-1]
		if top.obj {
			return top.curPath
		}
		return indexPath(top.path, top.idx)
	}
	valueDone := func() {
		if len(stack) == 0 {
			done = true
			return
		}
		top := stack[len(stack)-1]
		if top.obj {
			top.expectKey = true
		} else {
			top.idx++
		}
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			var se *json.SyntaxError
			if errors.As(err, &se) {
				return &LoadError{Path: lineCol(data, se.Offset), Reason: "invalid JSON"}
			}
			return &LoadError{Path: lineCol(data, dec.InputOffset()), Reason: "incomplete JSON"}
		}
		if done {
			return &LoadError{Path: lineCol(data, dec.InputOffset()), Reason: "trailing data after the fixture"}
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				stack = append(stack, &frame{obj: d == '{', keys: map[string]struct{}{}, expectKey: d == '{', path: childPath()})
			default:
				stack = stack[:len(stack)-1]
				valueDone()
			}
			continue
		}
		if len(stack) > 0 {
			if top := stack[len(stack)-1]; top.obj && top.expectKey {
				key, _ := tok.(string)
				if _, dup := top.keys[key]; dup {
					return &LoadError{Path: keyPath(top.path, key), Reason: "duplicate key"}
				}
				top.keys[key] = struct{}{}
				top.curPath = keyPath(top.path, key)
				top.expectKey = false
				continue
			}
		}
		valueDone()
	}
	if !done {
		return &LoadError{Path: lineCol(data, int64(len(data))), Reason: "incomplete JSON"}
	}
	return nil
}

var (
	idRe        = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	roleRe      = regexp.MustCompile(`^[a-z]{1,16}$`)
	prefixRe    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}-$`)
	toolNameRe  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.:-]{0,63}$`)
	pointerRe   = regexp.MustCompile(`^(/([^~/\x00-\x1f\x{7f}-\x{10ffff}]|~[01])*)+$`)
	flagNameRe  = regexp.MustCompile(`^ARTEX_[A-Z0-9_]{1,48}$`)
	flagValueRe = regexp.MustCompile(`^[A-Za-z0-9._-]{0,16}$`)
	modelNameRe = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,64}$`)
	modelDigRe  = regexp.MustCompile(`^(sha256:)?[0-9a-f]{12,64}$`)
	sdkVerRe    = regexp.MustCompile(`^v?[0-9A-Za-z.+-]{1,64}$`)
	commitRe    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	digestRe    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	recVerRe    = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,32}$`)
)

// validator checks the structure and caps of a decoded fixture. It returns the
// first problem it finds.
type validator struct {
	generated int64
}

func fail(path, reason string) *LoadError { return &LoadError{Path: path, Reason: reason} }

func (v *validator) fixture(f *Fixture, size int) *LoadError {
	if f.Schema != SchemaV1 {
		return fail("schema", "schema must be "+SchemaV1)
	}
	if !idRe.MatchString(f.ID) {
		return fail("id", "id must match [a-z0-9][a-z0-9_-]{0,63}")
	}
	if len(f.Description) > maxDescriptionBytes {
		return fail("description", "description is too long")
	}
	switch f.Provenance.Kind {
	case provenanceSynthetic:
		if size > MaxFileBytes {
			return fail("file", "synthetic fixture exceeds the size cap")
		}
	case provenanceRecorded:
	default:
		return fail("provenance.kind", "kind must be synthetic or recorded")
	}
	if f.Provenance.Stamp != nil {
		if le := checkStamp(f.Provenance.Stamp); le != nil {
			return le
		}
	}
	if le := checkDialects(f.Dialect); le != nil {
		return le
	}
	switch f.Usage.Mode {
	case "scripted", "recorded", "absent", "reported_zero":
	default:
		return fail("usage.mode", "mode must be scripted, recorded, absent or reported_zero")
	}
	if len(f.ToolsAllowed) > maxToolsAllowed {
		return fail("tools_allowed", "too many entries")
	}
	for i, n := range f.ToolsAllowed {
		if !toolNameRe.MatchString(n) {
			return fail(indexPath("tools_allowed", i), "not a tool name")
		}
	}
	if f.Default.Action != "" && f.Default.Action != "fail" {
		return fail("default.action", "the only action is fail")
	}
	if len(f.Lanes) < 1 {
		return fail("lanes", "at least one lane is required")
	}
	if len(f.Lanes) > MaxLanes {
		return fail("lanes", "too many lanes")
	}
	seen := map[string]bool{}
	for i := range f.Lanes {
		l := &f.Lanes[i]
		p := indexPath("lanes", i)
		if !idRe.MatchString(l.Name) {
			return fail(p+".name", "lane name must match [a-z0-9][a-z0-9_-]{0,63}")
		}
		if seen[l.Name] {
			return fail(p+".name", "duplicate lane name")
		}
		seen[l.Name] = true
		if le := checkMatch(&l.Match, p+".match"); le != nil {
			return le
		}
		if l.OnExhausted != "" && l.OnExhausted != "end_turn" && l.OnExhausted != "fail" {
			return fail(p+".on_exhausted", "on_exhausted must be end_turn or fail")
		}
		if len(l.Steps) > MaxStepsPerLane {
			return fail(p+".steps", "too many steps")
		}
		for j := range l.Steps {
			if le := v.step(&l.Steps[j], f.Usage.Mode, indexPath(p+".steps", j)); le != nil {
				return le
			}
		}
	}
	return nil
}

func checkDialects(d Dialects) *LoadError {
	if len(d) < 1 || len(d) > 2 {
		return fail("dialect", "one or two dialects are required")
	}
	seen := map[string]bool{}
	for _, x := range d {
		if x != dialectOpenAIChat && x != dialectAnthropicMessages {
			return fail("dialect", "dialect must be openai-chat or anthropic-messages")
		}
		if seen[x] {
			return fail("dialect", "duplicate dialect")
		}
		seen[x] = true
	}
	return nil
}

func checkMatch(m *Match, p string) *LoadError {
	if m.SessionRole == "" && m.SessionPrefix == "" && !m.NoSession && m.Contains == "" {
		return fail(p, "match selects nothing: a lane needs session_role, session_prefix, no_session or contains")
	}
	if m.SessionRole != "" && !roleRe.MatchString(m.SessionRole) {
		return fail(p+".session_role", "session_role must be 1 to 16 lower-case letters")
	}
	if m.SessionPrefix != "" && !prefixRe.MatchString(m.SessionPrefix) {
		return fail(p+".session_prefix", "session_prefix must be lower-case words ending in a hyphen")
	}
	if m.NoSession && (m.SessionRole != "" || m.SessionPrefix != "") {
		return fail(p, "no_session excludes session_role and session_prefix")
	}
	if m.SessionRole != "" && m.SessionPrefix != "" {
		return fail(p, "session_role and session_prefix exclude each other")
	}
	if m.ToolsPresent && m.ToolsAbsent {
		return fail(p, "tools_present and tools_absent exclude each other")
	}
	if len(m.Contains) > maxContainsBytes {
		return fail(p+".contains", "contains is too long")
	}
	return nil
}

func (v *validator) step(s *Step, usageMode, p string) *LoadError {
	if (s.Respond == nil) == (s.Fault == nil) {
		return fail(p, "a step holds exactly one of respond and fault")
	}
	if s.Usage != nil {
		if s.Respond == nil {
			return fail(p+".usage", "usage belongs to a respond step")
		}
		if usageMode == "absent" || usageMode == "reported_zero" {
			return fail(p+".usage", "step usage is not allowed in this usage mode")
		}
		for _, c := range []struct {
			name string
			n    int64
		}{{"input", s.Usage.Input}, {"output", s.Usage.Output}, {"cache_read", s.Usage.CacheRead}, {"cache_write", s.Usage.CacheWrite}} {
			if c.n < 0 || c.n > maxUsageValue {
				return fail(p+".usage."+c.name, "usage value out of range")
			}
		}
	}
	if s.Fault != nil {
		return checkFault(s.Fault, p+".fault")
	}
	return v.respond(s.Respond, p+".respond")
}

func checkFault(f *Fault, p string) *LoadError {
	if len(f.Body) > maxFaultBodyBytes {
		return fail(p+".body", "body is too long")
	}
	// Which fields each kind uses; any other field set is an error.
	var status, retry, body, ms, after bool
	switch f.Kind {
	case "http_status":
		status, retry, body = true, true, true
	case "stall":
		ms = true
	case "truncate_stream":
		after = true
	case "empty", "malformed", "reset":
	default:
		return fail(p+".kind", "unknown fault kind")
	}
	for _, c := range []struct {
		name string
		set  bool
		ok   bool
	}{
		{"status", f.Status != 0, status},
		{"retry_after_s", f.RetryAfterS != nil, retry},
		{"body", f.Body != "", body},
		{"ms", f.MS != 0, ms},
		{"after_events", f.AfterEvents != nil, after},
	} {
		if c.set && !c.ok {
			return fail(p+"."+c.name, "field does not belong to this fault kind")
		}
	}
	switch f.Kind {
	case "http_status":
		if f.Status < 400 || f.Status > 599 {
			return fail(p+".status", "status must be 400 to 599")
		}
		if f.RetryAfterS != nil && (*f.RetryAfterS < 0 || *f.RetryAfterS > maxRetryAfterSeconds) {
			return fail(p+".retry_after_s", "retry_after_s out of range")
		}
	case "stall":
		if f.MS < 1 || f.MS > MaxStallMS {
			return fail(p+".ms", "ms must be 1 to 5000")
		}
	case "truncate_stream":
		if f.AfterEvents == nil || *f.AfterEvents < 0 || *f.AfterEvents > maxTruncateAfterEvents {
			return fail(p+".after_events", "after_events must be 0 to 1000")
		}
	}
	return nil
}

func (v *validator) respond(r *Respond, p string) *LoadError {
	if r.Text.bad {
		return fail(p+".text", "text must be a string or one generate directive")
	}
	if g := r.Text.Generate; g != nil {
		if le := v.generate(*g, p+".text"); le != nil {
			return le
		}
	}
	if r.Thinking != "" && r.ThinkingBytes != 0 {
		return fail(p, "thinking and thinking_bytes exclude each other")
	}
	if r.ThinkingBytes < 0 || r.ThinkingBytes > MaxThinkingBytes {
		return fail(p+".thinking_bytes", "thinking_bytes out of range")
	}
	if le := v.addGenerated(int64(r.ThinkingBytes), p+".thinking_bytes"); le != nil {
		return le
	}
	if r.Text.IsZero() && r.Thinking == "" && r.ThinkingBytes == 0 && len(r.ToolCalls) == 0 {
		return fail(p, "a response needs text, thinking or tool calls")
	}
	switch r.Stop {
	case "end_turn", "tool_use", "max_tokens":
	default:
		return fail(p+".stop", "stop must be end_turn, tool_use or max_tokens")
	}
	if (len(r.ToolCalls) > 0) != (r.Stop == "tool_use") {
		return fail(p+".stop", "stop is tool_use exactly when there are tool calls")
	}
	if len(r.ToolCalls) > MaxToolCallsPerStep {
		return fail(p+".tool_calls", "too many tool calls")
	}
	for i := range r.ToolCalls {
		c := &r.ToolCalls[i]
		cp := indexPath(p+".tool_calls", i)
		if !toolNameRe.MatchString(c.Name) {
			return fail(cp+".name", "not a tool name")
		}
		if len(c.Input) > 0 {
			if le := v.input(c.Input, cp+".input"); le != nil {
				return le
			}
			// Compact form, so equal inputs are equal bytes.
			var buf bytes.Buffer
			if err := json.Compact(&buf, c.Input); err != nil {
				return fail(cp+".input", "input is not valid JSON")
			}
			c.Input = buf.Bytes()
		}
	}
	return nil
}

func (v *validator) addGenerated(n int64, p string) *LoadError {
	v.generated += n
	if v.generated > MaxGenerateFixtureBytes {
		return fail(p, "generated bytes of the fixture exceed the cap")
	}
	return nil
}

func (v *validator) generate(g Generate, p string) *LoadError {
	if why := g.check(); why != "" {
		return fail(p, why)
	}
	return v.addGenerated(g.Bytes, p)
}

// input checks a tool input: a JSON object, nested at most maxInputDepth, in
// which generate and from_request directives are well formed.
func (v *validator) input(raw json.RawMessage, p string) *LoadError {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var x any
	if err := dec.Decode(&x); err != nil {
		return fail(p, "input is not valid JSON")
	}
	if _, ok := x.(map[string]any); !ok {
		return fail(p, "input must be a JSON object")
	}
	return v.walk(x, p, 0)
}

func (v *validator) walk(x any, p string, depth int) *LoadError {
	if depth > maxInputDepth {
		return fail(p, "input is nested too deeply")
	}
	switch t := x.(type) {
	case map[string]any:
		if g, ok := t["generate"]; ok {
			if len(t) != 1 {
				return fail(p, "a generate directive stands alone")
			}
			var gen Generate
			b, _ := json.Marshal(g)
			d := json.NewDecoder(bytes.NewReader(b))
			d.DisallowUnknownFields()
			if err := d.Decode(&gen); err != nil {
				return fail(p, "generate needs a pattern and bytes")
			}
			return v.generate(gen, p)
		}
		if fr, ok := t["from_request"]; ok {
			if len(t) != 1 {
				return fail(p, "a from_request directive stands alone")
			}
			m, ok := fr.(map[string]any)
			ptr, isStr := m["pointer"].(string)
			if !ok || len(m) != 1 || !isStr {
				return fail(p, "from_request needs a pointer and nothing else")
			}
			if len(ptr) > maxPointerBytes || !pointerRe.MatchString(ptr) {
				return fail(p, "from_request pointer is not a valid JSON pointer")
			}
			return nil
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if le := v.walk(t[k], keyPath(p, k), depth+1); le != nil {
				return le
			}
		}
	case []any:
		for i, e := range t {
			if le := v.walk(e, indexPath(p, i), depth+1); le != nil {
				return le
			}
		}
	}
	return nil
}

func checkStamp(s *Stamp) *LoadError {
	const p = "provenance.stamp"
	for _, c := range []struct {
		name, val string
		re        *regexp.Regexp
	}{
		{"model_id", s.ModelID, modelNameRe},
		{"model_reported", s.ModelReported, modelNameRe},
		{"model_digest", s.ModelDigest, modelDigRe},
		{"sdk_version", s.SDKVersion, sdkVerRe},
		{"source_commit", s.SourceCommit, commitRe},
		{"recorder_version", s.RecorderVersion, recVerRe},
	} {
		if c.val != "" && !c.re.MatchString(c.val) {
			return fail(p+"."+c.name, "value has the wrong shape")
		}
	}
	if s.Dialect != "" && s.Dialect != dialectOpenAIChat && s.Dialect != dialectAnthropicMessages {
		return fail(p+".dialect", "dialect must be openai-chat or anthropic-messages")
	}
	if s.Date != "" {
		if _, err := time.Parse("2006-01-02", s.Date); err != nil {
			return fail(p+".date", "date must be YYYY-MM-DD")
		}
	}
	if len(s.Flags) > maxFlags {
		return fail(p+".flags", "too many flags")
	}
	for k, val := range s.Flags {
		if !flagNameRe.MatchString(k) || !flagValueRe.MatchString(val) {
			return fail(p+".flags", "flag name or value has the wrong shape")
		}
	}
	if len(s.Lanes) > MaxLanes {
		return fail(p+".lanes", "too many lanes")
	}
	for k, d := range s.Lanes {
		if !idRe.MatchString(k) {
			return fail(p+".lanes", "lane name has the wrong shape")
		}
		if (d.System != "" && !digestRe.MatchString(d.System)) || (d.ToolSchema != "" && !digestRe.MatchString(d.ToolSchema)) {
			return fail(keyPath(p+".lanes", k), "digest has the wrong shape")
		}
	}
	return nil
}
