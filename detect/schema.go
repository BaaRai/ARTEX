package detect

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

// ParseError is the rejection of a whole model answer: a stable code and the path of the offending field. It
// carries no model text. Envelope-level rejections fail the step (after one re-ask).
type ParseError struct {
	Code string
	Path string
}

func (e *ParseError) Error() string {
	if e.Path == "" {
		return "model answer rejected: " + e.Code
	}
	return "model answer rejected: " + e.Code + " at " + e.Path
}

func reject(code, path string) error { return &ParseError{Code: code, Path: path} }

// ---- shape R --------------------------------------------------------------------------------------------------

// StageSupport is one stage of shape R.
type StageSupport struct {
	Supported bool   `json:"supported"`
	Reason    string `json:"reason"`
}

// RStep is one step of the reconstructed attack.
type RStep struct {
	N              int    `json:"n"`
	Binding        string `json:"binding"`
	Method         string `json:"method"`
	Path           string `json:"path"`
	Parameter      string `json:"parameter"`
	Technique      string `json:"technique"`
	ObservedEffect string `json:"observed_effect"`
}

// RIndicator is one indicator of the reconstructed attack.
type RIndicator struct {
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	Where   string `json:"where"`
	Binding string `json:"binding"`
}

// ShapeR is the answer of the reconstruction step.
type ShapeR struct {
	V                int                     `json:"v"`
	AttackSummary    string                  `json:"attack_summary"`
	Steps            []RStep                 `json:"steps"`
	Indicators       []RIndicator            `json:"indicators"`
	Stages           map[string]StageSupport `json:"stages"`
	AttackTechniques []string                `json:"attack_techniques"`
}

var (
	techniqueRe     = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
	indicatorKinds  = map[string]bool{"path": true, "parameter": true, "header": true, "payload_fragment": true, "response_marker": true, "status": true, "user_agent": true, "process": true, "file": true, "port": true}
	indicatorWheres = map[string]bool{"request": true, "response": true, "host": true, "network": true}
)

// AnyStageSupported reports whether shape R supports at least one stage.
func (r *ShapeR) AnyStageSupported() bool {
	for _, s := range Stages {
		if r.Stages[s].Supported {
			return true
		}
	}
	return false
}

// ParseR parses the answer of the reconstruction step. bindings are the labels code assigned (b1..bN); a
// reference to any other label rejects the answer.
func ParseR(text string, bindings []string) (*ShapeR, error) {
	raw, err := strictObject(text)
	if err != nil {
		return nil, err
	}
	var r ShapeR
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, classifyDecode(err)
	}
	if r.V != 1 {
		return nil, reject("bad_version", "v")
	}
	if err := fits("attack_summary", r.AttackSummary, 1200); err != nil {
		return nil, err
	}
	if len(r.Steps) > 12 {
		return nil, reject("too_many_items", "steps")
	}
	if len(r.Indicators) > 24 {
		return nil, reject("too_many_items", "indicators")
	}
	known := map[string]bool{"": true}
	for _, b := range bindings {
		known[b] = true
	}
	for _, s := range r.Steps {
		if !known[s.Binding] {
			return nil, reject("unknown_binding", "steps.binding")
		}
		for _, f := range []struct {
			n, v string
			max  int
		}{{"steps.method", s.Method, 16}, {"steps.path", s.Path, 512}, {"steps.parameter", s.Parameter, 128}, {"steps.technique", s.Technique, 200}, {"steps.observed_effect", s.ObservedEffect, 300}} {
			if err := fits(f.n, f.v, f.max); err != nil {
				return nil, err
			}
		}
	}
	for _, i := range r.Indicators {
		if !known[i.Binding] {
			return nil, reject("unknown_binding", "indicators.binding")
		}
		if !indicatorKinds[i.Kind] {
			return nil, reject("bad_enum", "indicators.kind")
		}
		if !indicatorWheres[i.Where] {
			return nil, reject("bad_enum", "indicators.where")
		}
		if err := fits("indicators.value", i.Value, 256); err != nil {
			return nil, err
		}
	}
	if len(r.Stages) != len(Stages) {
		return nil, reject("stage_missing", "stages")
	}
	for _, s := range Stages {
		st, ok := r.Stages[s]
		if !ok {
			return nil, reject("stage_missing", "stages."+s)
		}
		if err := fits("stages."+s+".reason", st.Reason, 200); err != nil {
			return nil, err
		}
	}
	if len(r.AttackTechniques) > 8 {
		return nil, reject("too_many_items", "attack_techniques")
	}
	for _, t := range r.AttackTechniques {
		if !techniqueRe.MatchString(t) {
			return nil, reject("bad_technique", "attack_techniques")
		}
	}
	return &r, nil
}

// ---- shape S --------------------------------------------------------------------------------------------------

// SRule is one rule of shape S as the model wrote it.
type SRule struct {
	Stage            string   `json:"stage"`
	DataSource       string   `json:"data_source"`
	Technology       string   `json:"technology"`
	Title            string   `json:"title"`
	Sigma            string   `json:"sigma"`
	Covers           string   `json:"covers"`
	DoesNotCover     string   `json:"does_not_cover"`
	AttackTechniques []string `json:"attack_techniques"`
}

// SSkip is one skipped stage with its one-line reason.
type SSkip struct {
	Stage  string `json:"stage"`
	Reason string `json:"reason"`
}

type shapeS struct {
	V       int     `json:"v"`
	Rules   []SRule `json:"rules"`
	Skipped []SSkip `json:"skipped"`
}

// Dropped is a rule rejected on its own (the rest of the answer is kept): its stage, the code and, when the Sigma
// text was within the size cap, the text, so it can be stored as a syntax_error row.
type Dropped struct {
	Rule SRule
	Code string
}

// SResult is a parsed shape S.
type SResult struct {
	Rules   []SRule
	Skipped []SSkip
	Dropped []Dropped
}

// SContext is what a shape S is checked against: the routes code offered and the stages shape R supports.
type SContext struct {
	Routing   Routing
	Supported map[string]bool // stage -> supported by shape R
	// OnlyStage, when set (repair), restricts the answer to that one stage and to at most one rule.
	OnlyStage string
}

// ParseS parses the answer of the synthesis step (and of the repair step with OnlyStage set). Envelope-level
// problems reject the whole answer; a rule with an over-long field, a route that was not offered or a Sigma text
// that fails the check is dropped on its own.
func ParseS(text string, c SContext) (*SResult, error) {
	raw, err := strictObject(text)
	if err != nil {
		return nil, err
	}
	var s shapeS
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, classifyDecode(err)
	}
	if s.V != 1 {
		return nil, reject("bad_version", "v")
	}
	if len(s.Rules) > MaxRulesFromModel || (c.OnlyStage != "" && len(s.Rules) > 1) {
		return nil, reject("too_many_rules", "rules")
	}
	inRules := map[string]int{}
	inSkipped := map[string]bool{}
	for _, r := range s.Rules {
		if !validStage(r.Stage) {
			return nil, reject("bad_enum", "rules.stage")
		}
		if c.OnlyStage != "" && r.Stage != c.OnlyStage {
			return nil, reject("stage_mismatch", "rules.stage")
		}
		inRules[r.Stage]++
		if inRules[r.Stage] > MaxRulesPerStage {
			return nil, reject("too_many_for_stage", "rules."+r.Stage)
		}
		if !c.Supported[r.Stage] {
			return nil, reject("stage_not_supported", "rules."+r.Stage)
		}
	}
	for _, k := range s.Skipped {
		if !validStage(k.Stage) {
			return nil, reject("bad_enum", "skipped.stage")
		}
		if c.OnlyStage != "" && k.Stage != c.OnlyStage {
			return nil, reject("stage_mismatch", "skipped.stage")
		}
		if inRules[k.Stage] > 0 || inSkipped[k.Stage] {
			return nil, reject("stage_twice", "skipped."+k.Stage)
		}
		inSkipped[k.Stage] = true
		if err := fits("skipped.reason", k.Reason, 200); err != nil {
			return nil, err
		}
	}
	for _, st := range Stages {
		if c.OnlyStage != "" && st != c.OnlyStage {
			continue
		}
		if inRules[st] == 0 && !inSkipped[st] {
			if c.Supported[st] || c.OnlyStage != "" {
				return nil, reject("stage_missing", st)
			}
			return nil, reject("stage_missing", st)
		}
	}
	out := &SResult{Skipped: s.Skipped}
	for _, r := range s.Rules {
		if code := CheckRule(r, c.Routing); code != "" {
			if code == "field_too_long" || code == "bad_technique" {
				r = stripLong(r)
			}
			out.Dropped = append(out.Dropped, Dropped{Rule: r, Code: code})
			continue
		}
		out.Rules = append(out.Rules, r)
	}
	return out, nil
}

// CheckRule is the single check of one rule of shape S, shared by the engine's parser and the agent's recording
// tool: its fields are within their limits, its technology and data source are a route code offered, and its Sigma
// text passes CheckSigma against the logsource code owns for the data source. It returns "" for a good rule and
// otherwise the stable code that is stored with a dropped rule (field_too_long, bad_technique, route_not_offered,
// sigma_<code>). The stage is not checked here: the caller knows which stages it accepts.
func CheckRule(r SRule, routing Routing) string {
	if code := ruleFieldProblem(r); code != "" {
		return code
	}
	if !routing.Offered(r.Technology, r.DataSource) {
		return "route_not_offered"
	}
	if err := CheckSigma(r.Sigma, LogSource(r.DataSource)); err != nil {
		code := "sigma_check"
		var se *SigmaError
		if errors.As(err, &se) {
			code = "sigma_" + se.Code
		}
		return code
	}
	return ""
}

func validStage(s string) bool {
	for _, x := range Stages {
		if x == s {
			return true
		}
	}
	return false
}

func ruleFieldProblem(r SRule) string {
	switch {
	case utf8.RuneCountInString(r.Title) > 200:
		return "field_too_long"
	case utf8.RuneCountInString(r.Covers) > 400 || utf8.RuneCountInString(r.DoesNotCover) > 400:
		return "field_too_long"
	case len(r.AttackTechniques) > 8:
		return "field_too_long"
	case len(r.DataSource) > 64 || len(r.Technology) > 128:
		return "field_too_long"
	}
	for _, t := range r.AttackTechniques {
		if !techniqueRe.MatchString(t) {
			return "bad_technique"
		}
	}
	return ""
}

// stripLong drops the over-long fields of a dropped rule so it can be stored.
func stripLong(r SRule) SRule {
	if utf8.RuneCountInString(r.Title) > 200 {
		r.Title = ""
	}
	r.Covers, r.DoesNotCover = "", ""
	r.AttackTechniques = nil
	if len(r.DataSource) > 64 {
		r.DataSource = ""
	}
	if len(r.Technology) > 128 {
		r.Technology = ""
	}
	return r
}

func fits(path, s string, max int) error {
	if utf8.RuneCountInString(s) > max {
		return reject("field_too_long", path)
	}
	return nil
}

// ---- strict JSON ----------------------------------------------------------------------------------------------

// strictObject trims, removes one surrounding code fence, and requires exactly one JSON object with nothing
// after it and no duplicate key at any level. Nothing is extracted from prose.
func strictObject(text string) ([]byte, error) {
	t := strings.TrimSpace(text)
	if t == "" {
		return nil, reject("empty", "")
	}
	if strings.HasPrefix(t, "```") {
		nl := strings.IndexByte(t, '\n')
		if nl < 0 || !strings.HasSuffix(t, "```") {
			return nil, reject("not_json", "")
		}
		t = strings.TrimSpace(t[nl+1 : len(t)-3])
	}
	if !strings.HasPrefix(t, "{") {
		return nil, reject("not_json", "")
	}
	dec := json.NewDecoder(strings.NewReader(t))
	if err := checkDuplicates(dec, ""); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, reject("trailing_data", "")
	}
	return []byte(t), nil
}

// checkDuplicates walks one JSON value token by token and rejects duplicate keys.
func checkDuplicates(dec *json.Decoder, path string) error {
	tok, err := dec.Token()
	if err != nil {
		return reject("not_json", path)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return reject("not_json", path)
			}
			key, _ := kt.(string)
			if seen[key] {
				return reject("duplicate_key", path)
			}
			seen[key] = true
			if err := checkDuplicates(dec, joinPath(path, key)); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := checkDuplicates(dec, path); err != nil {
				return err
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return reject("not_json", path)
	}
	return nil
}

func joinPath(p, k string) string {
	if p == "" {
		return k
	}
	return p + "." + k
}

func classifyDecode(err error) error {
	msg := err.Error()
	if strings.Contains(msg, "unknown field") {
		return reject("unknown_field", "")
	}
	return reject("bad_type", "")
}
