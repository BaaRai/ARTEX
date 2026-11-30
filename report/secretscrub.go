package report

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// Markers written in place of secrets and of whole payloads.
const (
	markerLLMAPIKey          = "[REDACTED:llm_api_key]"
	markerLLMProxyCredential = "[REDACTED:llm_proxy_credential]"
	markerOldCredential      = "[REDACTED:task_credential#old]"

	// OmitCredentialInput replaces a save_task_credential input that cannot be parsed.
	OmitCredentialInput = "[OMITTED:credential_input]"
	// OmitCredentialList replaces list_task_credentials results and unparseable graph_overview results.
	OmitCredentialList = "[OMITTED:credential_list]"
	// OmitRetestContext replaces get_finding_retest_context results.
	OmitRetestContext = "[OMITTED:retest_context]"
)

// minScrubLen is the shortest secret (in characters) that is scrubbed; shorter
// ones would destroy unrelated text and are only counted.
const minScrubLen = 8

// summaryMax mirrors the recorder's summary rule (first line, 200 characters).
const summaryMax = 200

// Tool names whose payloads carry credentials.
const (
	toolSaveTaskCredential   = "save_task_credential"
	toolListTaskCredentials  = "list_task_credentials"
	toolGraphOverview        = "graph_overview"
	toolGetFindingRetestCtxt = "get_finding_retest_context"
)

// ErrNoScrubber is returned by a nil Scrubber: an export without a scrub list
// must not write text.
var ErrNoScrubber = errors.New("report: secret scrubber is not available")

// CredentialSecret is one current task_credentials row.
type CredentialSecret struct {
	ID       int64
	Domain   string
	Username string
	Password string
}

// SecretSources is everything the scrub list is built from, read once per
// export by the caller. The scrubber itself does no I/O.
type SecretSources struct {
	LLMAPIKeys  []string           // every non-empty llm_profiles.api_key
	EnvAPIKey   string             // the environment LLM key
	EnvProxy    string             // the environment LLM proxy URL; its userinfo password is scrubbed
	LLMProxies  []string           // every non-empty llm_profiles.proxy; handled like EnvProxy, but an unparseable one is counted
	Credentials []CredentialSecret // task_credentials of this task
}

// ActivityRow is the part of an activity row the scrubber reads and rewrites.
type ActivityRow struct {
	Kind    string // activity kind, for example "tool_use", "tool_result", "text"
	Tool    string
	Summary string // stored summary
	Detail  string // payload
}

// ScrubStats are the counters the manifest reports.
type ScrubStats struct {
	ShortSecretsNotScrubbed int
	UnparseableProxyURLs    int            // profile proxy URLs that could not be parsed and so were not scrubbed
	OmittedPayloads         map[string]int // per marker
}

type credIdent struct{ domain, username string }

type secretEntry struct {
	value, marker, username string
}

// ScrubberBuilder collects the scrub list: the fixed sources, then the
// historical passwords harvested from activity rows.
type ScrubberBuilder struct {
	src       SecretSources
	harvested []CredentialSecret // ID 0
}

// NewScrubberBuilder starts a scrub list from the fixed sources.
func NewScrubberBuilder(src SecretSources) *ScrubberBuilder {
	return &ScrubberBuilder{src: src}
}

type credFields struct {
	Domain   string `json:"domain"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// parseSaveInput parses a save_task_credential input. ok is false when the
// input is not the expected JSON object.
func parseSaveInput(detail string) (credFields, bool) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal([]byte(detail), &probe); err != nil || probe == nil {
		return credFields{}, false
	}
	var c credFields
	if err := json.Unmarshal([]byte(detail), &c); err != nil {
		return credFields{}, false
	}
	return c, true
}

func parseOverview(detail string) ([]credFields, bool) {
	var v struct {
		TaskCredentials []credFields `json:"task_credentials"`
	}
	if err := json.Unmarshal([]byte(detail), &v); err != nil {
		return nil, false
	}
	return v.TaskCredentials, true
}

func parseCredentialList(detail string) ([]credFields, bool) {
	var v struct {
		Credentials []credFields `json:"credentials"`
	}
	if err := json.Unmarshal([]byte(detail), &v); err != nil {
		return nil, false
	}
	return v.Credentials, true
}

// Harvest records the passwords a row exposes: the input of save_task_credential
// tool uses, task_credentials of graph_overview results and credentials of
// list_task_credentials results. Rows of other shapes, and rows that do not
// parse, yield nothing; the unparseable ones are replaced by ScrubRow.
func (b *ScrubberBuilder) Harvest(r ActivityRow) {
	var list []credFields
	switch {
	case r.Kind == "tool_use" && r.Tool == toolSaveTaskCredential:
		if c, ok := parseSaveInput(r.Detail); ok {
			list = []credFields{c}
		}
	case r.Kind == "tool_result" && r.Tool == toolGraphOverview:
		list, _ = parseOverview(r.Detail)
	case r.Kind == "tool_result" && r.Tool == toolListTaskCredentials:
		list, _ = parseCredentialList(r.Detail)
	}
	for _, c := range list {
		if c.Password != "" {
			b.harvested = append(b.harvested, CredentialSecret{Domain: c.Domain, Username: c.Username, Password: c.Password})
		}
	}
}

// Build finishes the scrub list. It fails when a source cannot be interpreted,
// so that the caller does not export with a partial list.
func (b *ScrubberBuilder) Build() (*Scrubber, error) {
	var entries []secretEntry
	add := func(value, marker, username string) {
		if value != "" {
			entries = append(entries, secretEntry{value: value, marker: marker, username: username})
		}
	}
	for _, k := range b.src.LLMAPIKeys {
		add(k, markerLLMAPIKey, "")
	}
	add(b.src.EnvAPIKey, markerLLMAPIKey, "")
	addProxy := func(raw string) error {
		u, err := url.Parse(raw)
		if err != nil {
			return err
		}
		if u.User != nil {
			if pw, ok := u.User.Password(); ok {
				add(pw, markerLLMProxyCredential, u.User.Username())
			}
		}
		return nil
	}
	if b.src.EnvProxy != "" {
		if err := addProxy(b.src.EnvProxy); err != nil {
			return nil, fmt.Errorf("report: cannot parse the environment LLM proxy URL: %w", err)
		}
	}
	// A profile proxy that cannot be parsed does not stop the export; it is counted.
	unparseableProxies := 0
	for _, p := range b.src.LLMProxies {
		if p == "" {
			continue
		}
		if err := addProxy(p); err != nil {
			unparseableProxies++
		}
	}

	current := append([]CredentialSecret(nil), b.src.Credentials...)
	sort.SliceStable(current, func(i, j int) bool { return current[i].ID < current[j].ID })
	ids := map[credIdent]int64{}
	for _, c := range current {
		id := credIdent{c.Domain, c.Username}
		if _, seen := ids[id]; !seen {
			ids[id] = c.ID
		}
		add(c.Password, credMarker(c.ID), c.Username)
	}
	for _, h := range b.harvested {
		marker := markerOldCredential
		if id, ok := ids[credIdent{h.Domain, h.Username}]; ok {
			marker = credMarker(id)
		}
		add(h.Password, marker, h.Username)
	}

	s := &Scrubber{omitted: map[string]int{}, unparseableProxies: unparseableProxies}
	seenForm := map[string]bool{}
	shortSeen := map[string]bool{}
	addForm := func(form, marker string) {
		if form == "" || seenForm[form] {
			return
		}
		seenForm[form] = true
		s.forms = append(s.forms, scrubForm{form: form, marker: marker})
	}
	for _, e := range entries {
		if utf8.RuneCountInString(e.value) < minScrubLen {
			shortSeen[e.value] = true
			continue
		}
		for _, f := range secretForms(e.value) {
			addForm(f, e.marker)
		}
		if e.username != "" {
			raw := []byte(e.username + ":" + e.value)
			addForm(base64.StdEncoding.EncodeToString(raw), e.marker)
			addForm(base64.RawStdEncoding.EncodeToString(raw), e.marker)
		}
	}
	s.short = len(shortSeen)
	// Longest first; ties in a stable textual order.
	sort.SliceStable(s.forms, func(i, j int) bool {
		if len(s.forms[i].form) != len(s.forms[j].form) {
			return len(s.forms[i].form) > len(s.forms[j].form)
		}
		return s.forms[i].form < s.forms[j].form
	})
	return s, nil
}

func credMarker(id int64) string {
	return "[REDACTED:task_credential#" + strconv.FormatInt(id, 10) + "]"
}

// secretForms returns the raw secret and its escaped forms: JSON string with
// and without HTML escaping, URL query, URL path and the password part of URL
// userinfo. Each escaped form that holds a %XX escape is also returned with the
// hex digits in lowercase, because encoders differ in their case. The raw form
// is matched case-sensitively only.
func secretForms(v string) []string {
	forms := []string{v}
	escaped := []string{jsonEscaped(v, true), jsonEscaped(v, false), url.QueryEscape(v), url.PathEscape(v), userinfoPassword(v)}
	for _, f := range escaped {
		forms = append(forms, f)
		if lower := lowerPercentEscapes(f); lower != f {
			forms = append(forms, lower)
		}
	}
	return forms
}

// userinfoPassword is the secret as it is written after the colon of the
// userinfo of a URL.
func userinfoPassword(v string) string {
	return strings.TrimPrefix(url.UserPassword("x", v).String(), "x:")
}

// lowerPercentEscapes lowercases the hex digits of every %XX escape in s.
func lowerPercentEscapes(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		out.WriteByte(s[i])
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			out.WriteString(strings.ToLower(s[i+1 : i+3]))
			i += 2
		}
	}
	return out.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// jsonEscaped returns v as the body of a JSON string (without the quotes).
func jsonEscaped(v string, escapeHTML bool) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(escapeHTML)
	// Encoding a string cannot fail.
	_ = enc.Encode(v)
	out := strings.TrimSuffix(buf.String(), "\n")
	return out[1 : len(out)-1]
}

type scrubForm struct{ form, marker string }

// Scrubber replaces known secrets. It is safe for concurrent use.
type Scrubber struct {
	forms              []scrubForm // longest first
	short              int
	unparseableProxies int

	mu      sync.Mutex
	omitted map[string]int
}

// Stats returns the counters so far.
func (s *Scrubber) Stats() ScrubStats {
	if s == nil {
		return ScrubStats{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	om := make(map[string]int, len(s.omitted))
	for k, v := range s.omitted {
		om[k] = v
	}
	return ScrubStats{ShortSecretsNotScrubbed: s.short, UnparseableProxyURLs: s.unparseableProxies, OmittedPayloads: om}
}

func (s *Scrubber) countOmitted(marker string) {
	s.mu.Lock()
	s.omitted[marker]++
	s.mu.Unlock()
}

type scrubHit struct {
	start, end, rank int
}

// Scrub replaces every occurrence of every known form. Matches that overlap
// are replaced as one region, so no byte of any matched form survives; the
// region carries the marker of each secret involved, longest form first.
func (s *Scrubber) Scrub(text string) (string, error) {
	if s == nil {
		return "", ErrNoScrubber
	}
	if text == "" || len(s.forms) == 0 {
		return text, nil
	}
	var hits []scrubHit
	for i, f := range s.forms {
		for off := 0; off < len(text); {
			j := strings.Index(text[off:], f.form)
			if j < 0 {
				break
			}
			hits = append(hits, scrubHit{start: off + j, end: off + j + len(f.form), rank: i})
			off += j + 1
		}
	}
	if len(hits) == 0 {
		return text, nil
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].start != hits[j].start {
			return hits[i].start < hits[j].start
		}
		return hits[i].rank < hits[j].rank
	})
	var out strings.Builder
	pos := 0
	for i := 0; i < len(hits); {
		h := hits[i]
		end := h.end
		markers := []string{s.forms[h.rank].marker}
		i++
		for i < len(hits) && hits[i].start < end {
			// A match wholly inside the region adds no marker; a partial overlap does.
			if hits[i].end > end {
				end = hits[i].end
				if m := s.forms[hits[i].rank].marker; !containsString(markers, m) {
					markers = append(markers, m)
				}
			}
			i++
		}
		out.WriteString(text[pos:h.start])
		for _, m := range markers {
			out.WriteString(m)
		}
		pos = end
	}
	out.WriteString(text[pos:])
	return out.String(), nil
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Row returns the row as it may be exported: the payload scrubbed or replaced
// by a fixed marker, and the summary rebuilt from that payload. The stored
// summary is used (scrubbed) only when the payload is empty.
func (s *Scrubber) Row(r ActivityRow) (ActivityRow, error) {
	if s == nil {
		return ActivityRow{}, ErrNoScrubber
	}
	detail := r.Detail
	if marker := s.fixedMarker(r); marker != "" {
		detail = marker
		s.countOmitted(marker)
	} else {
		var err error
		if detail, err = s.Scrub(detail); err != nil {
			return ActivityRow{}, err
		}
	}
	out := r
	out.Detail = detail
	if detail == "" {
		sum, err := s.Scrub(r.Summary)
		if err != nil {
			return ActivityRow{}, err
		}
		out.Summary = sum
		return out, nil
	}
	out.Summary = rebuildSummary(r.Kind, r.Tool, detail)
	return out, nil
}

// fixedMarker returns the marker that replaces the whole payload of r, or "".
func (s *Scrubber) fixedMarker(r ActivityRow) string {
	if r.Detail == "" {
		return ""
	}
	switch {
	case r.Kind == "tool_use" && r.Tool == toolSaveTaskCredential:
		if _, ok := parseSaveInput(r.Detail); !ok {
			return OmitCredentialInput
		}
	case r.Kind == "tool_result" && r.Tool == toolGetFindingRetestCtxt:
		return OmitRetestContext
	case r.Kind == "tool_result" && r.Tool == toolListTaskCredentials:
		return OmitCredentialList
	case r.Kind == "tool_result" && r.Tool == toolGraphOverview:
		if _, ok := parseOverview(r.Detail); !ok {
			return OmitCredentialList
		}
	}
	return ""
}

// rebuildSummary applies the recorder's rule to an already scrubbed payload:
// first line, 200 characters; "<tool> <first line>" for tool uses.
func rebuildSummary(kind, tool, detail string) string {
	if kind == "tool_use" {
		return tool + " " + firstLineRunes(detail, summaryMax)
	}
	return firstLineRunes(detail, summaryMax)
}

func firstLineRunes(s string, max int) string {
	s = strings.TrimSpace(s)
	if before, _, found := strings.Cut(s, "\n"); found {
		s = before
	}
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max]) + "…"
	}
	return s
}
