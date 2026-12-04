package detect

import (
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
)

// Selection limits. Caps are in bytes of UTF-8 and are halved (never below minCap) when the fixed part alone does
// not fit the budget.
const (
	MaxBudgetBytes  = 144 << 10
	MinBudgetBytes  = 8 << 10
	MaxBindings     = 12
	MaxTraceSummary = 40
	MaxTraceDetails = 5
	maxHalvings     = 6
	minCap          = 256
	capSummary      = 2 << 10
	capEvidence     = 8 << 10
	capReport       = 8 << 10
	capAssets       = 4 << 10
	capReqHead      = 4 << 10
	capReqBody      = 4 << 10
	capRespHead     = 2 << 10
	capRespBody     = 2 << 10
	capTraceSummary = 100
	capTraceDetail  = 4 << 10
	capNotes        = 4000
)

// Budget returns the byte budget of a run: min(144 KiB, window tokens x 1.5), half the profile's window at three
// bytes per token. A window of zero or less means the default window and so the maximum budget.
func Budget(windowTokens int) int {
	if windowTokens <= 0 {
		return MaxBudgetBytes
	}
	b := windowTokens * 3 / 2
	if b > MaxBudgetBytes {
		b = MaxBudgetBytes
	}
	if b < MinBudgetBytes {
		b = MinBudgetBytes
	}
	return b
}

// FindingText is the fixed part of the input: finding fields from the snapshot.
type FindingText struct {
	Name, VulnClass, Severity, Status string
	Summary, Evidence, Report         string
}

// Binding is one bound exchange with the text the server read for it. Missing text means the evidence is gone
// (Gone) or the side was empty.
type Binding struct {
	Ref      TrafficRef
	ReqHead  string
	ReqBody  string
	RespHead string
	RespBody string
	Gone     bool // the evidence could not be read: omitted with reason evidence_gone
}

// TraceStep is one step of the worker trace of the finding's intent.
type TraceStep struct {
	ID      int64
	Summary string
	Detail  string
}

// Input is everything selection works on, loaded by the server from the frozen snapshot.
type Input struct {
	Finding  FindingText
	Assets   []Asset
	Routing  Routing
	Notes    string // the operator's notes; labelled as the operator's, outside the frames
	Bindings []Binding
	Trace    []TraceStep
	// TraceOmitted is the reason the trace is not part of the input ("no_task", "no_intent"), or "".
	TraceOmitted string
}

// OrderBindings returns the traffic of a snapshot in selection order: role (proof, verification, supporting,
// baseline), then position, then binding id. The server loads at most MaxBindings of them.
func OrderBindings(t []TrafficRef) []TrafficRef {
	out := append([]TrafficRef(nil), t...)
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := roleRank(out[i].Role), roleRank(out[j].Role)
		if ri != rj {
			return ri < rj
		}
		if out[i].Position != out[j].Position {
			return out[i].Position < out[j].Position
		}
		return out[i].BindingID < out[j].BindingID
	})
	return out
}

func roleRank(r string) int {
	switch r {
	case "proof":
		return 0
	case "verification":
		return 1
	case "supporting":
		return 2
	case "baseline":
		return 3
	}
	return 4
}

// selBinding is a binding under selection; each part may be cut, dropped or kept.
type selBinding struct {
	label   string
	b       Binding
	parts   [4]string // reqHead, reqBody, respHead, respBody after the caps
	avail   [4]int    // bytes available before the caps
	cut     [4]bool
	dropped [4]bool
	omitted string // reason when the whole binding is left out
}

const (
	pReqHead = iota
	pReqBody
	pRespHead
	pRespBody
)

type selTrace struct {
	step   TraceStep
	summ   string
	detail string
	hasSum bool
	hasDet bool
	cutDet bool
	over   bool // beyond the 40 summaries: never included
}

// Selected is the chosen input, ready to be rendered with a Framer.
type Selected struct {
	in       Input
	finding  [3]string // summary, evidence, report after the caps
	findAvl  [3]int
	findCut  [3]bool
	assets   string
	assetAvl int
	assetCut bool
	binds    []*selBinding
	trace    []*selTrace
	omitNote []string
	totals   struct{ bindingsAll, bindingsIn, stepsAll, stepsIn int }
	halvings int
	budget   int
	window   int
}

// Labels returns the binding labels code assigned, in order. Only included bindings have one.
func (s *Selected) Labels() []string {
	var out []string
	for _, b := range s.binds {
		if b.omitted == "" {
			out = append(out, b.label)
		}
	}
	return out
}

// ErrInputError is returned when the fixed part does not fit after the maximum number of halvings.
var ErrInputError = errors.New("input does not fit the budget after halving the caps")

// Select picks the input to the byte budget. Bytes are counted on the framed rendering, so a body of repeated
// marker stems (which neutralising makes longer) cannot exceed it. Items are removed in the documented order
// until the rendering fits; the fixed part and the heads of proof bindings are never removed, their caps are
// halved instead, at most six times. windowTokens only goes into the manifest.
func Select(in Input, budget, windowTokens int, f Framer) (*Selected, Manifest, error) {
	for h := 0; h <= maxHalvings; h++ {
		s := build(in, h, budget, windowTokens)
		if s.fit(f) {
			return s, s.manifest(f), nil
		}
	}
	s := build(in, maxHalvings, budget, windowTokens)
	return nil, s.manifest(f), ErrInputError
}

func capOf(base, halvings int) int {
	c := base >> halvings
	if c < minCap {
		c = minCap
	}
	return c
}

func cutStr(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	cut := max
	for cut > 0 && !isRuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }

func build(in Input, h, budget, windowTokens int) *Selected {
	s := &Selected{in: in, halvings: h, budget: budget, window: windowTokens}
	for i, v := range []struct {
		t   string
		cap int
	}{{in.Finding.Summary, capSummary}, {in.Finding.Evidence, capEvidence}, {in.Finding.Report, capReport}} {
		s.findAvl[i] = len(v.t)
		s.finding[i], s.findCut[i] = cutStr(v.t, capOf(v.cap, h))
	}
	assets := in.Assets
	if len(assets) > MaxRoutingAssets {
		assets = assets[:MaxRoutingAssets]
	}
	raw, _ := json.Marshal(assets)
	s.assetAvl = len(raw)
	var cut bool
	s.assets, cut = cutStr(string(raw), capOf(capAssets, h))
	s.assetCut = cut
	s.totals.bindingsAll = len(in.Bindings)
	for i, b := range in.Bindings {
		sb := &selBinding{b: b}
		if i >= MaxBindings {
			sb.omitted = "over_limit"
		} else if b.Gone {
			sb.omitted = "evidence_gone"
		}
		for p, t := range [4]string{b.ReqHead, b.ReqBody, b.RespHead, b.RespBody} {
			base := [4]int{capReqHead, capReqBody, capRespHead, capRespBody}[p]
			sb.avail[p] = len(t)
			sb.parts[p], sb.cut[p] = cutStr(t, capOf(base, h))
		}
		s.binds = append(s.binds, sb)
	}
	n := 0
	for _, sb := range s.binds {
		if sb.omitted == "" {
			n++
			sb.label = "b" + strconv.Itoa(n)
		}
	}
	s.totals.stepsAll = len(in.Trace)
	for i, st := range in.Trace {
		t := &selTrace{step: st}
		if i < MaxTraceSummary {
			t.summ, _ = cutStr(oneLine(st.Summary), capTraceSummary)
			t.hasSum = true
		} else {
			t.over = true
		}
		s.trace = append(s.trace, t)
	}
	s.pickTraceDetails(h)
	return s
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// pickTraceDetails gives full detail to at most five steps whose text names a host or path of an included binding.
func (s *Selected) pickTraceDetails(h int) {
	var needles []string
	for _, sb := range s.binds {
		if sb.omitted != "" {
			continue
		}
		host, path := hostPath(sb.b.Ref.URL)
		for _, n := range []string{host, path} {
			if len(n) >= 3 && n != "/" {
				needles = append(needles, n)
			}
		}
	}
	if len(needles) == 0 {
		return
	}
	picked := 0
	for _, t := range s.trace {
		if picked >= MaxTraceDetails {
			break
		}
		text := t.step.Summary + "\n" + t.step.Detail
		for _, n := range needles {
			if strings.Contains(text, n) {
				t.detail, t.cutDet = cutStr(t.step.Detail, capOf(capTraceDetail, h))
				t.hasDet = t.detail != ""
				if t.hasDet {
					picked++
				}
				break
			}
		}
	}
}

func hostPath(u string) (host, path string) {
	rest := u
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		host, path = rest[:i], rest[i:]
		if j := strings.IndexAny(path, "?#"); j >= 0 {
			path = path[:j]
		}
	} else {
		host = rest
	}
	return host, path
}

// fit removes items in the documented order until the rendering fits. It reports false when the items that may
// never be removed exceed the budget.
func (s *Selected) fit(f Framer) bool {
	steps := []func() bool{
		func() bool { // 1. trace details, last first
			for i := len(s.trace) - 1; i >= 0; i-- {
				if s.trace[i].hasDet {
					s.trace[i].hasDet = false
					return true
				}
			}
			return false
		},
		func() bool { // 2. trace summaries, last first
			for i := len(s.trace) - 1; i >= 0; i-- {
				if s.trace[i].hasSum {
					s.trace[i].hasSum = false
					return true
				}
			}
			return false
		},
	}
	// 3. response body prefixes: baseline, supporting, verification, proof.
	for _, role := range []string{"baseline", "supporting", "verification", "proof"} {
		steps = append(steps, s.dropPart(role, pRespBody))
	}
	steps = append(steps, s.dropWhole("baseline"), s.dropWhole("supporting"))
	for _, role := range []string{"baseline", "supporting", "verification", "proof"} {
		steps = append(steps, s.dropPart(role, pReqBody))
	}
	steps = append(steps, s.dropWhole("verification"))
	for _, step := range steps {
		for len(s.Render(f)) > s.budget {
			if !step() {
				break
			}
		}
		if len(s.Render(f)) <= s.budget {
			return true
		}
	}
	return len(s.Render(f)) <= s.budget
}

// dropPart removes the part p of the last binding of the role that still has it.
func (s *Selected) dropPart(role string, p int) func() bool {
	return func() bool {
		for i := len(s.binds) - 1; i >= 0; i-- {
			b := s.binds[i]
			if b.omitted == "" && b.b.Ref.Role == role && !b.dropped[p] && b.parts[p] != "" {
				b.dropped[p] = true
				return true
			}
		}
		return false
	}
}

// dropWhole leaves out the last included binding of the role.
func (s *Selected) dropWhole(role string) func() bool {
	return func() bool {
		for i := len(s.binds) - 1; i >= 0; i-- {
			b := s.binds[i]
			if b.omitted == "" && b.b.Ref.Role == role {
				b.omitted = "budget"
				return true
			}
		}
		return false
	}
}

// Render renders the data sections, framed, in a fixed order. The count of bytes the budget applies to is the
// length of this text.
func (s *Selected) Render(f Framer) string {
	var sb strings.Builder
	line := func(k, v string) {
		sb.WriteString(k)
		sb.WriteString(": ")
		sb.WriteString(v)
		sb.WriteString("\n")
	}
	fnd := s.in.Finding
	sb.WriteString(f.Wrap("finding", "name: "+fnd.Name+"\nclass: "+fnd.VulnClass+"\nseverity: "+fnd.Severity+"\nstatus: "+fnd.Status))
	sb.WriteString("\n")
	for i, name := range []string{"finding_summary", "finding_evidence", "finding_report"} {
		if s.finding[i] != "" {
			sb.WriteString(f.Wrap(name, s.finding[i]))
			sb.WriteString("\n")
		}
	}
	if s.assets != "" && s.assets != "null" {
		sb.WriteString(f.Wrap("assets", s.assets))
		sb.WriteString("\n")
	}
	for _, b := range s.binds {
		if b.omitted != "" {
			continue
		}
		hdr := "label: " + b.label + "\nrole: " + b.b.Ref.Role + "\nmethod: " + b.b.Ref.Method + "\nurl: " + b.b.Ref.URL + "\nstatus: " + strconv.Itoa(b.b.Ref.Status)
		sb.WriteString(f.Wrap("traffic_"+b.label, hdr))
		sb.WriteString("\n")
		for p, name := range []string{"request_head", "request_body", "response_head", "response_body"} {
			if b.dropped[p] || b.parts[p] == "" {
				continue
			}
			sb.WriteString(f.Wrap(b.label+"_"+name, b.parts[p]))
			sb.WriteString("\n")
		}
	}
	for _, t := range s.trace {
		if t.hasSum {
			sb.WriteString(f.Wrap("trace_step_"+strconv.FormatInt(t.step.ID, 10), t.summ))
			sb.WriteString("\n")
		}
		if t.hasDet {
			sb.WriteString(f.Wrap("trace_detail_"+strconv.FormatInt(t.step.ID, 10), t.detail))
			sb.WriteString("\n")
		}
	}
	nb, ns := 0, 0
	for _, b := range s.binds {
		if b.omitted == "" {
			nb++
		}
	}
	for _, t := range s.trace {
		if t.hasSum {
			ns++
		}
	}
	line("totals", "bindings "+strconv.Itoa(nb)+" of "+strconv.Itoa(len(s.binds))+"; trace steps "+strconv.Itoa(ns)+" of "+strconv.Itoa(len(s.trace)))
	return sb.String()
}

// ---- manifest -------------------------------------------------------------------------------------------------

// ManifestItem is one line of the content-free manifest: kind, a label or id, sizes and what was done.
type ManifestItem struct {
	Kind      string `json:"kind"`
	Ref       string `json:"ref"`
	Bytes     int    `json:"bytes"`
	Available int    `json:"available"`
	Truncated bool   `json:"truncated,omitempty"`
	Omitted   bool   `json:"omitted,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// Manifest records what the selection did, without any content.
type Manifest struct {
	Budget        int            `json:"budget"`
	WindowTokens  int            `json:"window_tokens"`
	Halvings      int            `json:"halvings"`
	RenderedBytes int            `json:"rendered_bytes"`
	BindingsIn    int            `json:"bindings_included"`
	BindingsAll   int            `json:"bindings_total"`
	StepsIn       int            `json:"trace_steps_included"`
	StepsAll      int            `json:"trace_steps_total"`
	TraceOmitted  string         `json:"trace_omitted,omitempty"`
	Items         []ManifestItem `json:"items"`
}

func (s *Selected) manifest(f Framer) Manifest {
	m := Manifest{Budget: s.budget, WindowTokens: s.window, Halvings: s.halvings, RenderedBytes: len(s.Render(f)),
		BindingsAll: len(s.binds), StepsAll: len(s.trace), TraceOmitted: s.in.TraceOmitted, Items: []ManifestItem{}}
	for i, name := range []string{"summary", "evidence", "report"} {
		m.Items = append(m.Items, ManifestItem{Kind: "finding", Ref: name, Bytes: len(s.finding[i]), Available: s.findAvl[i], Truncated: s.findCut[i]})
	}
	m.Items = append(m.Items, ManifestItem{Kind: "assets", Ref: "assets", Bytes: len(s.assets), Available: s.assetAvl, Truncated: s.assetCut})
	for i, b := range s.binds {
		ref := b.label
		if ref == "" {
			ref = "binding#" + strconv.FormatInt(b.b.Ref.BindingID, 10)
			if b.b.Ref.BindingID == 0 {
				ref = "binding@" + strconv.Itoa(i)
			}
		}
		if b.omitted != "" {
			m.Items = append(m.Items, ManifestItem{Kind: "binding", Ref: ref, Available: b.avail[0] + b.avail[1] + b.avail[2] + b.avail[3], Omitted: true, Reason: b.omitted})
			continue
		}
		m.BindingsIn++
		for p, name := range []string{"request_head", "request_body", "response_head", "response_body"} {
			it := ManifestItem{Kind: "binding_part", Ref: b.label + ":" + name, Bytes: len(b.parts[p]), Available: b.avail[p], Truncated: b.cut[p]}
			if b.dropped[p] {
				it.Bytes, it.Omitted, it.Reason = 0, true, "budget"
			}
			m.Items = append(m.Items, it)
		}
	}
	for _, t := range s.trace {
		if t.hasSum {
			m.StepsIn++
		}
		it := ManifestItem{Kind: "trace_step", Ref: strconv.FormatInt(t.step.ID, 10), Bytes: len(t.summ), Available: len(oneLine(t.step.Summary))}
		if !t.hasSum {
			it.Bytes, it.Omitted = 0, true
			it.Reason = "budget"
			if t.over {
				it.Reason = "over_limit"
			}
		}
		m.Items = append(m.Items, it)
		if t.detail != "" {
			d := ManifestItem{Kind: "trace_detail", Ref: strconv.FormatInt(t.step.ID, 10), Bytes: len(t.detail), Available: len(t.step.Detail), Truncated: t.cutDet}
			if !t.hasDet {
				d.Bytes, d.Omitted, d.Reason = 0, true, "budget"
			}
			m.Items = append(m.Items, d)
		}
	}
	return m
}

// JSON renders the manifest.
func (m Manifest) JSON() json.RawMessage {
	raw, _ := json.Marshal(m)
	return raw
}
