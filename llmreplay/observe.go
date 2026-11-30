package llmreplay

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
)

// Observations are sizes, counts, names and stamps. They never hold a request
// or response body, a header value or a prompt text (nothing here reads one
// into a field), so a report built from them cannot leak one.

// Sections are the byte measures of one request body, as the adapter sent it.
// System, Messages, ToolSchema and ToolResults partition what the sections
// cover; Total is the whole body.
type Sections struct {
	Total       int
	System      int
	Messages    int
	ToolSchema  int
	ToolResults int
}

var errNotJSON = errors.New("llmreplay: request is not valid JSON")

// MeasureRequest measures a request body: the system section, the messages
// without the tool results, the tool schemas and the tool-result blocks.
// OpenAI tool results are the messages of role tool; Anthropic tool results
// are the tool_result blocks of the messages. It reads sizes only and its
// errors never repeat the body.
func MeasureRequest(dialect string, body []byte) (Sections, error) {
	sec := Sections{Total: len(body)}
	switch dialect {
	case dialectOpenAIChat:
		var in struct {
			Messages []json.RawMessage `json:"messages"`
			Tools    json.RawMessage   `json:"tools"`
		}
		if err := json.Unmarshal(body, &in); err != nil {
			return Sections{}, errNotJSON
		}
		sec.ToolSchema = len(in.Tools)
		for _, m := range in.Messages {
			var h struct {
				Role string `json:"role"`
			}
			if err := json.Unmarshal(m, &h); err != nil {
				return Sections{}, errNotJSON
			}
			switch h.Role {
			case "system", "developer":
				sec.System += len(m)
			case "tool":
				sec.ToolResults += len(m)
			default:
				sec.Messages += len(m)
			}
		}
	case dialectAnthropicMessages:
		var in struct {
			System   json.RawMessage   `json:"system"`
			Messages []json.RawMessage `json:"messages"`
			Tools    json.RawMessage   `json:"tools"`
		}
		if err := json.Unmarshal(body, &in); err != nil {
			return Sections{}, errNotJSON
		}
		sec.System = len(in.System)
		sec.ToolSchema = len(in.Tools)
		for _, m := range in.Messages {
			sec.Messages += len(m)
			var h struct {
				Content json.RawMessage `json:"content"`
			}
			if err := json.Unmarshal(m, &h); err != nil {
				return Sections{}, errNotJSON
			}
			if t := bytes.TrimSpace(h.Content); len(t) == 0 || t[0] != '[' {
				continue
			}
			var blocks []json.RawMessage
			if err := json.Unmarshal(h.Content, &blocks); err != nil {
				return Sections{}, errNotJSON
			}
			for _, b := range blocks {
				var bh struct {
					Type string `json:"type"`
				}
				if err := json.Unmarshal(b, &bh); err != nil {
					return Sections{}, errNotJSON
				}
				if bh.Type == "tool_result" {
					sec.ToolResults += len(b)
					sec.Messages -= len(b)
				}
			}
		}
	default:
		return Sections{}, errors.New("llmreplay: unknown dialect")
	}
	return sec, nil
}

// Answered reports whether the exchange was a plain answer (HTTP 200, no fault).
func (e Exchange) Answered() bool { return e.Status == 200 && e.Fault == "" }

// ExchangeSummary is one exchange without arrival number or timing. It holds
// no string taken from the request (the model name and the tool names are
// reduced to a size and a count), so a request cannot put text into a report.
type ExchangeSummary struct {
	Step         int        `json:"step"`
	Status       int        `json:"status"`
	Fault        string     `json:"fault,omitempty"`
	Dialect      string     `json:"dialect"`
	Stream       bool       `json:"stream"`
	BodyBytes    int        `json:"body_bytes"`
	Messages     int        `json:"messages"`
	Tools        int        `json:"tools"`
	ModelBytes   int        `json:"model_bytes"`
	CacheMarkers int        `json:"cache_markers"`
	UsageMode    string     `json:"usage_mode"`
	Usage        *StepUsage `json:"usage"`
}

// LaneSummary is the summary of one lane ("*" is the run total, "(unmatched)"
// the requests no lane took).
type LaneSummary struct {
	Lane      string            `json:"lane"`
	Requests  int               `json:"requests"`
	WireTotal int               `json:"wire_total"`
	WireMax   int               `json:"wire_max"`
	Statuses  map[string]int    `json:"statuses"`
	Faults    map[string]int    `json:"faults"`
	Exchanges []ExchangeSummary `json:"exchanges"`
}

// Summary is the deterministic summary of a run: lanes sorted by name, the
// unmatched requests, then the total. Within a lane, exchanges are sorted by
// step and content, never by arrival, and nothing in it is a time.
type Summary struct {
	Lanes []LaneSummary `json:"lanes"`
}

const (
	unmatchedLane = "(unmatched)"
	totalLane     = "*"
)

func newLaneSummary(name string) *LaneSummary {
	return &LaneSummary{Lane: name, Statuses: map[string]int{}, Faults: map[string]int{}, Exchanges: []ExchangeSummary{}}
}

func (l *LaneSummary) add(e Exchange) {
	l.Requests++
	l.WireTotal += e.BodyBytes
	l.WireMax = max(l.WireMax, e.BodyBytes)
	l.Statuses[strconv.Itoa(e.Status)]++
	if e.Fault != "" {
		l.Faults[e.Fault]++
	}
}

// Summarize builds the summary of a list of exchanges.
func Summarize(ex []Exchange) Summary {
	lanes := map[string]*LaneSummary{}
	total := newLaneSummary(totalLane)
	for _, e := range ex {
		name := e.Lane
		if name == "" {
			name = unmatchedLane
		}
		l := lanes[name]
		if l == nil {
			l = newLaneSummary(name)
			lanes[name] = l
		}
		l.add(e)
		total.add(e)
		es := ExchangeSummary{
			Step: e.Step, Status: e.Status, Fault: e.Fault, Dialect: e.Dialect, Stream: e.Stream,
			BodyBytes: e.BodyBytes, Messages: e.Messages, Tools: e.Tools, ModelBytes: len(e.Model),
			CacheMarkers: len(e.CacheMarkers), UsageMode: e.UsageMode,
		}
		if e.Usage != nil {
			u := *e.Usage
			es.Usage = &u
		}
		l.Exchanges = append(l.Exchanges, es)
	}
	var names []string
	for n := range lanes {
		if n != unmatchedLane {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	if lanes[unmatchedLane] != nil {
		names = append(names, unmatchedLane)
	}
	var s Summary
	for _, n := range names {
		l := lanes[n]
		keys := make([]string, len(l.Exchanges))
		for i, e := range l.Exchanges {
			b, _ := json.Marshal(e) // plain data: cannot fail
			keys[i] = string(b)
		}
		idx := make([]int, len(keys))
		for i := range idx {
			idx[i] = i
		}
		sort.SliceStable(idx, func(i, j int) bool {
			a, b := l.Exchanges[idx[i]], l.Exchanges[idx[j]]
			if a.Step != b.Step {
				return a.Step < b.Step
			}
			return keys[idx[i]] < keys[idx[j]]
		})
		sorted := make([]ExchangeSummary, len(idx))
		for i, k := range idx {
			sorted[i] = l.Exchanges[k]
		}
		l.Exchanges = sorted
		s.Lanes = append(s.Lanes, *l)
	}
	s.Lanes = append(s.Lanes, *total)
	return s
}

// JSON is the canonical encoding of the summary.
func (s Summary) JSON() ([]byte, error) { return json.Marshal(s) }

// Digest is the SHA-256 of the canonical encoding, in hex; empty when the
// summary cannot be encoded.
func (s Summary) Digest() string {
	b, err := s.JSON()
	if err != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Summary returns the summary of the server's exchanges so far.
func (s *Server) Summary() Summary { return Summarize(s.Exchanges()) }

// ObservedUsage builds the usage cells of a replay row from what the server put
// on the wire. The server knows what it sent, so absent (no usage object) and
// reported_zero (a usage object of zeros) stay apart here although llm_usage
// stores zeros for both. A hand-written (scripted) fixture reports no provider
// tokens: its numbers are fixture_usage. A recorded fixture's numbers are a past
// provider report: provider_reported_recorded when recordedApplicable (the run's
// request digest equals the recorded one), recorded_not_applicable otherwise.
func ObservedUsage(ex []Exchange, recordedApplicable bool) (provider RowUsage, fixture *RowUsage, err error) {
	if len(ex) == 0 {
		return RowUsage{}, nil, errors.New("llmreplay: no exchanges to take usage from")
	}
	mode := ex[0].UsageMode
	var sum StepUsage
	answered := 0
	for _, e := range ex {
		if e.UsageMode != mode {
			return RowUsage{}, nil, errors.New("llmreplay: the exchanges carry more than one usage mode")
		}
		if !e.Answered() {
			continue
		}
		answered++
		switch mode {
		case "absent":
			if e.Usage != nil {
				return RowUsage{}, nil, errors.New("llmreplay: an answer in usage mode absent carried a usage object")
			}
		case "reported_zero":
			if e.Usage == nil || *e.Usage != (StepUsage{}) {
				return RowUsage{}, nil, errors.New("llmreplay: an answer in usage mode reported_zero did not carry a usage object of zeros")
			}
		case "scripted", "recorded":
			if e.Usage != nil {
				sum.Input += e.Usage.Input
				sum.Output += e.Usage.Output
				sum.CacheRead += e.Usage.CacheRead
				sum.CacheWrite += e.Usage.CacheWrite
			}
		}
	}
	all := func(c Count) RowUsage { return RowUsage{Input: c, Output: c, CacheRead: c, CacheWrite: c} }
	switch mode {
	case "absent":
		return all(Absent()), nil, nil
	case "reported_zero":
		if answered == 0 {
			return RowUsage{}, nil, errors.New("llmreplay: no answer was served, so usage mode reported_zero was not observed")
		}
		return all(ReportedZero()), nil, nil
	case "scripted":
		return all(Absent()), &RowUsage{Input: Scripted(sum.Input), Output: Scripted(sum.Output), CacheRead: Scripted(sum.CacheRead), CacheWrite: Scripted(sum.CacheWrite)}, nil
	case "recorded":
		if !recordedApplicable {
			return all(RecordedNotApplicable()), nil, nil
		}
		return RowUsage{Input: ProviderRecorded(sum.Input), Output: ProviderRecorded(sum.Output), CacheRead: ProviderRecorded(sum.CacheRead), CacheWrite: ProviderRecorded(sum.CacheWrite)}, nil, nil
	}
	return RowUsage{}, nil, fmt.Errorf("llmreplay: unknown usage mode %q", mode)
}
