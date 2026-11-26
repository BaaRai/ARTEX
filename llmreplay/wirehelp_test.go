package llmreplay

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Helpers for the wire tests. They read what the server writes the way the
// adapters of the SDK read it (S0 item A): the same SSE line rules, the same
// frame structs, the same assembly of tool-call fragments. They are a model of
// the adapters, not the adapters; the harness tests through the real adapters
// check the same behaviour against the real code.

// recTB records failures instead of failing the test, so a test can assert
// that a check reports.
type recTB struct{ msgs []string }

func (r *recTB) Helper() {}
func (r *recTB) Errorf(format string, args ...any) {
	r.msgs = append(r.msgs, fmt.Sprintf(format, args...))
}

const (
	pathOpenAI    = "/v1/chat/completions"
	pathAnthropic = "/v1/messages"
)

func loadFixture(t *testing.T, doc string) *Fixture {
	t.Helper()
	f, err := Load([]byte(doc))
	if err != nil {
		t.Fatalf("fixture does not load: %v", err)
	}
	if vs := Lint(f); len(vs) > 0 {
		t.Fatalf("fixture is not safe: %v", &LintError{Violations: vs})
	}
	return f
}

func newServer(t *testing.T, doc string, mods ...func(*Config)) *Server {
	t.Helper()
	cfg := Config{Fixture: loadFixture(t, doc), SessionHeader: "X-Session"}
	for _, m := range mods {
		m(&cfg)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return s
}

// fixtureDoc builds a fixture document around the given lanes.
func fixtureDoc(dialect, usageMode string, lanes ...string) string {
	return `{"schema":"artex.llmreplay/v1","id":"wire-test","description":"wire test","provenance":{"kind":"synthetic"},` +
		`"dialect":` + dialect + `,"usage":{"mode":"` + usageMode + `"},"tools_allowed":["list_facts","node_detail","record_fact"],` +
		`"lanes":[` + strings.Join(lanes, ",") + `]}`
}

func laneDoc(name, match string, perSession bool, onExhausted string, steps ...string) string {
	ex := ""
	if onExhausted != "" {
		ex = `,"on_exhausted":"` + onExhausted + `"`
	}
	return fmt.Sprintf(`{"name":%q,"match":%s,"per_session":%v%s,"steps":[%s]}`, name, match, perSession, ex, strings.Join(steps, ","))
}

func textStep(text string, usage string) string {
	u := ""
	if usage != "" {
		u = `,"usage":` + usage
	}
	return `{"respond":{"text":` + mustJSON(text) + `,"stop":"end_turn"}` + u + `}`
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// request bodies as the adapters build them

func oaBody(stream bool, system, user string, tools ...string) string {
	m := map[string]any{
		"model": "model-x", "stream": stream,
		"messages": []any{map[string]any{"role": "system", "content": system}, map[string]any{"role": "user", "content": user}},
	}
	if stream {
		m["stream_options"] = map[string]any{"include_usage": true}
	}
	if len(tools) > 0 {
		var ts []any
		for _, n := range tools {
			ts = append(ts, map[string]any{"type": "function", "function": map[string]any{"name": n, "description": "d", "parameters": map[string]any{"type": "object"}}})
		}
		m["tools"] = ts
	}
	return mustJSON(m)
}

func anBody(stream bool, system, user string, tools ...string) string {
	m := map[string]any{
		"model": "model-x", "stream": stream, "max_tokens": 100,
		"system":   []any{map[string]any{"type": "text", "text": system}},
		"messages": []any{map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": user}}}},
	}
	if len(tools) > 0 {
		var ts []any
		for _, n := range tools {
			ts = append(ts, map[string]any{"name": n, "description": "d", "input_schema": map[string]any{"type": "object"}})
		}
		m["tools"] = ts
	}
	return mustJSON(m)
}

// do sends a request straight into the handler from a loopback peer.
func do(t *testing.T, h http.Handler, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	return doFrom(t, h, "127.0.0.1:50000", "127.0.0.1:8080", path, body, hdr)
}

func doFrom(t *testing.T, h http.Handler, remote, host, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "http://"+host+path, strings.NewReader(body))
	req.RemoteAddr = remote
	req.Host = host
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func session(id string) map[string]string { return map[string]string{"X-Session": id} }

// ---- SSE and frames, as the adapters read them

type sseMsg struct{ event, data string }

// parseSSE follows sse.go: "event:" sets the event, "data:" lines are joined,
// a blank line ends a message, other lines are ignored.
func parseSSE(body string) []sseMsg {
	var out []sseMsg
	var event string
	var buf []string
	flush := func() {
		if len(buf) > 0 || event != "" {
			out = append(out, sseMsg{event, strings.Join(buf, "\n")})
		}
		event, buf = "", nil
	}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "event:"):
			event = strings.TrimSpace(line[len("event:"):])
		case strings.HasPrefix(line, "data:"):
			buf = append(buf, strings.TrimPrefix(line[len("data:"):], " "))
		}
	}
	flush()
	return out
}

type toolOut struct{ id, name, args string }

type usageOut struct{ in, out, cacheRead, cacheWrite int64 }

// streamResult is what an adapter hands up after a stream: the assembled
// message and the facts the tests check about the wire.
type streamResult struct {
	text, thinking string
	tools          []toolOut
	stop           string
	usage          *usageOut
	done           bool // [DONE] (OpenAI) or message_stop (Anthropic) seen
	skipped        int  // frames that were not valid JSON
	messages       int
}

func mapOpenAIFinish(r string) string {
	switch r {
	case "tool_calls":
		return "tool_use"
	case "stop":
		return "end_turn"
	case "length":
		return "max_tokens"
	}
	return r
}

// decodeOpenAIStream follows openai.go parseOpenAIFrame and the accumulator.
func decodeOpenAIStream(body string) streamResult {
	var res streamResult
	started := map[int]bool{}
	for _, m := range parseSSE(body) {
		res.messages++
		data := strings.TrimSpace(m.data)
		if data == "" {
			continue
		}
		if data == "[DONE]" {
			res.done = true
			break
		}
		var f struct {
			Choices []struct {
				Delta struct {
					Content          string `json:"content"`
					ReasoningContent string `json:"reasoning_content"`
					ToolCalls        []struct {
						ID       string `json:"id"`
						Index    int    `json:"index"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
				FinishReason string `json:"finish_reason"`
			} `json:"choices"`
			Usage *struct {
				PromptTokens        int64 `json:"prompt_tokens"`
				CompletionTokens    int64 `json:"completion_tokens"`
				PromptTokensDetails struct {
					CachedTokens int64 `json:"cached_tokens"`
				} `json:"prompt_tokens_details"`
			} `json:"usage"`
		}
		if err := json.Unmarshal([]byte(data), &f); err != nil {
			res.skipped++
			continue
		}
		if f.Usage != nil {
			res.usage = &usageOut{in: f.Usage.PromptTokens, out: f.Usage.CompletionTokens, cacheRead: f.Usage.PromptTokensDetails.CachedTokens}
		}
		if len(f.Choices) == 0 {
			continue
		}
		ch := f.Choices[0]
		res.thinking += ch.Delta.ReasoningContent
		res.text += ch.Delta.Content
		for _, tc := range ch.Delta.ToolCalls {
			if !started[tc.Index] && (tc.ID != "" || tc.Function.Name != "") {
				started[tc.Index] = true
				res.tools = append(res.tools, toolOut{id: tc.ID, name: tc.Function.Name})
			}
			if tc.Function.Arguments != "" && len(res.tools) > 0 {
				res.tools[len(res.tools)-1].args += tc.Function.Arguments
			}
		}
		if ch.FinishReason != "" {
			res.stop = mapOpenAIFinish(ch.FinishReason)
		}
	}
	return res
}

// doer sends a request over a real connection.
type doer func(*http.Request) (*http.Response, error)

// tcpDo returns a function that sends requests over TCP, each on a fresh
// connection, with the given timeout (0: none).
func tcpDo(t *testing.T, timeout time.Duration) doer {
	t.Helper()
	ts := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(ts.Close)
	c := *ts.Client()
	c.Timeout = timeout
	tr := ts.Client().Transport.(*http.Transport).Clone()
	tr.DisableKeepAlives = true
	c.Transport = tr
	return c.Do
}

// jsonEqual reports whether two JSON texts hold the same value.
func jsonEqual(a, b string) bool {
	var x, y any
	if json.Unmarshal([]byte(a), &x) != nil || json.Unmarshal([]byte(b), &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}
