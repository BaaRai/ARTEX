package llmreplay

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type anFrame struct {
	Type         string `json:"type"`
	ContentBlock struct {
		Type string `json:"type"`
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"content_block"`
	Delta struct {
		Type        string `json:"type"`
		Text        string `json:"text"`
		PartialJSON string `json:"partial_json"`
		Thinking    string `json:"thinking"`
		Signature   string `json:"signature"`
		StopReason  string `json:"stop_reason"`
	} `json:"delta"`
	Usage   *anUsageIn `json:"usage"`
	Message struct {
		Usage *anUsageIn `json:"usage"`
	} `json:"message"`
}

type anUsageIn struct {
	InputTokens              int64 `json:"input_tokens"`
	OutputTokens             int64 `json:"output_tokens"`
	CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
	CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
}

// norm is anthropicUsage.norm: the input the host sees includes the cache.
func (u anUsageIn) norm() usageOut {
	return usageOut{in: u.InputTokens + u.CacheReadInputTokens + u.CacheCreationInputTokens, out: u.OutputTokens, cacheRead: u.CacheReadInputTokens, cacheWrite: u.CacheCreationInputTokens}
}

// decodeAnthropicStream follows parseAnthropicFrame, the accumulator and
// Usage.MergeEcho.
func decodeAnthropicStream(body string) (res streamResult, events []string) {
	var usage usageOut
	haveUsage := false
	for _, m := range parseSSE(body) {
		res.messages++
		if m.data == "" {
			continue
		}
		var f anFrame
		if err := json.Unmarshal([]byte(m.data), &f); err != nil {
			res.skipped++
			continue
		}
		events = append(events, m.event+"/"+f.Type)
		switch f.Type {
		case "message_start":
			if f.Message.Usage != nil {
				u := f.Message.Usage.norm()
				u.out = 0
				usage.in, usage.cacheRead, usage.cacheWrite = u.in, u.cacheRead, u.cacheWrite
				haveUsage = true
			}
		case "content_block_start":
			if f.ContentBlock.Type == "tool_use" {
				res.tools = append(res.tools, toolOut{id: f.ContentBlock.ID, name: f.ContentBlock.Name})
			}
		case "content_block_delta":
			switch f.Delta.Type {
			case "text_delta":
				res.text += f.Delta.Text
			case "thinking_delta":
				res.thinking += f.Delta.Thinking
			case "input_json_delta":
				if len(res.tools) > 0 {
					res.tools[len(res.tools)-1].args += f.Delta.PartialJSON
				}
			}
		case "message_delta":
			if f.Delta.StopReason != "" {
				res.stop = f.Delta.StopReason
			}
			if f.Usage != nil {
				u := f.Usage.norm()
				usage.out += u.out
				usage.in = max(usage.in, u.in)
				usage.cacheRead = max(usage.cacheRead, u.cacheRead)
				usage.cacheWrite = max(usage.cacheWrite, u.cacheWrite)
				haveUsage = true
			}
		case "message_stop":
			res.done = true
		}
	}
	if haveUsage {
		res.usage = &usage
	}
	return res, events
}

// anText decodes a non-streaming Anthropic answer the way parseAnthropicResponse does.
func anText(t *testing.T, body string) (text, thinking, stop string, usage *usageOut, tools []toolOut) {
	t.Helper()
	var r struct {
		Type    string `json:"type"`
		Content []struct {
			Type      string          `json:"type"`
			Text      string          `json:"text"`
			Thinking  string          `json:"thinking"`
			Signature string          `json:"signature"`
			ID        string          `json:"id"`
			Name      string          `json:"name"`
			Input     json.RawMessage `json:"input"`
		} `json:"content"`
		StopReason string     `json:"stop_reason"`
		Usage      *anUsageIn `json:"usage"`
	}
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatalf("answer is not JSON: %v", err)
	}
	if r.Type != "message" {
		t.Fatalf("type = %q", r.Type)
	}
	for _, b := range r.Content {
		switch b.Type {
		case "text":
			text += b.Text
		case "thinking":
			thinking += b.Thinking
			if b.Signature == "" {
				t.Error("a thinking block needs a signature")
			}
		case "tool_use":
			tools = append(tools, toolOut{b.ID, b.Name, string(b.Input)})
		default:
			t.Errorf("unexpected block type %q", b.Type)
		}
	}
	if r.Usage != nil {
		u := r.Usage.norm()
		usage = &u
	}
	return text, thinking, r.StopReason, usage, tools
}

func TestAnthropicNonStreamAnswerShape(t *testing.T) {
	s := newServer(t, fullFixture(`"anthropic-messages"`, "scripted", `{"input":1500,"output":55,"cache_read":1000,"cache_write":200}`))
	rec := do(t, s, pathAnthropic, anBody(false, "sys", "go", "list_facts", "node_detail"), session("exp1-worker-i1"))
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("status %d content type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	body := respBody(t, rec)
	text, thinking, stop, usage, tools := anText(t, body)
	if text != "Looking at the facts." || thinking != "think it over" || stop != "tool_use" {
		t.Fatalf("text %q thinking %q stop %q", text, thinking, stop)
	}
	if len(tools) != 2 || tools[0].name != "list_facts" || tools[1].name != "node_detail" || tools[0].id == tools[1].id || tools[0].id == "" {
		t.Fatalf("tools = %+v", tools)
	}
	if !jsonEqual(tools[0].args, `{}`) || !jsonEqual(tools[1].args, `{"id":7,"note":"a \"quoted\" <note> & more"}`) {
		t.Fatalf("tool inputs: %q %q", tools[0].args, tools[1].args)
	}
	// The adapter adds the cache fields back into the input it reports, so the
	// wire input_tokens is the fresh part and the host sees the scripted total.
	var raw struct {
		Usage anUsageIn `json:"usage"`
	}
	if err := json.Unmarshal([]byte(body), &raw); err != nil {
		t.Fatal(err)
	}
	if raw.Usage.InputTokens != 300 || raw.Usage.CacheReadInputTokens != 1000 || raw.Usage.CacheCreationInputTokens != 200 || raw.Usage.OutputTokens != 55 {
		t.Fatalf("wire usage = %+v", raw.Usage)
	}
	if usage == nil || *usage != (usageOut{in: 1500, out: 55, cacheRead: 1000, cacheWrite: 200}) {
		t.Fatalf("usage the host sees = %+v", usage)
	}
	s.CheckClean(t)
}

func TestAnthropicStreamFramesAssembleLikeTheAdapter(t *testing.T) {
	s := newServer(t, fullFixture(`"anthropic-messages"`, "scripted", `{"input":1500,"output":55,"cache_read":1000,"cache_write":200}`))
	rec := do(t, s, pathAnthropic, anBody(true, "sys", "go", "list_facts", "node_detail"), session("exp1-worker-i1"))
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "text/event-stream" {
		t.Fatalf("status %d content type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	body := respBody(t, rec)
	res, events := decodeAnthropicStream(body)
	if res.skipped != 0 || !res.done {
		t.Fatalf("skipped %d, done %v", res.skipped, res.done)
	}
	if res.thinking != "think it over" || res.text != "Looking at the facts." || res.stop != "tool_use" {
		t.Fatalf("thinking %q text %q stop %q", res.thinking, res.text, res.stop)
	}
	if len(res.tools) != 2 || res.tools[0].name != "list_facts" || res.tools[1].name != "node_detail" || res.tools[0].id == res.tools[1].id {
		t.Fatalf("tools = %+v", res.tools)
	}
	if !jsonEqual(res.tools[0].args, `{}`) || !jsonEqual(res.tools[1].args, `{"id":7,"note":"a \"quoted\" <note> & more"}`) {
		t.Fatalf("tool inputs: %q %q", res.tools[0].args, res.tools[1].args)
	}
	// Input side from message_start echoed in message_delta, output counted once.
	if res.usage == nil || *res.usage != (usageOut{in: 1500, out: 55, cacheRead: 1000, cacheWrite: 200}) {
		t.Fatalf("usage = %+v", res.usage)
	}
	if events[0] != "message_start/message_start" || events[len(events)-1] != "message_stop/message_stop" {
		t.Fatalf("events = %v", events)
	}
	for _, e := range events {
		name, typ, _ := strings.Cut(e, "/")
		if name != typ {
			t.Errorf("event line %q does not name the frame type %q", name, typ)
		}
	}
	wantOrder := []string{"message_start", "content_block_start", "content_block_delta", "content_block_delta", "content_block_delta", "content_block_stop"}
	for i, w := range wantOrder {
		if !strings.HasPrefix(events[i], w+"/") {
			t.Fatalf("event %d = %q, want %s (thinking block first, with its signature)", i, events[i], w)
		}
	}
	if !strings.Contains(body, `"signature_delta"`) || !strings.Contains(body, `"stop_sequence":null`) {
		t.Fatal("thinking signature or stop_sequence missing")
	}
	// message_start carries the placeholder output count of 1 that the adapter drops.
	var start anFrame
	if err := json.Unmarshal([]byte(parseSSE(body)[0].data), &start); err != nil || start.Message.Usage == nil || start.Message.Usage.OutputTokens != 1 || start.Message.Usage.InputTokens != 300 {
		t.Fatalf("message_start usage = %+v (%v)", start.Message.Usage, err)
	}
	s.CheckClean(t)
}

func TestAnthropicUsageModesAndStopReasons(t *testing.T) {
	cases := []struct {
		mode, usage string
		want        *usageOut
	}{
		{"scripted", `{"input":40,"output":4}`, &usageOut{in: 40, out: 4}},
		{"scripted", `{"input":40,"output":4,"cache_read":10}`, &usageOut{in: 40, out: 4, cacheRead: 10}},
		{"scripted", "", nil},
		{"absent", "", nil},
		{"reported_zero", "", &usageOut{}},
	}
	for _, c := range cases {
		doc := fixtureDoc(`"anthropic-messages"`, c.mode, laneDoc("l", `{"session_role":"worker"}`, true, "end_turn",
			`{"respond":{"text":"hi","stop":"max_tokens"}`+func() string {
				if c.usage == "" {
					return "}"
				}
				return `,"usage":` + c.usage + "}"
			}()))
		for _, stream := range []bool{false, true} {
			s := newServer(t, doc)
			rec := do(t, s, pathAnthropic, anBody(stream, "s", "u"), session("exp1-worker-i1"))
			var got *usageOut
			var stop string
			if stream {
				res, _ := decodeAnthropicStream(respBody(t, rec))
				got, stop = res.usage, res.stop
			} else {
				body := respBody(t, rec)
				_, _, stop, got, _ = anText(t, body)
				var has struct {
					Usage *json.RawMessage `json:"usage"`
				}
				if err := json.Unmarshal([]byte(body), &has); err != nil || (has.Usage != nil) != (c.want != nil) {
					t.Fatalf("%s: usage object present = %v", c.mode, has.Usage != nil)
				}
			}
			if stop != "max_tokens" {
				t.Errorf("%s stream=%v: stop = %q (Anthropic reasons pass through)", c.mode, stream, stop)
			}
			if (got == nil) != (c.want == nil) || (got != nil && *got != *c.want) {
				t.Errorf("%s stream=%v: usage = %+v, want %+v", c.mode, stream, got, c.want)
			}
		}
	}
}

func TestAnthropicServesOnlyItsOwnPath(t *testing.T) {
	both := fixtureDoc(`["openai-chat","anthropic-messages"]`, "absent", laneDoc("l", `{"session_role":"worker"}`, true, "end_turn", textStep("hi", "")))
	s := newServer(t, both)
	if rec := do(t, s, pathAnthropic, anBody(false, "s", "u"), session("exp1-worker-i1")); rec.Code != 200 {
		t.Fatalf("anthropic: %d", rec.Code)
	}
	if rec := do(t, s, pathOpenAI, oaBody(false, "s", "u"), session("exp1-worker-i1")); rec.Code != 200 {
		t.Fatalf("openai on a two-dialect fixture: %d", rec.Code)
	}
	for _, p := range []string{"/messages", "/v1/message", "/v1/chat/messages"} {
		if rec := do(t, s, p, anBody(false, "s", "u"), session("exp1-worker-i1")); rec.Code != 404 {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
	only := newServer(t, fixtureDoc(`"anthropic-messages"`, "absent", laneDoc("l", `{"session_role":"worker"}`, true, "end_turn", textStep("hi", ""))))
	if rec := do(t, only, pathOpenAI, oaBody(false, "s", "u"), session("exp1-worker-i1")); rec.Code != 404 {
		t.Fatalf("a profile of the other dialect must get 404, got %d", rec.Code)
	}
	if only.Counts().Rejected != 1 {
		t.Fatalf("counts = %+v", only.Counts())
	}
}

func TestAnthropicLaneMatchingReadsSystemAndFirstUserBlocks(t *testing.T) {
	doc := fixtureDoc(`"anthropic-messages"`, "absent",
		laneDoc("alpha", `{"session_role":"worker","contains":"MARK-ALPHA"}`, true, "fail", textStep("L-alpha", "")),
		laneDoc("sum", `{"session_role":"worker","contains":"MARK-SUM","tools_absent":true}`, true, "fail", textStep("L-sum", "")))
	ask := func(body string) string {
		rec := do(t, newServer(t, doc), pathAnthropic, body, session("exp1-worker-i1"))
		if rec.Code != 200 {
			return "status " + http.StatusText(rec.Code)
		}
		text, _, _, _, _ := anText(t, respBody(t, rec))
		return text
	}
	// system as a plain string, marker in it
	str := mustJSON(map[string]any{"model": "m", "max_tokens": 5, "system": "sys MARK-ALPHA", "messages": []any{map[string]any{"role": "user", "content": "hi"}}})
	if got := ask(str); got != "L-alpha" {
		t.Errorf("string system: %q", got)
	}
	// user content as a plain string, marker in it, tools present
	usr := mustJSON(map[string]any{"model": "m", "max_tokens": 5, "messages": []any{map[string]any{"role": "user", "content": "MARK-ALPHA"}},
		"tools": []any{map[string]any{"name": "list_facts", "input_schema": map[string]any{}}}})
	if got := ask(usr); got != "L-alpha" {
		t.Errorf("string content: %q", got)
	}
	if got := ask(anBody(false, "s", "MARK-SUM")); got != "L-sum" {
		t.Errorf("tool-less call: %q", got)
	}
	if got := ask(anBody(false, "s", "MARK-SUM", "list_facts")); got == "L-sum" {
		t.Errorf("a call with tools reached the tool-less lane")
	}
	// the marker only after the first assistant message does not select a lane
	late := mustJSON(map[string]any{"model": "m", "max_tokens": 5, "messages": []any{
		map[string]any{"role": "user", "content": "start"}, map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "text", "text": "ok"}}},
		map[string]any{"role": "user", "content": "MARK-ALPHA"}}})
	if got := ask(late); !strings.HasPrefix(got, "status") {
		t.Errorf("late marker: %q", got)
	}
}

// markedRequest builds an Anthropic request in the field order of the adapter
// (system, messages, tools) with cache_control markers on a system block, a
// message block and a tool, as chosen. It returns the body and, per marked
// place, the exact text of the marked block.
func markedRequest(system, message, tool bool) (body string, blocks map[string]string) {
	mark := map[string]any{"type": "ephemeral"}
	sysBlock := map[string]any{"type": "text", "text": "stable system"}
	msgBlock := map[string]any{"type": "text", "text": "the question"}
	// A property named cache_control inside a tool schema is not a marker.
	toolDef := map[string]any{"name": "list_facts", "description": "d", "input_schema": map[string]any{"type": "object", "properties": map[string]any{"cache_control": map[string]any{"type": "string"}}}}
	blocks = map[string]string{}
	if system {
		sysBlock["cache_control"] = mark
		blocks["system[0]"] = mustJSON(sysBlock)
	}
	if message {
		msgBlock["cache_control"] = mark
		blocks["messages[0].content[1]"] = mustJSON(msgBlock)
	}
	if tool {
		toolDef["cache_control"] = mark
		blocks["tools[0]"] = mustJSON(toolDef)
	}
	body = mustJSON(struct {
		Model     string `json:"model"`
		System    []any  `json:"system"`
		Messages  []any  `json:"messages"`
		Tools     []any  `json:"tools"`
		MaxTokens int    `json:"max_tokens"`
	}{
		"m", []any{sysBlock},
		[]any{map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": "first"}, msgBlock}}},
		[]any{toolDef}, 5,
	})
	return body, blocks
}

func TestAnthropicCacheMarkersAreObserved(t *testing.T) {
	doc := fixtureDoc(`"anthropic-messages"`, "absent", laneDoc("l", `{"session_role":"worker"}`, true, "end_turn", textStep("hi", "")))
	cases := []struct {
		name                  string
		system, message, tool bool
		paths                 []string // in the order the blocks close in the body
	}{
		{"none", false, false, false, nil},
		{"system only", true, false, false, []string{"system[0]"}},
		{"system and message", true, true, false, []string{"system[0]", "messages[0].content[1]"}},
		{"all three", true, true, true, []string{"system[0]", "messages[0].content[1]", "tools[0]"}},
		{"message only", false, true, false, []string{"messages[0].content[1]"}},
		{"tool only", false, false, true, []string{"tools[0]"}},
	}
	for _, c := range cases {
		s := newServer(t, doc)
		body, blocks := markedRequest(c.system, c.message, c.tool)
		if rec := do(t, s, pathAnthropic, body, session("exp1-worker-i1")); rec.Code != 200 {
			t.Fatalf("%s: status %d", c.name, rec.Code)
		}
		got := s.Exchanges()[0].CacheMarkers
		if len(got) != len(c.paths) {
			t.Fatalf("%s: markers = %+v, want paths %v", c.name, got, c.paths)
		}
		for i, m := range got {
			if m.Path != c.paths[i] {
				t.Errorf("%s: marker %d path %q, want %q", c.name, i, m.Path, c.paths[i])
				continue
			}
			text := blocks[m.Path]
			at := strings.Index(body, text)
			if at < 0 || m.End != at+len(text) {
				t.Errorf("%s: marker %s ends at %d, want the end of the marked block (%d)", c.name, m.Path, m.End, at+len(text))
			}
		}
		for i := 1; i < len(got); i++ {
			if got[i].End <= got[i-1].End {
				t.Errorf("%s: offsets must grow: %+v", c.name, got)
			}
		}
	}
}

func TestOpenAIRequestsHaveNoCacheMarkers(t *testing.T) {
	s := newServer(t, fixtureDoc(`"openai-chat"`, "absent", laneDoc("l", `{"session_role":"worker"}`, true, "end_turn", textStep("hi", ""))))
	body := oaBody(false, "cache_control", "cache_control")
	do(t, s, pathOpenAI, body, session("exp1-worker-i1"))
	if m := s.Exchanges()[0].CacheMarkers; len(m) != 0 {
		t.Fatalf("markers = %+v", m)
	}
}

func TestScanCacheMarkersRejectsBrokenJSON(t *testing.T) {
	for _, bad := range []string{`{"system":[{"cache_control":`, `{"a":}`, `[`, ``} {
		if _, err := scanCacheMarkers([]byte(bad)); err == nil && bad != `` {
			t.Errorf("accepted %q", bad)
		}
	}
	if m, err := scanCacheMarkers([]byte(`{"system":"plain"}`)); err != nil || len(m) != 0 {
		t.Fatalf("%v %v", m, err)
	}
}

func TestAnthropicRequestMayCarryEveryHeaderTheAdapterSets(t *testing.T) {
	s := newServer(t, fixtureDoc(`"anthropic-messages"`, "absent", laneDoc("l", `{"session_role":"worker"}`, true, "end_turn", textStep("hi", ""))))
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:1"+pathAnthropic, strings.NewReader(anBody(false, "s", "u")))
	req.RemoteAddr = "127.0.0.1:2"
	for k, v := range map[string]string{"X-Api-Key": canary, "Anthropic-Version": "2023-06-01", "Accept": "application/json", "Content-Type": "application/json", "X-Session": "exp1-worker-i1"} {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	names := strings.Join(s.Exchanges()[0].HeaderNames, ",")
	if !strings.Contains(names, "X-Api-Key") || strings.Contains(names, canary) {
		t.Fatalf("header names = %q (names only, never values)", names)
	}
}
