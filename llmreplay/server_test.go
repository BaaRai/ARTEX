package llmreplay

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

const canary = "ZZ-CANARY-ZZ"

// laneFixture has the lanes most server tests use: two worker lanes told apart
// by a marker, a planner, and a tool-less summary lane that must come first.
func laneFixture(dialect string) string {
	return fixtureDoc(dialect, "scripted",
		laneDoc("summary", `{"session_role":"worker","contains":"SUMMARY-REQUEST","tools_absent":true}`, true, "end_turn",
			textStep("summary text", `{"input":10,"output":2}`)),
		laneDoc("worker-alpha", `{"session_role":"worker","contains":"MARK-ALPHA"}`, true, "end_turn",
			`{"respond":{"tool_calls":[{"name":"list_facts","input":{}}],"stop":"tool_use"},"usage":{"input":1200,"output":40,"cache_read":100}}`,
			textStep("alpha done", `{"input":1500,"output":8}`)),
		laneDoc("worker-beta", `{"session_role":"worker","contains":"MARK-BETA"}`, true, "end_turn",
			textStep("beta one", `{"input":20,"output":3}`), textStep("beta two", `{"input":21,"output":3}`)),
		laneDoc("planner", `{"session_role":"planner"}`, false, "fail",
			textStep("plan one", `{"input":30,"output":4}`)),
	)
}

func respBody(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	b, err := io.ReadAll(rec.Result().Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// oaText decodes a non-streaming OpenAI answer the way parseOpenAIResponse does.
func oaText(t *testing.T, body string) (text, finish string, usage *usageOut, tools []toolOut) {
	t.Helper()
	var r struct {
		Choices []struct {
			Message struct {
				Content   *string `json:"content"`
				ToolCalls []struct {
					ID       string `json:"id"`
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage *struct {
			PromptTokens        int64 `json:"prompt_tokens"`
			CompletionTokens    int64 `json:"completion_tokens"`
			TotalTokens         int64 `json:"total_tokens"`
			PromptTokensDetails struct {
				CachedTokens int64 `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
		} `json:"usage"`
	}
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatalf("answer is not JSON: %v", err)
	}
	if len(r.Choices) != 1 {
		t.Fatalf("choices = %d", len(r.Choices))
	}
	ch := r.Choices[0]
	if ch.Message.Content != nil {
		text = *ch.Message.Content
	}
	for _, tc := range ch.Message.ToolCalls {
		tools = append(tools, toolOut{tc.ID, tc.Function.Name, tc.Function.Arguments})
	}
	if r.Usage != nil {
		if r.Usage.TotalTokens != r.Usage.PromptTokens+r.Usage.CompletionTokens {
			t.Errorf("total_tokens = %d, want prompt + completion", r.Usage.TotalTokens)
		}
		usage = &usageOut{in: r.Usage.PromptTokens, out: r.Usage.CompletionTokens, cacheRead: r.Usage.PromptTokensDetails.CachedTokens}
	}
	return text, mapOpenAIFinish(ch.FinishReason), usage, tools
}

func TestOpenAINonStreamAnswerShape(t *testing.T) {
	s := newServer(t, laneFixture(`"openai-chat"`))
	hdr := session("exp1-worker-i1")

	rec := do(t, s, pathOpenAI, oaBody(false, "sys", "go MARK-ALPHA", "list_facts"), hdr)
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("status %d, content type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	text, finish, usage, tools := oaText(t, respBody(t, rec))
	if text != "" || finish != "tool_use" {
		t.Fatalf("text %q finish %q", text, finish)
	}
	if len(tools) != 1 || tools[0].name != "list_facts" || tools[0].id == "" || !jsonEqual(tools[0].args, `{}`) {
		t.Fatalf("tools = %+v", tools)
	}
	if usage == nil || *usage != (usageOut{in: 1200, out: 40, cacheRead: 100}) {
		t.Fatalf("usage = %+v", usage)
	}

	rec = do(t, s, pathOpenAI, oaBody(false, "sys", "go MARK-ALPHA", "list_facts"), hdr)
	text, finish, usage, tools = oaText(t, respBody(t, rec))
	if text != "alpha done" || finish != "end_turn" || len(tools) != 0 || usage == nil || usage.in != 1500 {
		t.Fatalf("second answer: %q %q %+v %+v", text, finish, usage, tools)
	}
	s.CheckClean(t)
}

// fullFixture has one step with thinking, text and two tool calls, the shape
// the adapters must turn into the scripted tool executions.
func fullFixture(dialect, usageMode string, usage string) string {
	u := ""
	if usage != "" {
		u = `,"usage":` + usage
	}
	return fixtureDoc(dialect, usageMode,
		laneDoc("full", `{"session_role":"worker"}`, true, "end_turn",
			`{"respond":{"thinking":"think it over","text":"Looking at the facts.","tool_calls":[`+
				`{"name":"list_facts","input":{}},{"name":"node_detail","input":{"id":7,"note":"a \"quoted\" <note> & more"}}],"stop":"tool_use"}`+u+`}`,
			textStep("all done", usage)))
}

func TestOpenAIStreamFramesAssembleLikeTheAdapter(t *testing.T) {
	s := newServer(t, fullFixture(`"openai-chat"`, "scripted", `{"input":900,"output":55,"cache_read":300}`))
	rec := do(t, s, pathOpenAI, oaBody(true, "sys", "go", "list_facts", "node_detail"), session("exp1-worker-i1"))
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "text/event-stream" {
		t.Fatalf("status %d content type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	body := respBody(t, rec)
	if strings.Contains(body, "event:") {
		t.Fatal("the OpenAI stream is bare data lines, no event names")
	}
	res := decodeOpenAIStream(body)
	if res.skipped != 0 || !res.done {
		t.Fatalf("skipped %d frames, done %v", res.skipped, res.done)
	}
	if res.thinking != "think it over" || res.text != "Looking at the facts." || res.stop != "tool_use" {
		t.Fatalf("thinking %q text %q stop %q", res.thinking, res.text, res.stop)
	}
	if len(res.tools) != 2 || res.tools[0].name != "list_facts" || res.tools[1].name != "node_detail" {
		t.Fatalf("tools = %+v", res.tools)
	}
	if res.tools[0].id == "" || res.tools[1].id == "" || res.tools[0].id == res.tools[1].id {
		t.Fatalf("tool ids must be set and distinct: %+v", res.tools)
	}
	if !jsonEqual(res.tools[0].args, `{}`) || !jsonEqual(res.tools[1].args, `{"id":7,"note":"a \"quoted\" <note> & more"}`) {
		t.Fatalf("arguments did not assemble: %q %q", res.tools[0].args, res.tools[1].args)
	}
	if res.usage == nil || *res.usage != (usageOut{in: 900, out: 55, cacheRead: 300}) {
		t.Fatalf("usage = %+v", res.usage)
	}
	// Argument fragments: the start frame carries id and name, later frames only
	// arguments; usage is the last chunk before [DONE] and has no choices.
	msgs := parseSSE(body)
	last := msgs[len(msgs)-2].data
	var lastChunk struct {
		Choices []json.RawMessage `json:"choices"`
		Usage   *json.RawMessage  `json:"usage"`
	}
	if err := json.Unmarshal([]byte(last), &lastChunk); err != nil || lastChunk.Usage == nil || lastChunk.Choices == nil || len(lastChunk.Choices) != 0 {
		t.Fatalf("the chunk before [DONE] must be the usage chunk with an empty choices list: %s", last)
	}
	fragments := 0
	for _, m := range msgs {
		var f struct {
			Choices []struct {
				Delta struct {
					ToolCalls []struct {
						ID       string `json:"id"`
						Index    int    `json:"index"`
						Function struct {
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if m.data == "[DONE]" || json.Unmarshal([]byte(m.data), &f) != nil || len(f.Choices) == 0 {
			continue
		}
		for _, tc := range f.Choices[0].Delta.ToolCalls {
			if tc.Index == 1 && tc.ID == "" && tc.Function.Arguments != "" {
				fragments++
			}
		}
	}
	if fragments < 2 {
		t.Fatalf("the second call's arguments came in %d fragment(s), want at least 2", fragments)
	}
	if msgs[len(msgs)-1].data != "[DONE]" {
		t.Fatalf("last frame %q", msgs[len(msgs)-1].data)
	}
	s.CheckClean(t)
}

func TestOpenAIStreamUsageChunkFollowsIncludeUsage(t *testing.T) {
	s := newServer(t, laneFixture(`"openai-chat"`))
	body := oaBody(true, "sys", "go MARK-BETA")
	// The adapter always sets stream_options.include_usage; without it a real
	// server sends no usage chunk, and so does this one.
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatal(err)
	}
	delete(m, "stream_options")
	rec := do(t, s, pathOpenAI, mustJSON(m), session("exp1-worker-i1"))
	if res := decodeOpenAIStream(respBody(t, rec)); res.usage != nil || res.text != "beta one" {
		t.Fatalf("usage %+v text %q", res.usage, res.text)
	}
	rec = do(t, s, pathOpenAI, body, session("exp1-worker-i1"))
	if res := decodeOpenAIStream(respBody(t, rec)); res.usage == nil || res.usage.in != 21 {
		t.Fatalf("usage %+v", res.usage)
	}
	ex := s.Exchanges()
	if ex[0].IncludeUsage || !ex[1].IncludeUsage {
		t.Fatalf("include_usage observed %v then %v", ex[0].IncludeUsage, ex[1].IncludeUsage)
	}
}

func TestOpenAIUsageModes(t *testing.T) {
	cases := []struct {
		mode      string
		usage     string
		wantUsage *usageOut
	}{
		{"scripted", `{"input":50,"output":5,"cache_read":10}`, &usageOut{in: 50, out: 5, cacheRead: 10}},
		{"scripted", "", nil}, // a step with no numbers reports none
		{"absent", "", nil},
		{"reported_zero", "", &usageOut{}},
	}
	for _, c := range cases {
		t.Run(c.mode+"/"+c.usage, func(t *testing.T) {
			doc := fixtureDoc(`"openai-chat"`, c.mode, laneDoc("l", `{"session_role":"worker"}`, true, "end_turn", textStep("hi", c.usage)))
			for _, stream := range []bool{false, true} {
				s := newServer(t, doc)
				rec := do(t, s, pathOpenAI, oaBody(stream, "sys", "go"), session("exp1-worker-i1"))
				var got *usageOut
				if stream {
					got = decodeOpenAIStream(respBody(t, rec)).usage
				} else {
					var hasUsage struct {
						Usage *json.RawMessage `json:"usage"`
					}
					body := respBody(t, rec)
					if err := json.Unmarshal([]byte(body), &hasUsage); err != nil {
						t.Fatal(err)
					}
					if (hasUsage.Usage != nil) != (c.wantUsage != nil) {
						t.Fatalf("usage object present = %v, want %v", hasUsage.Usage != nil, c.wantUsage != nil)
					}
					_, _, got, _ = oaText(t, body)
				}
				if (got == nil) != (c.wantUsage == nil) || (got != nil && *got != *c.wantUsage) {
					t.Fatalf("stream=%v usage = %+v, want %+v", stream, got, c.wantUsage)
				}
				if ex := s.Exchanges(); ex[0].UsageMode != c.mode || (ex[0].Usage == nil) != (c.wantUsage == nil) {
					t.Fatalf("exchange usage = %q %+v", ex[0].UsageMode, ex[0].Usage)
				}
			}
		})
	}
}

// A recorded fixture serves the numbers of its steps like a scripted one. The
// mode needs a stamped fixture to pass the linter, so the mode is set on a
// loaded synthetic fixture here.
func TestRecordedUsageModeServesTheStepNumbers(t *testing.T) {
	f := loadFixture(t, fixtureDoc(`"openai-chat"`, "scripted", laneDoc("l", `{"session_role":"worker"}`, true, "end_turn", textStep("hi", `{"input":60,"output":6,"cache_read":5}`))))
	f.Usage.Mode = "recorded"
	s, err := New(Config{Fixture: f, SessionHeader: "X-Session"})
	if err != nil {
		t.Fatal(err)
	}
	_, _, usage, _ := oaText(t, respBody(t, do(t, s, pathOpenAI, oaBody(false, "s", "u"), session("exp1-worker-i1"))))
	if usage == nil || *usage != (usageOut{in: 60, out: 6, cacheRead: 5}) {
		t.Fatalf("usage = %+v", usage)
	}
	if ex := s.Exchanges()[0]; ex.UsageMode != "recorded" {
		t.Fatalf("exchange usage mode = %q", ex.UsageMode)
	}
}

func TestOpenAIFinishReasons(t *testing.T) {
	doc := fixtureDoc(`"openai-chat"`, "absent", laneDoc("l", `{"session_role":"worker"}`, true, "end_turn",
		`{"respond":{"text":"cut off","stop":"max_tokens"}}`, textStep("fine", "")))
	s := newServer(t, doc)
	hdr := session("exp1-worker-i1")
	_, finish, _, _ := oaText(t, respBody(t, do(t, s, pathOpenAI, oaBody(false, "s", "u"), hdr)))
	if finish != "max_tokens" {
		t.Fatalf("finish = %q", finish)
	}
	rec := do(t, s, pathOpenAI, oaBody(true, "s", "u"), hdr)
	if res := decodeOpenAIStream(respBody(t, rec)); res.stop != "end_turn" {
		t.Fatalf("stop = %q", res.stop)
	}
}

func TestOpenAIServesBothChatPaths(t *testing.T) {
	s := newServer(t, laneFixture(`"openai-chat"`))
	for _, p := range []string{"/v1/chat/completions", "/chat/completions"} {
		rec := do(t, s, p, oaBody(false, "s", "MARK-BETA"), session("exp1-worker-"+p))
		if rec.Code != 200 {
			t.Fatalf("%s: status %d", p, rec.Code)
		}
	}
	s.CheckClean(t)
}

func TestRequestsTheServerDoesNotServeAreRejected(t *testing.T) {
	s := newServer(t, laneFixture(`"openai-chat"`))
	ok := oaBody(false, "s", "MARK-BETA")
	cases := []struct {
		name, method, path, body string
		want                     int
	}{
		{"get", http.MethodGet, pathOpenAI, ok, 405},
		{"unknown path", http.MethodPost, "/v1/responses", ok, 404},
		{"anthropic path on an openai-only fixture", http.MethodPost, pathAnthropic, ok, 404},
		{"path with a trailing slash", http.MethodPost, pathOpenAI + "/", ok, 404},
		{"not json", http.MethodPost, pathOpenAI, "{" + canary, 400},
		{"json array", http.MethodPost, pathOpenAI, "[1]", 400},
	}
	for _, c := range cases {
		req := httptest.NewRequest(c.method, "http://127.0.0.1:8080"+c.path, strings.NewReader(c.body))
		req.RemoteAddr = "127.0.0.1:1"
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s: status %d, want %d", c.name, rec.Code, c.want)
		}
		if strings.Contains(respBody(t, rec), canary) {
			t.Errorf("%s: the response echoes the request", c.name)
		}
	}
	if n := s.Counts().Rejected; n != len(cases) {
		t.Fatalf("rejected = %d, want %d", n, len(cases))
	}
	var tb recTB
	s.CheckClean(&tb)
	if len(tb.msgs) != 1 || !strings.Contains(tb.msgs[0], "rejected") {
		t.Fatalf("CheckClean = %q", tb.msgs)
	}
	if strings.Contains(strings.Join(tb.msgs, ""), canary) {
		t.Fatal("CheckClean prints request content")
	}
}

func TestUnmatchedRequestAnswers599AndFailsTheTest(t *testing.T) {
	s := newServer(t, laneFixture(`"openai-chat"`))
	body := oaBody(false, "sys "+canary, "user "+canary+" no marker here")
	rec := do(t, s, pathOpenAI, body, map[string]string{"X-Session": "exp1-worker-i1", "Authorization": "Bearer " + canary})
	if rec.Code != StatusUnmatched {
		t.Fatalf("status %d, want %d", rec.Code, StatusUnmatched)
	}
	if got := respBody(t, rec); strings.Contains(got, canary) {
		t.Fatalf("the 599 body echoes the request: %q", got)
	}
	if c := s.Counts(); c.Unmatched != 1 || c.Matched != 0 {
		t.Fatalf("counts = %+v", c)
	}
	ex := s.Exchanges()
	if len(ex) != 1 || ex[0].Lane != "" || ex[0].Step != -1 || ex[0].Status != StatusUnmatched {
		t.Fatalf("exchange = %+v", ex)
	}
	var tb recTB
	s.CheckClean(&tb)
	if len(tb.msgs) != 1 || !strings.Contains(tb.msgs[0], "matched no lane") {
		t.Fatalf("CheckClean = %q", tb.msgs)
	}
	if strings.Contains(strings.Join(tb.msgs, ""), canary) {
		t.Fatal("CheckClean prints request content")
	}
	// An unmatched request takes no step of any lane.
	rec = do(t, s, pathOpenAI, oaBody(false, "s", "MARK-BETA"), session("exp1-worker-i1"))
	if text, _, _, _ := oaText(t, respBody(t, rec)); text != "beta one" {
		t.Fatalf("first beta answer = %q", text)
	}
}

func TestCleanServerPassesCheckClean(t *testing.T) {
	s := newServer(t, laneFixture(`"openai-chat"`))
	do(t, s, pathOpenAI, oaBody(false, "s", "MARK-BETA"), session("exp1-worker-i1"))
	var tb recTB
	s.CheckClean(&tb)
	if len(tb.msgs) != 0 {
		t.Fatalf("CheckClean = %q", tb.msgs)
	}
}

func TestLaneSelectionUsesRequestContentAndOrder(t *testing.T) {
	doc := fixtureDoc(`"openai-chat"`, "absent",
		laneDoc("summary", `{"session_role":"worker","tools_absent":true,"contains":"SUMMARY"}`, true, "fail", textStep("L-summary", "")),
		laneDoc("alpha", `{"session_role":"worker","contains":"MARK-ALPHA"}`, true, "fail", textStep("L-alpha", "")),
		laneDoc("chat", `{"session_prefix":"conv-"}`, true, "fail", textStep("L-chat", "")),
		laneDoc("anon", `{"no_session":true,"contains":"MARK-ANON"}`, true, "fail", textStep("L-anon", "")),
		laneDoc("planner", `{"session_role":"planner","tools_present":true}`, true, "fail", textStep("L-planner", "")),
	)
	chat := func(system string, user string, tools ...string) string { return oaBody(false, system, user, tools...) }
	// A user message after the first assistant message does not count for contains.
	late := mustJSON(map[string]any{"model": "m", "stream": false, "messages": []any{
		map[string]any{"role": "user", "content": "start"},
		map[string]any{"role": "assistant", "content": "ok"},
		map[string]any{"role": "user", "content": "MARK-ALPHA"},
	}})
	blocks := mustJSON(map[string]any{"model": "m", "stream": false, "messages": []any{
		map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": "reminder"}, map[string]any{"type": "text", "text": "MARK-ALPHA in a block"}}},
	}})
	cases := []struct {
		name, id, body, want string
	}{
		{"role and marker in a user message", "exp3-worker-i1", chat("sys", "do MARK-ALPHA", "list_facts"), "L-alpha"},
		{"marker in the system text", "exp3-worker-i2", chat("sys MARK-ALPHA", "u", "list_facts"), "L-alpha"},
		{"marker in a later text block of the first message", "exp3-worker-i3", blocks, "L-alpha"},
		{"narrower lane first: no tools", "exp3-worker-i4", chat("sys", "SUMMARY MARK-ALPHA"), "L-summary"},
		{"same words with tools go to the agent lane", "exp3-worker-i5", chat("sys", "SUMMARY MARK-ALPHA", "list_facts"), "L-alpha"},
		{"prefix without exp", "conv-77", chat("sys", "hello"), "L-chat"},
		{"no session header", "", chat("sys", "MARK-ANON"), "L-anon"},
		{"planner needs tools", "exp3-planner", chat("sys", "u", "list_facts"), "L-planner"},
	}
	for _, c := range cases {
		hdr := map[string]string{}
		if c.id != "" {
			hdr["X-Session"] = c.id
		}
		rec := do(t, newServer(t, doc), pathOpenAI, c.body, hdr)
		text, _, _, _ := oaText(t, respBody(t, rec))
		if text != c.want {
			t.Errorf("%s: answered %q (status %d), want %q", c.name, text, rec.Code, c.want)
		}
	}
	none := []struct{ name, id, body string }{
		{"marker only after the first assistant message", "exp3-worker-i1", late},
		{"wrong role", "exp3-planner", chat("sys", "MARK-ALPHA")},
		{"planner without tools", "exp3-planner", chat("sys", "u")},
		{"session given where no_session is required", "exp3-worker-i9", chat("sys", "MARK-ANON")},
		{"role of an id without exp", "worker-i1", chat("sys", "MARK-ALPHA")},
		{"id with no role part", "exp3", chat("sys", "MARK-ALPHA")},
	}
	for _, c := range none {
		rec := do(t, newServer(t, doc), pathOpenAI, c.body, session(c.id))
		if rec.Code != StatusUnmatched {
			t.Errorf("%s: status %d, want %d", c.name, rec.Code, StatusUnmatched)
		}
	}
}

func TestSessionRoleParsing(t *testing.T) {
	for id, want := range map[string]string{
		"exp1-worker-i3": "worker", "exp12-planner": "planner", "exp2-main-s4": "main",
		"exp2-btw-abc": "btw", "exp7": "", "exp7-": "", "conv-5": "", "": "", "worker-i1": "", "expx": "",
	} {
		if got := sessionRole(id); got != want {
			t.Errorf("sessionRole(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestPerSessionAndSharedStepCounters(t *testing.T) {
	doc := fixtureDoc(`"openai-chat"`, "absent",
		laneDoc("own", `{"session_role":"worker"}`, true, "fail", textStep("o0", ""), textStep("o1", ""), textStep("o2", "")),
		laneDoc("shared", `{"session_role":"planner"}`, false, "fail", textStep("s0", ""), textStep("s1", ""), textStep("s2", "")))
	s := newServer(t, doc)
	ask := func(id string) string {
		rec := do(t, s, pathOpenAI, oaBody(false, "s", "u"), session(id))
		text, _, _, _ := oaText(t, respBody(t, rec))
		return text
	}
	got := []string{ask("exp1-worker-i1"), ask("exp1-worker-i2"), ask("exp1-worker-i1"), ask("exp1-worker-i2"), ask("exp1-worker-i1")}
	if want := []string{"o0", "o0", "o1", "o1", "o2"}; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("per_session answers %v, want %v", got, want)
	}
	got = []string{ask("exp1-planner"), ask("exp2-planner"), ask("exp1-planner")}
	if want := []string{"s0", "s1", "s2"}; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("shared answers %v, want %v", got, want)
	}
	ex := s.Exchanges()
	if ex[0].Lane != "own" || ex[0].Step != 0 || ex[2].Step != 1 || ex[5].Lane != "shared" || ex[7].Step != 2 {
		t.Fatalf("exchanges = %+v", ex)
	}
}

func TestExhaustedLane(t *testing.T) {
	doc := fixtureDoc(`"openai-chat"`, "reported_zero",
		laneDoc("ends", `{"session_role":"worker"}`, true, "end_turn", textStep("one", "")),
		laneDoc("fails", `{"session_role":"planner"}`, true, "fail", textStep("one", "")))
	s := newServer(t, doc)
	hdr := session("exp1-worker-i1")
	do(t, s, pathOpenAI, oaBody(false, "s", "u"), hdr)
	text, finish, usage, _ := oaText(t, respBody(t, do(t, s, pathOpenAI, oaBody(false, "s", "u"), hdr)))
	if text != "done" || finish != "end_turn" || usage == nil || *usage != (usageOut{}) {
		t.Fatalf("end_turn answer: %q %q %+v", text, finish, usage)
	}
	hdr = session("exp1-planner")
	do(t, s, pathOpenAI, oaBody(false, "s", "u"), hdr)
	rec := do(t, s, pathOpenAI, oaBody(false, "s", canary), hdr)
	if rec.Code != StatusUnmatched || strings.Contains(respBody(t, rec), canary) {
		t.Fatalf("exhausted fail lane: status %d", rec.Code)
	}
	if c := s.Counts(); c.Exhausted != 1 || c.Unmatched != 0 {
		t.Fatalf("counts = %+v", c)
	}
	var tb recTB
	s.CheckClean(&tb)
	if len(tb.msgs) != 1 || !strings.Contains(tb.msgs[0], "past its script") {
		t.Fatalf("CheckClean = %q", tb.msgs)
	}
}

func TestGeneratedContentPlaceholdersAndBudget(t *testing.T) {
	doc := fixtureDoc(`"openai-chat"`, "absent",
		laneDoc("gen", `{"session_role":"worker"}`, true, "fail",
			`{"respond":{"text":{"generate":{"pattern":"AB","bytes":10001}},"thinking_bytes":100,"tool_calls":[`+
				`{"name":"record_fact","input":{"text":{"generate":{"pattern":"x","bytes":5000}},"list":["{{LAB_A}}/page",3]}}],"stop":"tool_use"}}`))
	s := newServer(t, doc, func(c *Config) { c.Placeholders = map[string]string{"LAB_A": "http://127.0.0.1:9"} })
	rec := do(t, s, pathOpenAI, oaBody(true, "s", "u"), session("exp1-worker-i1"))
	res := decodeOpenAIStream(respBody(t, rec))
	if len(res.text) != 10001 || !strings.HasPrefix(res.text, "ABAB") || len(res.thinking) != 100 {
		t.Fatalf("text %d bytes, thinking %d bytes", len(res.text), len(res.thinking))
	}
	var args struct {
		Text string `json:"text"`
		List []any  `json:"list"`
	}
	if len(res.tools) != 1 || json.Unmarshal([]byte(res.tools[0].args), &args) != nil {
		t.Fatalf("tools = %+v", res.tools)
	}
	if len(args.Text) != 5000 || args.List[0] != "http://127.0.0.1:9/page" || args.List[1] != float64(3) {
		t.Fatalf("args = %d bytes, list %v", len(args.Text), args.List)
	}

	// The budget is per server: a second answer that does not fit fails the test
	// instead of being served.
	small := newServer(t, doc, func(c *Config) {
		c.Placeholders = map[string]string{"LAB_A": "http://127.0.0.1:9"}
		c.Budget = NewGenerateBudget(16000)
	})
	hdr := session("exp1-worker-i1")
	if rec := do(t, small, pathOpenAI, oaBody(false, "s", "u"), hdr); rec.Code != 200 {
		t.Fatalf("first answer: status %d", rec.Code)
	}
	rec = do(t, small, pathOpenAI, oaBody(false, "s", "u"), session("exp1-worker-i2"))
	if rec.Code != StatusUnmatched {
		t.Fatalf("over budget: status %d", rec.Code)
	}
	var tb recTB
	small.CheckClean(&tb)
	if len(tb.msgs) != 1 || !strings.Contains(tb.msgs[0], "could not be rendered") || !strings.Contains(tb.msgs[0], "generate budget exceeded") {
		t.Fatalf("CheckClean = %q", tb.msgs)
	}
}

func TestNewRefusesWhatItCannotServe(t *testing.T) {
	base := func(input string) string {
		return fixtureDoc(`"openai-chat"`, "absent", laneDoc("l", `{"session_role":"worker"}`, true, "fail",
			`{"respond":{"tool_calls":[{"name":"WebFetch","input":`+input+`}],"stop":"tool_use"}}`))
	}
	load := func(doc string) *Fixture {
		f, err := Load([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	if _, err := New(Config{Fixture: load(base(`{"url":"{{LAB_A}}/x"}`))}); err == nil || !strings.Contains(err.Error(), "LAB_A") || !strings.Contains(err.Error(), "lane l step 0") {
		t.Fatalf("missing placeholder: %v", err)
	}
	if _, err := New(Config{Fixture: load(base(`{"id":{"from_request":{"pointer":"/model"}}}`))}); err == nil || !strings.Contains(err.Error(), "from_request") {
		t.Fatalf("from_request: %v", err)
	}
	if _, err := New(Config{}); err == nil {
		t.Fatal("no fixture")
	}
	if _, err := New(Config{Fixture: load(base(`{}`)), Hosts: []string{"bad host"}}); err == nil {
		t.Fatal("bad host name")
	}
	if _, err := New(Config{Fixture: load(base(`{}`))}); err != nil {
		t.Fatalf("a plain fixture: %v", err)
	}
}

func TestFragments(t *testing.T) {
	for _, c := range []struct {
		in    string
		chunk int
		want  int // number of pieces
	}{{"", 4, 0}, {"a", 4, 1}, {"ab", 4, 2}, {"abcd", 4, 2}, {"abcde", 4, 2}, {"abcdefghi", 4, 3}, {"héllo wörld", 4, -1}, {"€", 2, 1}, {"日本語", 4, -1}} {
		got := fragments(c.in, c.chunk)
		if strings.Join(got, "") != c.in {
			t.Errorf("fragments(%q) does not rejoin: %q", c.in, got)
		}
		if c.want >= 0 && len(got) != c.want {
			t.Errorf("fragments(%q, %d) = %q, want %d pieces", c.in, c.chunk, got, c.want)
		}
		for _, p := range got {
			if !strings.ContainsRune(c.in, []rune(p)[0]) || len(p) > max(c.chunk, 4) {
				t.Errorf("fragments(%q): bad piece %q", c.in, p)
			}
		}
	}
}

// ---- peer, Host and Origin (I4)

func peerFixture() string {
	return fixtureDoc(`"openai-chat"`, "absent", laneDoc("l", `{"session_role":"worker"}`, true, "fail",
		textStep("zero", ""), textStep("one", ""), textStep("two", ""), textStep("three", "")))
}

func answerOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	text, _, _, _ := oaText(t, respBody(t, rec))
	return text
}

func TestNonAdmittedPeerGets403AndConsumesNoStep(t *testing.T) {
	s := newServer(t, peerFixture())
	hdr := session("exp1-worker-i1")
	for _, remote := range []string{"192.0.2.7:4444", "203.0.113.9:1", "[2001:db8::1]:9", "10.0.0.1:80", "[::ffff:192.0.2.7]:1"} {
		rec := doFrom(t, s, remote, "127.0.0.1:8080", pathOpenAI, oaBody(false, "s", canary), hdr)
		if rec.Code != http.StatusForbidden || strings.Contains(respBody(t, rec), canary) {
			t.Fatalf("peer %s: status %d", remote, rec.Code)
		}
	}
	if got := answerOf(t, do(t, s, pathOpenAI, oaBody(false, "s", "u"), hdr)); got != "zero" {
		t.Fatalf("first admitted request got %q: a refused request consumed a step", got)
	}
	if c := s.Counts(); c.Refused != 5 || c.Matched != 1 || len(s.Exchanges()) != 1 {
		t.Fatalf("counts = %+v, exchanges %d", c, len(s.Exchanges()))
	}
}

func TestLoopbackPeersAreAdmitted(t *testing.T) {
	for _, remote := range []string{"127.0.0.1:1", "127.8.9.10:5", "[::1]:80", "[::ffff:127.0.0.1]:55555", "[::ffff:127.9.9.9]:7"} {
		s := newServer(t, peerFixture())
		rec := doFrom(t, s, remote, "localhost:8080", pathOpenAI, oaBody(false, "s", "u"), session("exp1-worker-i1"))
		if got := answerOf(t, rec); got != "zero" {
			t.Errorf("peer %s: %q", remote, got)
		}
	}
	for _, remote := range []string{"", "garbage", "127.0.0.1", "[::1]", ":80", "localhost:80", "@"} {
		s := newServer(t, peerFixture())
		rec := doFrom(t, s, remote, "localhost:8080", pathOpenAI, oaBody(false, "s", "u"), session("exp1-worker-i1"))
		if rec.Code != http.StatusForbidden {
			t.Errorf("remote address %q: status %d, want 403 (fail closed)", remote, rec.Code)
		}
	}
}

func TestForwardingHeadersAreIgnored(t *testing.T) {
	s := newServer(t, peerFixture())
	spoof := map[string]string{
		"X-Session": "exp1-worker-i1", "X-Forwarded-For": "127.0.0.1", "Forwarded": "for=127.0.0.1", "X-Real-Ip": "127.0.0.1",
		"X-Forwarded-Host": "localhost", "X-Forwarded-Proto": "http",
	}
	rec := doFrom(t, s, "192.0.2.7:1", "127.0.0.1:8080", pathOpenAI, oaBody(false, "s", "u"), spoof)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a spoofed forwarding header admitted a foreign peer: status %d", rec.Code)
	}
	// And the other way: a loopback peer is not refused because a header names a
	// foreign address.
	rec = do(t, s, pathOpenAI, oaBody(false, "s", "u"), map[string]string{"X-Session": "exp1-worker-i1", "X-Forwarded-For": "203.0.113.50", "Forwarded": "for=203.0.113.50"})
	if got := answerOf(t, rec); got != "zero" {
		t.Fatalf("got %q", got)
	}
}

func TestHostHeaderMustBeKnown(t *testing.T) {
	accept := []string{"localhost", "localhost:8080", "LOCALHOST:1", "127.0.0.1", "127.0.0.1:65535", "[::1]", "[::1]:8080", "model.test:9"}
	refuse := []string{"", "example.com", "example.com:8080", "localhost.evil.test", "evil.localhost", "127.0.0.2", "0.0.0.0:80", "[::2]:80", "::1", "::1:80",
		"localhost:", "localhost:99999", "localhost:80x", "localhost@evil", "localhost/x", "[::1", "[::1]x", "a b", "127.0.0.1:80:80", "[127.0.0.1]:80"}
	for _, h := range accept {
		s := newServer(t, peerFixture(), func(c *Config) { c.Hosts = []string{"model.test"} })
		rec := doFrom(t, s, "127.0.0.1:1", h, pathOpenAI, oaBody(false, "s", "u"), session("exp1-worker-i1"))
		if rec.Code != 200 {
			t.Errorf("Host %q: status %d, want 200", h, rec.Code)
		}
	}
	for _, h := range refuse {
		s := newServer(t, peerFixture(), func(c *Config) { c.Hosts = []string{"model.test"} })
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080"+pathOpenAI, strings.NewReader(oaBody(false, "s", "u")))
		req.RemoteAddr = "127.0.0.1:1"
		req.Host = h
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("Host %q: status %d, want 403", h, rec.Code)
		}
		if s.Counts().Matched != 0 {
			t.Errorf("Host %q consumed a step", h)
		}
	}
}

func TestRequestWithOriginGets403(t *testing.T) {
	for _, origin := range []string{"http://localhost:8080", "null", "https://evil.test", ""} {
		s := newServer(t, peerFixture())
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080"+pathOpenAI, strings.NewReader(oaBody(false, "s", "u")))
		req.RemoteAddr = "127.0.0.1:1"
		req.Header["Origin"] = []string{origin}
		req.Header.Set("X-Session", "exp1-worker-i1")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || s.Counts().Matched != 0 {
			t.Errorf("Origin %q: status %d", origin, rec.Code)
		}
	}
}

func TestAllowPeerAdmitsExactlyThatRange(t *testing.T) {
	p, err := ParseAllowPeer("10.4.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(t, peerFixture(), func(c *Config) { c.AllowPeer = &p; c.Hosts = []string{"10.4.0.2"} })
	hdr := session("exp1-worker-i1")
	for remote, want := range map[string]int{
		"10.4.0.9:1": 200, "10.4.255.255:2": 200, "[::ffff:10.4.3.3]:3": 200,
		"10.5.0.1:1": 403, "10.3.255.255:1": 403, "127.0.0.1:1": 403, "[::1]:1": 403, "192.0.2.1:1": 403,
	} {
		rec := doFrom(t, s, remote, "10.4.0.2:8080", pathOpenAI, oaBody(false, "s", "u"), hdr)
		if rec.Code != want {
			t.Errorf("peer %s: status %d, want %d", remote, rec.Code, want)
		}
	}
	// The Host must still be known.
	if rec := doFrom(t, s, "10.4.0.9:1", "evil.test", pathOpenAI, oaBody(false, "s", "u"), hdr); rec.Code != 403 {
		t.Errorf("unknown Host from an admitted peer: status %d", rec.Code)
	}
}

func TestAllowPeerIPv6Range(t *testing.T) {
	p, err := ParseAllowPeer("2001:db8:5::/48")
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(t, peerFixture(), func(c *Config) { c.AllowPeer = &p })
	for remote, want := range map[string]int{"[2001:db8:5::7]:1": 200, "[2001:db8:5:ffff::1]:1": 200, "[2001:db8:6::1]:1": 403, "127.0.0.1:1": 403} {
		rec := doFrom(t, s, remote, "localhost:8080", pathOpenAI, oaBody(false, "s", "u"), session("exp1-worker-"+remote))
		if rec.Code != want {
			t.Errorf("peer %s: status %d, want %d", remote, rec.Code, want)
		}
	}
}

func TestParseAllowPeerRefusals(t *testing.T) {
	for _, bad := range []string{"", "10.0.0.0", "10.0.0.0/33", "0.0.0.0/0", "::/0", "::ffff:10.0.0.0/104", "fe80::1%eth0/64", "localhost/8", "10.0.0.0/8 ", "10.0.0.0/-1"} {
		if _, err := ParseAllowPeer(bad); err == nil {
			t.Errorf("ParseAllowPeer(%q) accepted", bad)
		}
	}
	p, err := ParseAllowPeer("10.1.2.3/16")
	if err != nil || p != netip.MustParsePrefix("10.1.0.0/16") {
		t.Fatalf("the range is masked: %v %v", p, err)
	}
	if _, err := New(Config{Fixture: loadFixture(t, peerFixture()), AllowPeer: &netip.Prefix{}}); err == nil {
		t.Fatal("New accepted an invalid allow-peer range")
	}
}

func TestListenAddressMustBeSpecific(t *testing.T) {
	for _, bad := range []string{"0.0.0.0:0", "[::]:0", "0.0.0.0:8080", "[::ffff:0.0.0.0]:0", ":8080", "localhost:8080", "8080", "", "127.0.0.1", "[fe80::1%eth0]:80", "224.0.0.1:80", "127.0.0.1:99999"} {
		if _, err := ParseListenAddr(bad); err == nil {
			t.Errorf("ParseListenAddr(%q) accepted", bad)
		}
		s := newServer(t, peerFixture())
		if _, err := s.Listen(bad); err == nil {
			t.Errorf("Listen(%q) accepted", bad)
		}
	}
	for _, good := range []string{"127.0.0.1:0", "[::1]:0", "127.0.0.1:8080", "192.0.2.5:80"} {
		if _, err := ParseListenAddr(good); err != nil {
			t.Errorf("ParseListenAddr(%q): %v", good, err)
		}
	}
}

func TestListenServesOverTCPAndChecksHost(t *testing.T) {
	s := newServer(t, peerFixture())
	addr, err := s.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if !addr.Addr().IsLoopback() || addr.Port() == 0 {
		t.Fatalf("bound %v", addr)
	}
	if _, err := s.Listen("127.0.0.1:0"); err == nil {
		t.Fatal("a second Listen was accepted")
	}
	client := tcpDo(t, 0)
	post := func(host string) int {
		req, err := http.NewRequest(http.MethodPost, "http://"+addr.String()+pathOpenAI, strings.NewReader(oaBody(false, "s", "u")))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Session", "exp1-worker-i1")
		if host != "" {
			req.Host = host
		}
		resp, err := client(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	if code := post(""); code != 200 {
		t.Fatalf("status %d", code)
	}
	if code := post("evil.test"); code != 403 {
		t.Fatalf("a foreign Host over TCP: status %d", code)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}
