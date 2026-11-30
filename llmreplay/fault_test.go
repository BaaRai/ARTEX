package llmreplay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func faultStep(kind, fields string) string {
	if fields != "" {
		fields = "," + fields
	}
	return `{"fault":{"kind":"` + kind + `"` + fields + `}}`
}

func statusStep(code int) string {
	return faultStep("http_status", fmt.Sprintf(`"status":%d,"retry_after_s":0,"body":"rate limit"`, code))
}

func repeat(step string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = step
	}
	return out
}

func faultFixture(dialect string, steps ...string) string {
	return fixtureDoc(dialect, "scripted", laneDoc("l", `{"session_role":"worker"}`, true, "fail", steps...))
}

// ---- the adapters' behaviour on faults, as a model (S0 item A5)

// outcome is what an adapter hands up after its retries: how many requests it
// put on the wire and what it ended with. kind is one of: content, empty,
// status:<code>, transport, read, decode.
type outcome struct {
	wire int
	kind string
}

// adapterModel follows what S0 recorded of the SDK adapters (retry.go,
// openai.go, anthropic.go): establishment retries on a transport error and on
// 408, 429, 500, 502, 503, 504 (3 retries, so 4 requests); other statuses are
// not retried; an empty OpenAI completion is re-requested twice; a read error
// after the status line is not retried; a stream frame that is not JSON is
// skipped; a non-stream body that is not JSON is a decode error. The harness
// tests through the real adapters check the same table against the real code.
type adapterModel struct {
	do           doer
	url, session string
	dialect      string
	stream       bool
	body         string
	maxRetries   int
	emptyRetries int
}

func retryableStatus(code int) bool {
	switch code {
	case 408, 429, 500, 502, 503, 504:
		return true
	}
	return false
}

func (a *adapterModel) establish(wire *int) (*http.Response, string) {
	for attempt := 0; ; attempt++ {
		*wire++
		req, err := http.NewRequest(http.MethodPost, a.url, strings.NewReader(a.body))
		if err != nil {
			return nil, "request:" + err.Error()
		}
		req.Header.Set("X-Session", a.session)
		req.Close = true
		resp, err := a.do(req)
		if err == nil && resp.StatusCode == 200 {
			return resp, ""
		}
		retryable := err != nil || retryableStatus(resp.StatusCode)
		if attempt >= a.maxRetries || !retryable {
			if err != nil {
				return nil, "transport"
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			return nil, fmt.Sprintf("status:%d", resp.StatusCode)
		}
		if resp != nil {
			resp.Body.Close()
		}
		time.Sleep(time.Millisecond)
	}
}

// read returns the kind of an established response.
func (a *adapterModel) read(resp *http.Response) string {
	data, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return "read"
	}
	text := string(data)
	switch {
	case a.dialect == dialectOpenAIChat && a.stream:
		r := decodeOpenAIStream(text)
		if r.text == "" && r.thinking == "" && len(r.tools) == 0 && (r.stop == "end_turn" || r.stop == "") {
			return "empty"
		}
	case a.dialect == dialectOpenAIChat:
		var r struct {
			Choices []struct {
				Message struct {
					Content   *string           `json:"content"`
					ToolCalls []json.RawMessage `json:"tool_calls"`
				} `json:"message"`
				FinishReason string `json:"finish_reason"`
			} `json:"choices"`
		}
		if json.Unmarshal(data, &r) != nil {
			return "decode"
		}
		if len(r.Choices) == 0 {
			return "decode"
		}
		m := r.Choices[0]
		if (m.Message.Content == nil || *m.Message.Content == "") && len(m.Message.ToolCalls) == 0 && (m.FinishReason == "stop" || m.FinishReason == "") {
			return "empty"
		}
	case a.stream:
		if r, _ := decodeAnthropicStream(text); r.text == "" && r.thinking == "" && len(r.tools) == 0 {
			return "empty"
		}
	default:
		var r struct {
			Content []json.RawMessage `json:"content"`
		}
		if json.Unmarshal(data, &r) != nil {
			return "decode"
		}
		if len(r.Content) == 0 {
			return "empty"
		}
	}
	return "content"
}

func (a *adapterModel) run() outcome {
	wire := 0
	for emptyAttempt := 0; ; emptyAttempt++ {
		resp, failed := a.establish(&wire)
		if resp == nil {
			return outcome{wire, failed}
		}
		kind := a.read(resp)
		if kind == "empty" && a.dialect == dialectOpenAIChat && emptyAttempt < a.emptyRetries {
			time.Sleep(time.Millisecond)
			continue
		}
		return outcome{wire, kind}
	}
}

type wireCombo struct {
	dialect string
	stream  bool
}

var wireCombos = []wireCombo{
	{dialectOpenAIChat, true}, {dialectOpenAIChat, false},
	{dialectAnthropicMessages, true}, {dialectAnthropicMessages, false},
}

func (c wireCombo) String() string { return fmt.Sprintf("%s/stream=%v", c.dialect, c.stream) }

func (c wireCombo) fixtureDialect() string { return `"` + c.dialect + `"` }

func (c wireCombo) path() string {
	if c.dialect == dialectOpenAIChat {
		return pathOpenAI
	}
	return pathAnthropic
}

func (c wireCombo) requestBody() string {
	if c.dialect == dialectOpenAIChat {
		return oaBody(c.stream, "system", "user")
	}
	return anBody(c.stream, "system", "user")
}

// wireRun serves the lane over TCP and lets the adapter model talk to it.
func wireRun(t *testing.T, c wireCombo, steps []string, timeout time.Duration) (outcome, *Server) {
	t.Helper()
	s := newServer(t, faultFixture(c.fixtureDialect(), steps...))
	addr, err := s.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &adapterModel{
		do: tcpDo(t, timeout), url: "http://" + addr.String() + c.path(), session: "exp1-worker-i1",
		dialect: c.dialect, stream: c.stream, body: c.requestBody(), maxRetries: 3, emptyRetries: 2,
	}
	return m.run(), s
}

// TestFaultWireCounts is the fault table of the design: what each fault makes
// an adapter do, in wire requests, with the retry intervals at 1 ms. The
// answer step after the faults must never be reached when the adapter gives up.
func TestFaultWireCounts(t *testing.T) {
	answer := textStep("answer", `{"input":10,"output":2}`)
	type row struct {
		name  string
		steps []string
		want  func(c wireCombo) outcome
		to    time.Duration // client timeout
	}
	same := func(o outcome) func(wireCombo) outcome { return func(wireCombo) outcome { return o } }
	var rows []row
	for _, code := range []int{408, 429, 500, 502, 503, 504} {
		rows = append(rows, row{fmt.Sprintf("%d retried, then given up", code), append(repeat(statusStep(code), 5), answer), same(outcome{4, fmt.Sprintf("status:%d", code)}), 0})
	}
	for _, code := range []int{400, 401, 403, 404, 413, 422, 501, 505, 529} {
		rows = append(rows, row{fmt.Sprintf("%d not retried", code), append(repeat(statusStep(code), 5), answer), same(outcome{1, fmt.Sprintf("status:%d", code)}), 0})
	}
	rows = append(rows,
		row{"429 then 503 then an answer", []string{statusStep(429), statusStep(503), answer}, same(outcome{3, "content"}), 0},
		row{"connection reset, given up", append(repeat(faultStep("reset", ""), 5), answer), same(outcome{4, "transport"}), 0},
		row{"connection reset once, then an answer", []string{faultStep("reset", ""), answer}, same(outcome{2, "content"}), 0},
		row{"stall past the client timeout", append(repeat(faultStep("stall", `"ms":2000`), 5), answer), same(outcome{4, "transport"}), 40 * time.Millisecond},
		row{"empty answers", append(repeat(faultStep("empty", ""), 5), answer), func(c wireCombo) outcome {
			if c.dialect == dialectOpenAIChat {
				return outcome{3, "empty"} // 1 + 2 empty-completion retries
			}
			return outcome{1, "empty"} // the Anthropic adapter does not retry
		}, 0},
		row{"empty once, then an answer", []string{faultStep("empty", ""), answer}, func(c wireCombo) outcome {
			if c.dialect == dialectOpenAIChat {
				return outcome{2, "content"}
			}
			return outcome{1, "empty"}
		}, 0},
		row{"malformed", append(repeat(faultStep("malformed", ""), 5), answer), func(c wireCombo) outcome {
			switch {
			case !c.stream:
				return outcome{1, "decode"} // a body that is not JSON is an error, not retried
			case c.dialect == dialectOpenAIChat:
				return outcome{3, "empty"} // the frame is skipped silently; the empty answer is retried
			}
			return outcome{1, "empty"} // skipped silently
		}, 0},
		row{"stream cut after 0 events", append(repeat(faultStep("truncate_stream", `"after_events":0`), 5), answer), same(outcome{1, "read"}), 0},
		row{"stream cut after committed content", append(repeat(faultStep("truncate_stream", `"after_events":3`), 5), answer), same(outcome{1, "read"}), 0},
		row{"stream cut after more events than it has", append(repeat(faultStep("truncate_stream", `"after_events":900`), 5), answer), same(outcome{1, "read"}), 0},
	)
	for _, r := range rows {
		for _, c := range wireCombos {
			t.Run(r.name+"/"+c.String(), func(t *testing.T) {
				got, s := wireRun(t, c, r.steps, r.to)
				if want := r.want(c); got != want {
					t.Fatalf("adapter outcome %+v, want %+v", got, want)
				}
				ex := s.Exchanges()
				if len(ex) != got.wire {
					t.Fatalf("the server saw %d requests, the adapter sent %d", len(ex), got.wire)
				}
				if last := ex[len(ex)-1].Step; last != got.wire-1 {
					t.Fatalf("last step served = %d, want %d", last, got.wire-1)
				}
				s.CheckClean(t)
			})
		}
	}
}

func TestHTTPStatusFaultWire(t *testing.T) {
	for _, dialect := range []string{`"openai-chat"`, `"anthropic-messages"`} {
		c := wireCombo{strings.Trim(dialect, `"`), true}
		steps := []string{
			faultStep("http_status", `"status":429,"retry_after_s":7,"body":"quota exceeded, rate limit"`),
			faultStep("http_status", `"status":503`),
			faultStep("http_status", `"status":529,"retry_after_s":0,"body":"overloaded"`),
		}
		s := newServer(t, faultFixture(dialect, steps...))
		hdr := session("exp1-worker-i1")
		rec := do(t, s, c.path(), c.requestBody(), hdr)
		if rec.Code != 429 || respBody(t, rec) != "quota exceeded, rate limit" || rec.Header().Get("Retry-After") != "7" {
			t.Fatalf("%s: 429 step: %d %q retry-after %q", dialect, rec.Code, respBody(t, rec), rec.Header().Get("Retry-After"))
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
			t.Fatalf("content type %q", ct)
		}
		rec = do(t, s, c.path(), c.requestBody(), hdr)
		if rec.Code != 503 || respBody(t, rec) != "" || len(rec.Header().Values("Retry-After")) != 0 {
			t.Fatalf("%s: 503 step: %d %q %v", dialect, rec.Code, respBody(t, rec), rec.Header())
		}
		rec = do(t, s, c.path(), c.requestBody(), hdr)
		if rec.Code != 529 || rec.Header().Get("Retry-After") != "0" {
			t.Fatalf("%s: 529 step: %d retry-after %q", dialect, rec.Code, rec.Header().Get("Retry-After"))
		}
		ex := s.Exchanges()
		if ex[0].Fault != "http_status" || ex[0].Status != 429 || ex[0].Usage != nil || ex[2].Status != 529 {
			t.Fatalf("exchanges = %+v", ex)
		}
		s.CheckClean(t)
	}
}

func TestEmptyFaultAnswersWithoutContentOrUsage(t *testing.T) {
	for _, c := range wireCombos {
		s := newServer(t, faultFixture(c.fixtureDialect(), faultStep("empty", "")))
		rec := do(t, s, c.path(), c.requestBody(), session("exp1-worker-i1"))
		if rec.Code != 200 {
			t.Fatalf("%s: status %d", c, rec.Code)
		}
		body := respBody(t, rec)
		switch {
		case c.dialect == dialectOpenAIChat && c.stream:
			if r := decodeOpenAIStream(body); r.text != "" || len(r.tools) != 0 || r.usage != nil || r.stop != "end_turn" || !r.done {
				t.Errorf("%s: %+v", c, r)
			}
		case c.dialect == dialectOpenAIChat:
			text, finish, usage, tools := oaText(t, body)
			if text != "" || finish != "end_turn" || usage != nil || len(tools) != 0 {
				t.Errorf("%s: %q %q %+v %+v", c, text, finish, usage, tools)
			}
		case c.stream:
			if r, _ := decodeAnthropicStream(body); r.text != "" || len(r.tools) != 0 || r.usage != nil || r.stop != "end_turn" || !r.done {
				t.Errorf("%s: %+v", c, r)
			}
		default:
			text, _, stop, usage, tools := anText(t, body)
			if text != "" || stop != "end_turn" || usage != nil || len(tools) != 0 || !strings.Contains(body, `"content":[]`) {
				t.Errorf("%s: %q %q %+v %+v", c, text, stop, usage, tools)
			}
		}
		if ex := s.Exchanges()[0]; ex.Fault != "empty" || ex.Status != 200 {
			t.Errorf("%s: exchange %+v", c, ex)
		}
	}
}

func TestMalformedFaultFrames(t *testing.T) {
	for _, c := range wireCombos {
		s := newServer(t, faultFixture(c.fixtureDialect(), faultStep("malformed", "")))
		rec := do(t, s, c.path(), c.requestBody(), session("exp1-worker-i1"))
		body := respBody(t, rec)
		if rec.Code != 200 {
			t.Fatalf("%s: status %d", c, rec.Code)
		}
		if !c.stream {
			if json.Valid([]byte(body)) || rec.Header().Get("Content-Length") != fmt.Sprint(len(body)) {
				t.Errorf("%s: body valid=%v length header %q", c, json.Valid([]byte(body)), rec.Header().Get("Content-Length"))
			}
			continue
		}
		msgs := parseSSE(body)
		bad := 0
		for _, m := range msgs {
			if m.data != "[DONE]" && !json.Valid([]byte(m.data)) {
				bad++
			}
		}
		if bad != 1 {
			t.Errorf("%s: %d frames are not valid JSON, want exactly 1", c, bad)
		}
		if c.dialect == dialectOpenAIChat && msgs[len(msgs)-1].data != "[DONE]" {
			t.Errorf("%s: the stream must end with [DONE] after the bad frame", c)
		}
	}
}

// serveCatchingAbort runs the handler and reports whether it dropped the
// connection (the panic net/http uses for that).
func serveCatchingAbort(s *Server, rec *httptest.ResponseRecorder, req *http.Request) (aborted bool) {
	defer func() {
		if r := recover(); r != nil {
			if r != http.ErrAbortHandler {
				panic(r)
			}
			aborted = true
		}
	}()
	s.ServeHTTP(rec, req)
	return false
}

func newPost(path, body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080"+path, strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("X-Session", "exp1-worker-i1")
	return req
}

func TestResetDropsTheConnectionBeforeAnyByte(t *testing.T) {
	c := wireCombos[0]
	s := newServer(t, faultFixture(c.fixtureDialect(), faultStep("reset", "")))
	rec := httptest.NewRecorder()
	if !serveCatchingAbort(s, rec, newPost(c.path(), c.requestBody())) {
		t.Fatal("the handler did not drop the connection")
	}
	if rec.Body.Len() != 0 || rec.Flushed {
		t.Fatalf("bytes were written before the reset: %q", rec.Body.String())
	}
	if ex := s.Exchanges()[0]; ex.Fault != "reset" || ex.Status != 0 {
		t.Fatalf("exchange = %+v", ex)
	}
}

func TestStallHoldsThenDropsAndIsReleased(t *testing.T) {
	c := wireCombos[0]
	// The hold ends: the connection is dropped, no answer is invented.
	s := newServer(t, faultFixture(c.fixtureDialect(), faultStep("stall", `"ms":30`)))
	rec := httptest.NewRecorder()
	start := time.Now()
	if !serveCatchingAbort(s, rec, newPost(c.path(), c.requestBody())) {
		t.Fatal("a stall that ran out did not drop the connection")
	}
	if d := time.Since(start); d < 25*time.Millisecond {
		t.Fatalf("held for %v, want about 30ms", d)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("bytes written during a stall: %q", rec.Body.String())
	}
	if ex := s.Exchanges()[0]; ex.Fault != "stall" || ex.Status != 0 {
		t.Fatalf("exchange = %+v", ex)
	}

	// A client that gives up releases the handler at once.
	s = newServer(t, faultFixture(c.fixtureDialect(), faultStep("stall", `"ms":5000`)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool)
	go func() {
		done <- serveCatchingAbort(s, httptest.NewRecorder(), newPost(c.path(), c.requestBody()).WithContext(ctx))
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case aborted := <-done:
		if aborted {
			t.Fatal("a cancelled request must just return")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the stall was not released by the client going away")
	}

	// Closing the server releases a stall too.
	s = newServer(t, faultFixture(c.fixtureDialect(), faultStep("stall", `"ms":5000`)))
	go func() { done <- serveCatchingAbort(s, httptest.NewRecorder(), newPost(c.path(), c.requestBody())) }()
	time.Sleep(20 * time.Millisecond)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not release a stalled request")
	}
}

func TestTruncatedStreamEndsWithAnErrorAfterTheCutEvents(t *testing.T) {
	cases := []struct {
		c      wireCombo
		after  int
		events int    // complete events the client must have seen
		text   string // text assembled from them
	}{
		{wireCombos[0], 0, 0, ""},
		{wireCombos[0], 1, 1, ""},      // OpenAI: the role chunk
		{wireCombos[0], 2, 2, "trunc"}, // role chunk, first text delta
		{wireCombos[0], 4, 4, "truncated"},
		{wireCombos[2], 0, 0, ""},
		{wireCombos[2], 3, 3, "trunc"}, // Anthropic: message_start, block start, first delta
		{wireCombos[2], 5, 5, "truncated"},
		{wireCombos[2], 900, 7, "truncated"}, // more than the stream has: all of it, still no clean end
	}
	for _, tc := range cases {
		s := newServer(t, faultFixture(tc.c.fixtureDialect(), faultStep("truncate_stream", fmt.Sprintf(`"after_events":%d`, tc.after))))
		addr, err := s.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest(http.MethodPost, "http://"+addr.String()+tc.c.path(), strings.NewReader(tc.c.requestBody()))
		req.Header.Set("X-Session", "exp1-worker-i1")
		resp, err := tcpDo(t, 0)(req)
		if err != nil {
			t.Fatalf("%s after %d: %v", tc.c, tc.after, err)
		}
		data, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !errors.Is(rerr, io.ErrUnexpectedEOF) {
			t.Fatalf("%s after %d: status %d, read error %v, want an unexpected EOF", tc.c, tc.after, resp.StatusCode, rerr)
		}
		got := len(parseSSE(string(data)))
		if got != tc.events {
			t.Errorf("%s after %d: %d events, want %d", tc.c, tc.after, got, tc.events)
		}
		var text string
		if tc.c.dialect == dialectOpenAIChat {
			text = decodeOpenAIStream(string(data)).text
		} else {
			r, _ := decodeAnthropicStream(string(data))
			text = r.text
		}
		if text != tc.text {
			t.Errorf("%s after %d: text %q, want %q", tc.c, tc.after, text, tc.text)
		}
		if ex := s.Exchanges()[0]; ex.Fault != "truncate_stream" || ex.Status != 200 {
			t.Errorf("exchange = %+v", ex)
		}
	}
}

func TestTruncatedNonStreamBodyIsShort(t *testing.T) {
	for _, c := range []wireCombo{wireCombos[1], wireCombos[3]} {
		s := newServer(t, faultFixture(c.fixtureDialect(), faultStep("truncate_stream", `"after_events":2`)))
		addr, err := s.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest(http.MethodPost, "http://"+addr.String()+c.path(), strings.NewReader(c.requestBody()))
		req.Header.Set("X-Session", "exp1-worker-i1")
		resp, err := tcpDo(t, 0)(req)
		if err != nil {
			t.Fatal(err)
		}
		data, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !errors.Is(rerr, io.ErrUnexpectedEOF) || resp.ContentLength <= int64(len(data)) || len(data) == 0 {
			t.Fatalf("%s: read %d of %d bytes, error %v", c, len(data), resp.ContentLength, rerr)
		}
	}
}

func TestFaultTakesAStepAndTheLaneGoesOn(t *testing.T) {
	c := wireCombos[1]
	s := newServer(t, faultFixture(c.fixtureDialect(), statusStep(429), textStep("after the fault", `{"input":9,"output":1}`), statusStep(500)))
	hdr := session("exp1-worker-i1")
	if rec := do(t, s, c.path(), c.requestBody(), hdr); rec.Code != 429 {
		t.Fatalf("first: %d", rec.Code)
	}
	rec := do(t, s, c.path(), c.requestBody(), hdr)
	if text, _, usage, _ := oaText(t, respBody(t, rec)); text != "after the fault" || usage == nil || usage.in != 9 {
		t.Fatalf("second: %q %+v", text, usage)
	}
	// Another session on the same lane has its own counter and meets the fault first.
	if rec := do(t, s, c.path(), c.requestBody(), session("exp1-worker-i2")); rec.Code != 429 {
		t.Fatalf("other session: %d", rec.Code)
	}
	if rec := do(t, s, c.path(), c.requestBody(), hdr); rec.Code != 500 {
		t.Fatalf("third: %d", rec.Code)
	}
	ex := s.Exchanges()
	if ex[0].Step != 0 || ex[1].Step != 1 || ex[2].Step != 0 || ex[3].Step != 2 || ex[0].Fault == "" || ex[1].Fault != "" {
		t.Fatalf("exchanges = %+v", ex)
	}
	if c := s.Counts(); c.Matched != 4 || c.Unmatched != 0 {
		t.Fatalf("counts = %+v", c)
	}
	s.CheckClean(t)
}

func TestEveryFaultKindIsServed(t *testing.T) {
	steps := map[string]string{
		"http_status":     statusStep(500),
		"stall":           faultStep("stall", `"ms":1`),
		"truncate_stream": faultStep("truncate_stream", `"after_events":1`),
		"empty":           faultStep("empty", ""),
		"malformed":       faultStep("malformed", ""),
		"reset":           faultStep("reset", ""),
	}
	for _, c := range wireCombos {
		for kind, step := range steps {
			s := newServer(t, faultFixture(c.fixtureDialect(), step))
			serveCatchingAbort(s, httptest.NewRecorder(), newPost(c.path(), c.requestBody()))
			if n := s.Counts().RenderErrors; n != 0 {
				t.Errorf("%s %s: render errors %d (%q)", c, kind, n, s.errs)
			}
			if ex := s.Exchanges(); len(ex) != 1 || ex[0].Fault != kind {
				t.Errorf("%s %s: exchanges %+v", c, kind, ex)
			}
		}
	}
}
