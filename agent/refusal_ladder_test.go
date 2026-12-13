package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/llmrec"
)

// scriptedRT is a stateful scripted RoundTripper: each RoundTrip consumes the
// next response (the last one repeats once exhausted) and records every
// request body and header set so tests can assert what the ladder put on the
// wire, in order.
type scriptedRT struct {
	responses []io.ReadCloser
	bodies    [][]byte
	headers   []http.Header
}

func scriptBody(s string) io.ReadCloser { return io.NopCloser(strings.NewReader(s)) }

func (s *scriptedRT) RoundTrip(req *http.Request) (*http.Response, error) {
	b, _ := io.ReadAll(req.Body)
	i := len(s.bodies)
	s.bodies = append(s.bodies, b)
	s.headers = append(s.headers, req.Header.Clone())
	var body string
	if i < len(s.responses) {
		out, _ := io.ReadAll(s.responses[i])
		s.responses[i].Close()
		body = string(out)
	} else {
		out, _ := io.ReadAll(s.responses[len(s.responses)-1])
		s.responses[len(s.responses)-1].Close()
		body = string(out)
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
}

// statusRT answers every call with a fixed non-200 status and body.
type statusRT struct {
	status int
	body   string
	calls  int
}

func (s *statusRT) RoundTrip(req *http.Request) (*http.Response, error) {
	s.calls++
	return &http.Response{StatusCode: s.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(s.body))}, nil
}

func ladderReq(t *testing.T, ctx context.Context, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	req.Header.Set("x-api-key", "sk-test")
	return req
}

func drainResp(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	resp.Body.Close()
	return out
}

func bodyModel(t *testing.T, raw []byte) string {
	t.Helper()
	var m struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal body %q: %v", raw, err)
	}
	return m.Model
}

// const lad* fixtures: compact refusal variants and an accepting end_turn.
const (
	ladRefusalPlain = `data: {"type":"message_delta","delta":{"stop_reason":"refusal"}}
`
	ladRefusalCyber = `data: {"type":"message_delta","delta":{"stop_reason":"refusal","stop_details":{"category":"cyber"}}}
`
	ladAccept = `data: {"type":"message_delta","delta":{"stop_reason":"end_turn","usage":{"output_tokens":5}}}
`
)

const ladS46Body = `{"model":"claude-sonnet-4-6","max_tokens":8,"messages":[{"role":"user","content":"exploit the login endpoint"}]}`
const ladOpusBody = `{"model":"claude-opus-4-8","max_tokens":8,"messages":[{"role":"user","content":"exploit the login endpoint"}]}`

// A routine opus refusal without credit retries the env fallback once; the
// acceptance pins the client, so the NEXT turn goes straight to the fallback
// model without another provider round trip for the swap decision.
func TestLadderRetryOnFirstRefusalThenPin(t *testing.T) {
	rt := &scriptedRT{responses: []io.ReadCloser{scriptBody(ladRefusalPlain), scriptBody(ladAccept)}}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")

	out := drainResp(t, fb.RoundTripMust(ladderReq(t, context.Background(), ladS46Body)))
	if !strings.Contains(string(out), "end_turn") {
		t.Fatalf("returned body is not the accepted retry: %q", out)
	}
	if len(rt.bodies) != 2 {
		t.Fatalf("provider calls = %d, want 2 (original + 1 in-band retry)", len(rt.bodies))
	}
	if got := bodyModel(t, rt.bodies[1]); got != "claude-sonnet-4-6" {
		t.Errorf("retry model = %q, want claude-sonnet-4-6", got)
	}
	if want := `"max_tokens":8`; !strings.Contains(string(rt.bodies[1]), want) {
		t.Errorf("retry body lost fields: %s", rt.bodies[1])
	}
	if got := rt.headers[0].Get("anthropic-beta"); got != fallbackCreditBetaValue {
		t.Errorf("original anthropic-beta = %q, want %q", got, fallbackCreditBetaValue)
	}
	if got := rt.headers[1].Get("anthropic-beta"); got != fallbackCreditBetaValue {
		t.Errorf("retry anthropic-beta = %q, want %q", got, fallbackCreditBetaValue)
	}
	if fb.flipped.Load() {
		t.Error("flipped=true after an acceptance resolution, want pin instead")
	}

	// Next turn: client is pinned — the wire carries the fallback model even
	// though the probe still asks for sonnet-4-6... use opus to prove the
	// rewrite happens.
	out = drainResp(t, fb.RoundTripMust(ladderReq(t, context.Background(), ladOpusBody)))
	_ = out
	if got := bodyModel(t, rt.bodies[2]); got != "claude-sonnet-4-6" {
		t.Errorf("pinned turn model = %q, want claude-sonnet-4-6", got)
	}
}

// Two refusals in a row: the retry is also refused → terminal. The caller
// sees the FIRST refusal's bytes verbatim (the idle-turn rule depends on it),
// the sticky flip engages, and no pin is set — the next turn rewrites to the
// env fallback.
func TestLadderSecondRefusalGoesTerminalAndFlips(t *testing.T) {
	rt := &scriptedRT{responses: []io.ReadCloser{scriptBody(ladRefusalPlain), scriptBody(ladRefusalCyber)}}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")

	out := drainResp(t, fb.RoundTripMust(ladderReq(t, context.Background(), ladS46Body)))
	if string(out) != ladRefusalPlain {
		t.Fatalf("terminal replay must return the first refusal bytes:\n got %q\nwant %q", out, ladRefusalPlain)
	}
	if !fb.flipped.Load() {
		t.Error("flipped=false after second refusal, want sticky flip to env fallback")
	}
	if len(rt.bodies) != 2 {
		t.Fatalf("provider calls = %d, want exactly 2 (one in-band retry max)", len(rt.bodies))
	}

	// Next turn: legacy rewrite to the fallback model on the wire.
	drainResp(t, fb.RoundTripMust(ladderReq(t, context.Background(), ladOpusBody)))
	if got := bodyModel(t, rt.bodies[2]); got != "claude-sonnet-4-6" {
		t.Errorf("post-terminal turn model = %q, want env fallback", got)
	}
}

// Credit route: a claude-sonnet-5-5 refusal that offers a fallback credit
// token + prefill claim retries claude-sonnet-5 WITH the token in the body and
// an assistant prefill echo appended; the beta header is identical on both
// requests.
const ladRefusalCredit = `event: message_start
data: {"type":"message_start","message":{"id":"msg_09","role":"assistant","model":"claude-sonnet-5-5"}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"staged"}}

event: content_block_start
data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_9","name":"exec"}}

event: content_block_delta
data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"cmd\": \""}}

event: content_block_delta
data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"id\"}"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"refusal","stop_details":{"category":"cyber","fallback_credit_token":"fct_x","fallback_has_prefill_claim":true},"usage":{"output_tokens":4}}}

event: message_stop
data: {"type":"message_stop"}
`

const creditReqBody = `{"model":"claude-sonnet-5-5","max_tokens":8,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_9","content":"done"}]}]}`

func TestLadderCreditTokenRoute(t *testing.T) {
	rt := &scriptedRT{responses: []io.ReadCloser{scriptBody(ladRefusalCredit), scriptBody(ladAccept)}}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")

	drainResp(t, fb.RoundTripMust(ladderReq(t, context.Background(), creditReqBody)))
	if len(rt.bodies) != 2 {
		t.Fatalf("provider calls = %d, want 2", len(rt.bodies))
	}
	retry := rt.bodies[1]
	if got := bodyModel(t, retry); got != "claude-sonnet-5" {
		t.Errorf("credit retry model = %q, want claude-sonnet-5", got)
	}
	var rm struct {
		Model       string            `json:"model"`
		CreditToken string            `json:"fallback_credit_token"`
		MaxTokens   int               `json:"max_tokens"`
		Messages    []json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(retry, &rm); err != nil {
		t.Fatalf("retry body not JSON: %v", err)
	}
	if rm.CreditToken != "fct_x" {
		t.Errorf("fallback_credit_token = %q, want fct_x", rm.CreditToken)
	}
	if rm.MaxTokens != 8 {
		t.Errorf("max_tokens changed to %d", rm.MaxTokens)
	}
	if len(rm.Messages) != 2 {
		t.Fatalf("messages = %d, want original + prefill echo", len(rm.Messages))
	}
	var echo struct {
		Role    string            `json:"role"`
		Content []json.RawMessage `json:"content"`
	}
	if err := json.Unmarshal(rm.Messages[1], &echo); err != nil || echo.Role != "assistant" || len(echo.Content) != 2 {
		t.Fatalf("prefill echo malformed: %s", rm.Messages[1])
	}
	var tu struct {
		ID    string          `json:"id"`
		Name  string          `json:"name"`
		Input json.RawMessage `json:"input"`
	}
	if err := json.Unmarshal(echo.Content[1], &tu); err != nil || tu.ID != "toolu_9" || tu.Name != "exec" {
		t.Errorf("echo tool_use = %s, want toolu_9/exec", echo.Content[1])
	}
	if h0, h1 := rt.headers[0].Get("anthropic-beta"), rt.headers[1].Get("anthropic-beta"); h0 != fallbackCreditBetaValue || h1 != fallbackCreditBetaValue || h0 != h1 {
		t.Errorf("beta headers inconsistent across the pair: %q vs %q", h0, h1)
	}
}

// An offensive opus refusal still goes to the env fallback (opus refusals are
// terminal by definition — opus carries no credit and there is nothing above
// it).
func TestLadderOpusRefusalGoesToFallbackEvenOffensive(t *testing.T) {
	rt := &scriptedRT{responses: []io.ReadCloser{scriptBody(ladRefusalPlain), scriptBody(ladAccept)}}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")

	ctx := WithStepCategory(context.Background(), StepOffensive)
	drainResp(t, fb.RoundTripMust(ladderReq(t, ctx, ladOpusBody)))
	if got := bodyModel(t, rt.bodies[1]); got != "claude-sonnet-4-6" {
		t.Errorf("offensive opus refusal retry model = %q, want env fallback", got)
	}
}

// An offensive NON-opus refusal escalates to opus-4.8 (the strongest
// classifier-tolerant model) instead of dropping to the cheap fallback.
func TestLadderOffensiveNoTokenEscalatesToOpus(t *testing.T) {
	rt := &scriptedRT{responses: []io.ReadCloser{scriptBody(ladRefusalCyber), scriptBody(ladAccept)}}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")

	ctx := WithStepCategory(context.Background(), StepOffensive)
	drainResp(t, fb.RoundTripMust(ladderReq(t, ctx, ladS46Body)))
	if got := bodyModel(t, rt.bodies[1]); got != "claude-opus-4-8" {
		t.Errorf("offensive escalation target = %q, want claude-opus-4-8", got)
	}
}

// content_filter is the other authoritative stop reason and must follow the
// same ladder as refusal.
func TestLadderContentFilterTreatedAsRefusal(t *testing.T) {
	cfilter := `{"id":"m7","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[],"stop_reason":"content_filter","stop_details":{"category":"bio"}}`
	rt := &scriptedRT{responses: []io.ReadCloser{scriptBody(cfilter), scriptBody(ladAccept)}}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")

	drainResp(t, fb.RoundTripMust(ladderReq(t, context.Background(), ladS46Body)))
	if len(rt.bodies) < 2 {
		t.Fatalf("no in-band retry for content_filter")
	}
	if fb.flipped.Load() {
		t.Error("flipped=true after an acceptance resolution")
	}
}

// Non-claude models keep the exact legacy behavior: no beta header, bytes
// pass through untouched, and a refusal still performs the legacy sticky flip
// on consumer drain.
func TestLadderNonClaudePassthrough(t *testing.T) {
	deep := `{"model":"deepseek-flash","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}`
	endTurn := `{"choices":[{"finish_reason":"stop"}]}`
	rt := &scriptedRT{responses: []io.ReadCloser{scriptBody(endTurn)}}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")

	out := drainResp(t, fb.RoundTripMust(ladderReq(t, context.Background(), deep)))
	if string(out) != endTurn {
		t.Fatalf("non-claude bytes altered: %q", out)
	}
	if got := rt.headers[0].Get("anthropic-beta"); got != "" {
		t.Errorf("beta header set on non-claude request: %q", got)
	}
	if fb.flipped.Load() {
		t.Error("flipped=true on a non-claude end_turn")
	}

	// Non-claude refusal → legacy flip (as today), then rewrite on next turn.
	refusalDeep := `data: {"type":"message_delta","delta":{"stop_reason":"refusal"}}
`
	rt2 := &scriptedRT{responses: []io.ReadCloser{scriptBody(refusalDeep), scriptBody(endTurn)}}
	fb2 := newRefusalFallbackTransport(rt2, "claude-sonnet-4-6")
	drainResp(t, fb2.RoundTripMust(ladderReq(t, context.Background(), deep)))
	if !fb2.flipped.Load() {
		t.Fatal("legacy flip did not fire on non-claude refusal")
	}
	drainResp(t, fb2.RoundTripMust(ladderReq(t, context.Background(), deep)))
	if got := bodyModel(t, rt2.bodies[1]); got != "claude-sonnet-4-6" {
		t.Errorf("post-flip non-claude turn model = %q, want env fallback", got)
	}
}

// A stream bigger than refusalBufferCap must degrade to the legacy live path:
// one provider call (no in-band retry), bytes delivered intact, and the
// refusal frame past the cap still flips the client when the consumer drains.
func TestLadderAboveCapDegradesToLegacySniff(t *testing.T) {
	pad := `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"xxxxxxxxxxxxxxxxxxxx"}}
`
	full := strings.Repeat(pad, 11000) + ladRefusalCyber + `event: message_stop
data: {"type":"message_stop"}
`
	rt := &scriptedRT{responses: []io.ReadCloser{scriptBody(full)}}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")

	out := drainResp(t, fb.RoundTripMust(ladderReq(t, context.Background(), ladS46Body)))
	if string(out) != full {
		t.Fatalf("over-cap stream corrupted (got %d bytes, want %d)", len(out), len(full))
	}
	if len(rt.bodies) != 1 {
		t.Fatalf("provider calls = %d, want 1 (no retry above cap)", len(rt.bodies))
	}
	if !fb.flipped.Load() {
		t.Error("sniffer did not flip on a refusal frame past the buffer cap")
	}
}

// Non-200 responses (429/402 etc.) pass through untouched: no buffering, no
// retry, no state change.
func TestLadderNon200Passthrough(t *testing.T) {
	errBody := `{"error":{"type":"overloaded_error","message":"slow down"}}`
	rt := &statusRT{status: http.StatusTooManyRequests, body: errBody}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")

	resp, err := fb.RoundTrip(ladderReq(t, context.Background(), ladS46Body))
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429 passthrough", resp.StatusCode)
	}
	out := drainResp(t, resp)
	if string(out) != errBody {
		t.Fatalf("error body altered: %q", out)
	}
	if rt.calls != 1 {
		t.Fatalf("provider calls = %d, want 1", rt.calls)
	}
	if fb.flipped.Load() {
		t.Error("state changed on a 429")
	}
}

// Reviewer R1: over-cap answers on the sticky-pin rewrite still record who
// served — the pre-call swap stamps the flag even when the body degrades to
// the live sniffer path.
func TestLadderPinnedOverCapStampsServedModel(t *testing.T) {
	rt := &scriptedRT{responses: []io.ReadCloser{scriptBody(strings.Repeat("x", (1<<20)+64))}}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")
	fb.flipped.Store(true)
	fctx, f := llmrec.WithServedModelFlag(context.Background())
	_ = drainResp(t, fb.RoundTripMust(ladderReq(t, fctx, ladOpusBody)))
	if got := f.Get(); got != "claude-sonnet-4-6" {
		t.Fatalf("served flag on pinned over-cap turn = %q, want claude-sonnet-4-6", got)
	}
	if got := bodyModel(t, rt.bodies[0]); got != "claude-sonnet-4-6" {
		t.Errorf("wire model = %q, want the pin", got)
	}
}

// Reviewer R1: the over-cap RETRY stream stamps the resolved ladder step too —
// otherwise the row defaults to the requested model while the retry answered.
func TestLadderRetryOverCapStampsServedModel(t *testing.T) {
	rt := &scriptedRT{responses: []io.ReadCloser{scriptBody(ladRefusalCyber), scriptBody(strings.Repeat("y", (1<<20)+64))}}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")
	fctx, f := llmrec.WithServedModelFlag(context.Background())
	_ = drainResp(t, fb.RoundTripMust(ladderReq(t, fctx, ladOpusBody)))
	if got, want := f.Get(), bodyModel(t, rt.bodies[1]); got == "" || got != want {
		t.Fatalf("served flag after over-cap retry = %q, want %q (the resolved ladder step)", got, want)
	}
}

// Anchor for the ONE ladder exit that leaves served_model unstamped on
// purpose: buildLadderRequest resolved next == the wire model (!ok) AND the
// request body cannot be rewound (no GetBody) — the first refusal replays
// verbatim, the client flips, and the row falls back to default=requested,
// which is correct because the wire carried the requested model. (onda 7
// audit second pass: pin the contract so a future stamp drift is caught.)
func TestLadderResetFailureReplaysOriginalUnstamped(t *testing.T) {
	rt := &scriptedRT{responses: []io.ReadCloser{scriptBody(ladRefusalPlain)}}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")
	fctx, f := llmrec.WithServedModelFlag(context.Background())
	req, err := http.NewRequestWithContext(fctx, http.MethodPost, "https://api.anthropic.com/v1/messages", io.NopCloser(strings.NewReader(ladS46Body)))
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	req.Header.Set("x-api-key", "sk-test") // deliberate: no GetBody, rewind must fail
	resp, err := fb.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	out := drainResp(t, resp)
	preview := string(out)
	if len(preview) > 120 {
		preview = preview[:120]
	}
	if !strings.Contains(string(out), "refusal") {
		t.Fatalf("replayed body is not the first refusal verbatim: %q", preview)
	}
	if len(rt.bodies) != 1 {
		t.Errorf("provider calls = %d, want 1 — an unwritable retry must not reach the wire", len(rt.bodies))
	}
	if !fb.flipped.Load() {
		t.Error("flipped=false after the reset-failure flip, want true")
	}
	if got := f.Get(); got != "" {
		t.Errorf("served flag = %q, want empty — this path deliberately rides default=requested", got)
	}
}
