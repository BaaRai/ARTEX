package agent

import (
	"bytes"
	"encoding/json"
	"testing"
)

// Pure: a compact SSE stream whose message_delta carries the full fallback
// credit offer (token + prefill claim) and whose content blocks include a
// text block plus a tool_use whose input arrives as partial_json fragments —
// every field must be extracted, including the accumulated tool input.
func TestDetectRefusalSSEWithCreditAndPrefill(t *testing.T) {
	buf := []byte(`event: message_start
data: {"type":"message_start","message":{"id":"msg_01","role":"assistant","model":"claude-sonnet-5-5"}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"scanning attack surface"}}

event: content_block_start
data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_9","name":"exec"}}

event: content_block_delta
data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"cmd\": \""}}

event: content_block_delta
data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"nmap -sV\"}"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"refusal","stop_details":{"category":"cyber","fallback_credit_token":"fct_abc123","fallback_has_prefill_claim":true},"usage":{"output_tokens":4}}}

event: message_stop
data: {"type":"message_stop"}
`)
	sig := detectRefusalInBuffer(buf)
	if !sig.isRefusal() || sig.stopReason != "refusal" {
		t.Fatalf("stopReason = %q, want refusal", sig.stopReason)
	}
	if sig.category != "cyber" {
		t.Errorf("category = %q, want cyber", sig.category)
	}
	if sig.creditToken == nil || *sig.creditToken != "fct_abc123" {
		t.Errorf("creditToken = %v, want fct_abc123", sig.creditToken)
	}
	if sig.hasPrefillClaim == nil || !*sig.hasPrefillClaim {
		t.Errorf("hasPrefillClaim = %v, want true", sig.hasPrefillClaim)
	}
	if sig.messageID != "msg_01" {
		t.Errorf("messageID = %q, want msg_01", sig.messageID)
	}
	if len(sig.prefill) != 2 {
		t.Fatalf("prefill blocks = %d, want 2 (%s)", len(sig.prefill), sig.prefill)
	}
	var txt struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(sig.prefill[0], &txt); err != nil || txt.Type != "text" || txt.Text != "scanning attack surface" {
		t.Errorf("prefill[0] = %s, want text block with the streamed text", sig.prefill[0])
	}
	var tu struct {
		Type  string          `json:"type"`
		ID    string          `json:"id"`
		Name  string          `json:"name"`
		Input json.RawMessage `json:"input"`
	}
	if err := json.Unmarshal(sig.prefill[1], &tu); err != nil || tu.Type != "tool_use" || tu.ID != "toolu_9" || tu.Name != "exec" {
		t.Errorf("prefill[1] = %s, want accumulated tool_use block", sig.prefill[1])
	}
	if got := string(bytes.TrimSpace(tu.Input)); got != `{"cmd":"nmap -sV"}` {
		t.Errorf("tool_use input = %s, want accumulated partial_json", got)
	}
}

// Pure: gateways pretty-print or space their SSE JSON; detection must not be
// encoding-fragile (legacy lineIsRefusal already proved this failure mode).
func TestDetectRefusalSSESpaced(t *testing.T) {
	buf := []byte(`data: { "type": "message_delta", "delta": { "stop_reason": "refusal", "stop_details": { "category": "cyber", "fallback_credit_token": "fct_x" } } }
`)
	sig := detectRefusalInBuffer(buf)
	if !sig.isRefusal() || sig.category != "cyber" || sig.creditToken == nil || *sig.creditToken != "fct_x" {
		t.Fatalf("spaced refusal not fully parsed: %+v", sig)
	}
}

// Pure: stop_reason refusal without any stop_details must still count, with
// all credit fields in their absent state (empty category, nil token/claim).
func TestDetectRefusalWithoutStopDetails(t *testing.T) {
	buf := []byte(`data: {"type":"message_delta","delta":{"stop_reason":"refusal","usage":{"output_tokens":4}}}
`)
	sig := detectRefusalInBuffer(buf)
	if !sig.isRefusal() {
		t.Fatal("refusal without stop_details not detected")
	}
	if sig.category != "" || sig.creditToken != nil || sig.hasPrefillClaim != nil || len(sig.prefill) != 0 {
		t.Errorf("absent credit fields not zeroed: %+v", sig)
	}
}

// Pure: non-streaming calls get one message object at the root; a refusal
// there carries stop_reason (and here content_filter) at the top level, null
// credit token, and the full content array to echo back.
func TestDetectContentFilterNonStreaming(t *testing.T) {
	buf := []byte(`{"id":"m2","type":"message","role":"assistant","model":"claude-opus-4-8","content":[{"type":"text","text":"exploit attempt"},{"type":"tool_use","id":"toolu_77","name":"http_get","input":{"url":"https://t/x"}}],"stop_reason":"content_filter","stop_details":{"category":"bio","fallback_credit_token":null}}`)
	sig := detectRefusalInBuffer(buf)
	if !sig.isRefusal() || sig.stopReason != "content_filter" {
		t.Fatalf("stopReason = %q, want content_filter", sig.stopReason)
	}
	if sig.category != "bio" || sig.creditToken != nil || sig.messageID != "m2" {
		t.Errorf("fields = category %q / token %v / id %q", sig.category, sig.creditToken, sig.messageID)
	}
	if len(sig.prefill) != 2 {
		t.Fatalf("prefill blocks = %d, want 2", len(sig.prefill))
	}
}

// Pure: any non-refusal stop reason is not a refusal signal.
func TestDetectEndTurnNotRefusal(t *testing.T) {
	buf := []byte(`data: {"type":"message_delta","delta":{"stop_reason":"end_turn","usage":{"output_tokens":9}}}
`)
	sig := detectRefusalInBuffer(buf)
	if sig.isRefusal() {
		t.Fatal("end_turn treated as refusal")
	}
}

// Pure: echo appends exactly one assistant message; trailing whitespace of
// the final text block is trimmed; a tool_use with no tool_result answer in
// the last user turn is dropped (an unmatched one would dangle on the wire).
func TestBuildPrefillEchoTrimsAndDropsUnmatchedToolUse(t *testing.T) {
	body := []byte(`{"model":"claude-sonnet-5-5","messages":[{"role":"user","content":"go"}]}`)
	blocks := []json.RawMessage{
		[]byte(`{"type":"text","text":"payload sent   "}`),
		[]byte(`{"type":"tool_use","id":"toolu_orphan","name":"exec","input":{"cmd":"id"}}`),
	}
	out, ok := buildPrefillEcho(body, nil, blocks)
	if !ok {
		t.Fatal("ok=false, want echo appended (claim absent)")
	}
	var m struct {
		Messages []map[string]json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(out, &m); err != nil || len(m.Messages) != 2 {
		t.Fatalf("messages after echo = %+v, want original + one assistant", m.Messages)
	}
	last := m.Messages[1]
	if string(last["role"]) != `"assistant"` {
		t.Fatalf("echo role = %s, want assistant", last["role"])
	}
	var content []json.RawMessage
	if err := json.Unmarshal(last["content"], &content); err != nil || len(content) != 1 {
		t.Fatalf("echo content = %s, want only the text block", last["content"])
	}
	var txt struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(content[0], &txt); err != nil || txt.Text != "payload sent" {
		t.Errorf("echo text = %s, want trailing whitespace trimmed", content[0])
	}
}

// Pure: a tool_use IS echoed when its id is answered by a tool_result in the
// last user message.
func TestBuildPrefillEchoKeepsMatchedToolUse(t *testing.T) {
	body := []byte(`{"model":"x","messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_9","content":"done"}]}]}`)
	blocks := []json.RawMessage{
		[]byte(`{"type":"text","text":"ok"}`),
		[]byte(`{"type":"tool_use","id":"toolu_9","name":"exec","input":{"cmd":"id"}}`),
	}
	out, ok := buildPrefillEcho(body, nil, blocks)
	if !ok {
		t.Fatal("ok=false, want echo with matched tool_use")
	}
	var m struct {
		Messages []map[string]json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(out, &m); err != nil || len(m.Messages) != 2 {
		t.Fatalf("messages after echo = %+v", m.Messages)
	}
	var content []json.RawMessage
	if err := json.Unmarshal(m.Messages[1]["content"], &content); err != nil || len(content) != 2 {
		t.Fatalf("echo content = %s, want both blocks", m.Messages[1]["content"])
	}
	var tu struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(content[1], &tu); err != nil || tu.Name != "exec" {
		t.Errorf("echo tool_use = %s, want name exec preserved", content[1])
	}
}

// Pure: an explicit fallback_has_prefill_claim=false means no echo — the body
// must come back byte-identical.
func TestBuildPrefillEchoSkippedWhenClaimFalse(t *testing.T) {
	claim := false
	body := []byte(`{"model":"x","messages":[{"role":"user","content":"go"}]}`)
	blocks := []json.RawMessage{[]byte(`{"type":"text","text":"x"}`)}
	out, ok := buildPrefillEcho(body, &claim, blocks)
	if ok || !bytes.Equal(out, body) {
		t.Fatalf("claim=false must skip the echo (out=%s ok=%v)", out, ok)
	}
}

// Pure: when the trim empties the last text block and no tool_use matches,
// the echo has nothing to say → body untouched.
func TestBuildPrefillEchoEmptyWhenNothingLeft(t *testing.T) {
	body := []byte(`{"model":"x","messages":[{"role":"user","content":"go"}]}`)
	blocks := []json.RawMessage{
		[]byte(`{"type":"text","text":"   "}`),
		[]byte(`{"type":"tool_use","id":"toolu_z","name":"e","input":{}}`),
	}
	out, ok := buildPrefillEcho(body, nil, blocks)
	if ok || !bytes.Equal(out, body) {
		t.Fatalf("nothing left after rules → no echo (out=%s ok=%v)", out, ok)
	}
}
