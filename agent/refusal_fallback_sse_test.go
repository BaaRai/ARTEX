package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"
)

// captureRT is a scripted RoundTripper: every request gets respBody back, and
// lastBody records the most recent request body so tests can assert whether
// the refusal transport rewrote the model.
type captureRT struct {
	respBody string
	lastBody []byte
}

func (c *captureRT) RoundTrip(req *http.Request) (*http.Response, error) {
	b, _ := io.ReadAll(req.Body)
	c.lastBody = b
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       io.NopCloser(bytes.NewReader([]byte(c.respBody))),
	}, nil
}

func refusalProbeReq() *http.Request {
	req, err := http.NewRequest(http.MethodPost, "https://api.test/v1/messages",
		bytes.NewReader([]byte(`{"model":"claude-opus-4-8","max_tokens":8,"messages":[]}`)))
	if err != nil {
		panic(err)
	}
	return req
}

// doRefusalRound runs one RoundTrip through the fallback transport and drains
// the response body so the sniffer sees every byte.
func doRefusalRound(t *testing.T, fb *refusalFallbackTransport) *http.Response {
	t.Helper()
	resp, err := fb.RoundTrip(refusalProbeReq())
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatalf("drain body: %v", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close body: %v", err)
	}
	return resp
}

func modelOf(t *testing.T, body []byte) string {
	t.Helper()
	var m struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("unmarshal request body: %v", err)
	}
	return m.Model
}

// The authoritative signal: a compact SSE message_delta with delta.stop_reason
// "refusal" must flip the transport to the fallback model.
func TestRefusalFlipOnCompactMessageDelta(t *testing.T) {
	rt := &captureRT{respBody: `event: message_start
data: {"type":"message_start","message":{"id":"m1"}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"refusal","usage":{"output_tokens":4}}}

event: message_stop
data: {"type":"message_stop"}
`}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")
	doRefusalRound(t, fb)
	if !fb.flipped.Load() {
		t.Fatal("transport did not flip after a refusal message_delta")
	}
	doRefusalRound(t, fb)
	if got := modelOf(t, rt.lastBody); got != "claude-sonnet-4-6" {
		t.Fatalf("subsequent request model = %q, want fallback", got)
	}
}

// Gateways sometimes pretty-print or add spacing around the colon; strict
// compact-marker matching missed those refusals entirely.
func TestRefusalFlipOnSpacedMessageDelta(t *testing.T) {
	rt := &captureRT{respBody: `data: {"type":"message_delta", "delta": {"stop_reason": "refusal"}}
`}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")
	doRefusalRound(t, fb)
	if !fb.flipped.Load() {
		t.Fatal("transport did not flip on a spaced-JSON message_delta refusal")
	}
}

// A refusal string sitting outside the message_delta event payload (e.g. in an
// SSE id line echoing a previous turn) must not count as a fresh refusal.
func TestRefusalEchoOutsideMessageDeltaDoesNotFlip(t *testing.T) {
	rt := &captureRT{respBody: `event: content_block_delta
id: "stop_reason":"refusal" echoed from a previous turn
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"done"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn","usage":{"output_tokens":9}}}

event: message_stop
data: {"type":"message_stop"}
`}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")
	doRefusalRound(t, fb)
	if fb.flipped.Load() {
		t.Fatal("transport flipped although no message_delta carried stop_reason refusal")
	}
	doRefusalRound(t, fb)
	if got := modelOf(t, rt.lastBody); got != "claude-opus-4-8" {
		t.Fatalf("subsequent request model = %q, want unchanged claude-opus-4-8", got)
	}
}

// Non-streaming calls (Complete) get a plain JSON message object; a real
// refusal there carries stop_reason at the top level.
func TestRefusalFlipOnNonStreamingBody(t *testing.T) {
	rt := &captureRT{respBody: `{"id":"m1","type":"message","role":"assistant","model":"claude-opus-4-8","content":[],"stop_reason":"refusal","stop_details":{"category":"cyber"}}`}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")
	doRefusalRound(t, fb)
	if !fb.flipped.Load() {
		t.Fatal("transport did not flip on a non-streaming refusal body")
	}
}

// A non-refusal stop reason (end_turn/max_tokens) must not flip.
func TestNoFlipOnEndTurn(t *testing.T) {
	rt := &captureRT{respBody: `data: {"type":"message_delta","delta":{"stop_reason":"end_turn","usage":{"output_tokens":9}}}
`}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")
	doRefusalRound(t, fb)
	if fb.flipped.Load() {
		t.Fatal("transport flipped on stop_reason end_turn")
	}
}

// The refusal frame arriving split across many small reads must still be seen,
// and the passthrough bytes must arrive intact. Onda 1: the buffered refusal
// triggers one in-band retry; the stub serves a FRESH identical refusal stream
// per call, so the retry is refused too and the turn goes terminal with the
// sticky flip (the returned bytes stay the first refusal's, intact).
func TestRefusalFlipsAcrossChunkedReads(t *testing.T) {
	full := []byte(`data: {"type":"message_delta","delta":{"stop_reason":"refusal"}}
`)
	rt := roundTripStub(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: &chunkedReader{data: full, n: 3}}, nil
	})
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")
	resp, err := fb.RoundTrip(refusalProbeReq())
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(out, full) {
		t.Fatalf("body corrupted by sniffing:\n got %q\nwant %q", out, full)
	}
	if !fb.flipped.Load() {
		t.Fatal("transport did not flip when the refusal frame was chunked")
	}
}
