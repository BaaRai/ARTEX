package agent

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

// refusalTestServer records every request body it receives and answers each
// request with a fixed JSON payload (or, for the first one, the SSE-style
// refusal delta), so tests can assert what the transport puts on the wire.
type refusalRT struct {
	bodies []string
	reply  func(n int) []byte
}

func (r *refusalRT) RoundTrip(req *http.Request) (*http.Response, error) {
	raw, _ := io.ReadAll(req.Body)
	r.bodies = append(r.bodies, string(raw))
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       io.NopCloser(bytes.NewReader(r.reply(len(r.bodies)))),
	}, nil
}

func refusalReq(t *testing.T, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	return req // bytes-based body ⇒ GetBody is set by NewRequest
}

// refusalReply is the authoritative refusal signal: an SSE message_delta event
// frame. (A refusal must be recognized through its event type + stop_reason,
// not by a bare substring — see refusal_fallback_sse_test.go.)
const refusalReply = "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"refusal\",\"stop_details\":{\"category\":\"cyber\"}}}\n"
const endTurnReply = "{\"type\":\"message_stop\"}"

// Evolved for onda 1: an opus refusal without a credit resolves in-band by
// retrying the fallback model, which accepts — so the client pins to the
// accepted model instead of flipping.
func TestRefusalFallbackResolvesByRetryAndPins(t *testing.T) {
	rt := &refusalRT{reply: func(n int) []byte {
		if n == 1 {
			return []byte(refusalReply)
		}
		return []byte(endTurnReply)
	}}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")

	resp, err := fb.RoundTrip(refusalReq(t, `{"model":"claude-opus-4-8","messages":[]}`))
	if err != nil {
		t.Fatalf("first RoundTrip: %v", err)
	}
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatalf("drain body: %v", err)
	}
	if fb.flipped.Load() {
		t.Error("flipped=true after an acceptance resolution, want pin instead")
	}
	if got, _ := fb.pinnedModel.Load().(string); got != "claude-sonnet-4-6" {
		t.Fatalf("pinnedModel = %q, want claude-sonnet-4-6", got)
	}

	// Second turn must arrive on the wire with the pinned model.
	if _, err := fb.RoundTrip(refusalReq(t, `{"model":"claude-opus-4-8","messages":[{"role":"user","content":"hi"}]}`)); err != nil {
		t.Fatalf("second RoundTrip: %v", err)
	}
	got := rt.bodies[1]
	if !strings.Contains(got, `"model":"claude-sonnet-4-6"`) {
		t.Fatalf("second body = %s, want model claude-sonnet-4-6 on the wire", got)
	}
	if strings.Contains(got, "opus") {
		t.Fatalf("second body still mentions opus: %s", got)
	}
}

func TestRefusalFallbackNoOpWithoutFallback(t *testing.T) {
	rt := &refusalRT{reply: func(int) []byte { return []byte(refusalReply) }}
	fb := newRefusalFallbackTransport(rt, "")

	resp, err := fb.RoundTrip(refusalReq(t, `{"model":"claude-opus-4-8","messages":[]}`))
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	io.ReadAll(resp.Body)
	if fb.flipped.Load() {
		t.Fatal("flipped=true with empty fallback model, want false")
	}
	if got := rt.bodies[0]; got != `{"model":"claude-opus-4-8","messages":[]}` {
		t.Fatalf("body mutated without fallback: %s", got)
	}
}

func TestRefusalFallbackMarkerSplitAcrossChunks(t *testing.T) {
	// Feed the SSE refusal frame in 2-byte chunks so the event straddles many
	// read boundaries.
	payload := []byte(refusalReply)
	r := &chunkedReader{data: payload, n: 2}
	rt := roundTripStub(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: r}, nil
	})
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")
	resp, err := fb.RoundTrip(refusalReq(t, `{"model":"x","messages":[]}`))
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	out, _ := io.ReadAll(resp.Body)
	if string(out) != string(payload) {
		t.Fatalf("body corrupted by sniffing:\n got %s\nwant %s", out, payload)
	}
	if !fb.flipped.Load() {
		t.Fatal("marker split across chunks was not detected")
	}
}

func TestRefusalFallbackAlreadyOnFallback(t *testing.T) {
	rt := &refusalRT{reply: func(int) []byte { return []byte(endTurnReply) }}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")
	fb.flipped.Store(true)

	if _, err := fb.RoundTrip(refusalReq(t, `{"model":"claude-sonnet-4-6","messages":[]}`)); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if got := rt.bodies[0]; got != `{"model":"claude-sonnet-4-6","messages":[]}` {
		t.Fatalf("body needlessly re-encoded: %s", got)
	}
}

// chunkedReader yields at most n bytes per Read, simulating small stream chunks.
type chunkedReader struct {
	data []byte
	off  int
	n    int
}

func (c *chunkedReader) Read(p []byte) (int, error) {
	if c.off >= len(c.data) {
		return 0, io.EOF
	}
	k := c.n
	if k > len(p) {
		k = len(p)
	}
	if k > len(c.data)-c.off {
		k = len(c.data) - c.off
	}
	copy(p, c.data[c.off:c.off+k])
	c.off += k
	return k, nil
}

func (c *chunkedReader) Close() error { return nil }

// roundTripStub adapts a function to http.RoundTripper.
type rtFunc func(*http.Request) (*http.Response, error)

func roundTripStub(f func(*http.Request) (*http.Response, error)) *stubRT { return &stubRT{f: f} }

type stubRT struct {
	f func(*http.Request) (*http.Response, error)
}

func (s *stubRT) RoundTrip(req *http.Request) (*http.Response, error) { return s.f(req) }
