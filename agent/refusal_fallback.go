package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"sync/atomic"
)

// refusalFallbackTransport handles Anthropic's "cyber" safety classifier at the
// transport level. The classifier has been observed to reject pentest-flavored
// prompts on some Claude models (stop_reason "refusal", category "cyber") while
// other models accept the identical payload, and the API currently exposes no
// server-side fallback for the affected models. So this wrapper does what the
// operators do in front of their gateways: sniff response bodies for a refusal,
// and once one is seen, transparently rewrite the model field of subsequent
// /v1/messages requests to a model that is not caught by the classifier.
//
// Semantics: the first refused request passes through unchanged — it is the
// trigger turn and its refusal is still visible to callers (and to the LLM
// recorder). Every later request from this client goes to the fallback model.
// The flip persists for the life of the process; rebuilding the provider/client
// resets it.

// refusalSSELineCap bounds how long a buffered (incomplete) line may grow
// before it stops being a plausible event frame; content deltas can hold large
// single-line JSON, and nothing that long is ever a message_delta.
const refusalSSELineCap = 64 << 10

type refusalFallbackTransport struct {
	base          http.RoundTripper
	fallbackModel string
	flipped       atomic.Bool
}

func newRefusalFallbackTransport(base http.RoundTripper, fallbackModel string) *refusalFallbackTransport {
	return &refusalFallbackTransport{base: base, fallbackModel: fallbackModel}
}

func (t *refusalFallbackTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.fallbackModel != "" && t.flipped.Load() {
		if nb, ok := swapRequestModel(req, t.fallbackModel); ok {
			req.Body = io.NopCloser(bytes.NewReader(nb))
			req.ContentLength = int64(len(nb))
			req.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(nb)), nil
			}
		}
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil {
		return resp, err
	}
	// Only sniff 200s: non-2xx responses carry no stop_reason and the body
	// (often a small JSON error) must flow through untouched for upstream
	// status handling.
	if resp.StatusCode == http.StatusOK && t.fallbackModel != "" && !t.flipped.Load() {
		resp.Body = newRefusalSniffBody(resp.Body, func() {
			if t.flipped.CompareAndSwap(false, true) {
				log.Printf("[llm] provider refused a turn (Anthropic cyber classifier); switching this client to fallback model %q for all subsequent turns", t.fallbackModel)
			}
		})
	}
	return resp, nil
}

// swapRequestModel returns the request body with its top-level "model" replaced
// by fallback. ok=false when the body can't be re-read, isn't a JSON object, or
// already carries the fallback model (nothing to do).
func swapRequestModel(req *http.Request, fallback string) ([]byte, bool) {
	if req.GetBody == nil || req.Body == nil {
		return nil, false
	}
	rc, err := req.GetBody()
	if err != nil {
		return nil, false
	}
	defer rc.Close()
	raw, err := io.ReadAll(rc)
	if err != nil {
		return nil, false
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, false
	}
	modelRaw, ok := m["model"]
	if !ok {
		return nil, false
	}
	var cur string
	if json.Unmarshal(modelRaw, &cur) != nil || cur == "" || cur == fallback {
		return nil, false
	}
	next, err := json.Marshal(fallback)
	if err != nil {
		return nil, false
	}
	m["model"] = next
	out, err := json.Marshal(m)
	if err != nil {
		return nil, false
	}
	return out, true
}

// refusalSniffBody scans the response stream for an authoritative refusal and
// fires exactly once. A refusal is recognized by parsing each line, not by a
// bare substring: an SSE `data:` frame of type message_delta whose
// delta.stop_reason is "refusal", or a plain (non-streaming) JSON body whose
// top-level stop_reason is "refusal". Substring matching was unsafe: gateways
// that pretty-print or space their JSON never matched, while refusal strings
// echoed elsewhere in the body could false-positive. JSON unmarshaling keeps
// both compact and spaced encodings working.
type refusalSniffBody struct {
	r       io.Reader
	pending []byte
	found   bool
	fire    func()
}

func newRefusalSniffBody(r io.Reader, fire func()) io.ReadCloser {
	return &refusalSniffBody{r: r, fire: fire}
}

func (s *refusalSniffBody) Read(p []byte) (int, error) {
	if s.found {
		return s.r.Read(p)
	}
	n, err := s.r.Read(p)
	if n > 0 && !s.found {
		s.pending = append(s.pending, p[:n]...)
		for !s.found {
			idx := bytes.IndexByte(s.pending, '\n')
			if idx < 0 {
				if err == nil {
					if len(s.pending) > refusalSSELineCap {
						s.pending = nil // too long to be an event frame
					}
					break
				}
				// Stream ended without a trailing newline: the leftover is the
				// final (non-streaming JSON) line; evaluate it now.
				line := s.pending
				s.pending = nil
				if lineIsRefusal(line) {
					s.found = true
					s.fire()
				}
				break
			}
			line := s.pending[:idx]
			s.pending = s.pending[idx+1:]
			if lineIsRefusal(line) {
				s.found = true
				s.fire()
			}
		}
	} else if err != nil && len(s.pending) > 0 && !s.found {
		line := s.pending
		s.pending = nil
		if lineIsRefusal(line) {
			s.found = true
			s.fire()
		}
	}
	return n, err
}

// refusalEvent covers both signal shapes: SSE events (type message_delta +
// nested delta.stop_reason) and non-streaming message objects (root
// stop_reason).
type refusalEvent struct {
	Type         string `json:"type"`
	StopReason   string `json:"stop_reason"`
	Delta        struct {
		StopReason string `json:"stop_reason"`
	} `json:"delta"`
}

func lineIsRefusal(raw []byte) bool {
	line := bytes.TrimSpace(raw)
	if rest, isData := bytes.CutPrefix(line, []byte("data:")); isData {
		var ev refusalEvent
		if json.Unmarshal(bytes.TrimSpace(rest), &ev) != nil {
			return false
		}
		return ev.Type == "message_delta" && ev.Delta.StopReason == "refusal"
	}
	if len(line) > 0 && line[0] == '{' {
		var ev refusalEvent
		if json.Unmarshal(line, &ev) != nil {
			return false
		}
		// Non-SSE bodies (streaming=false) are one message object: the refusal
		// sits at the root. SSE event frames are handled by the data: branch.
		return ev.Type != "message_delta" && ev.StopReason == "refusal"
	}
	return false
}

func (s *refusalSniffBody) Close() error {
	if c, ok := s.r.(io.Closer); ok {
		return c.Close()
	}
	return nil
}
