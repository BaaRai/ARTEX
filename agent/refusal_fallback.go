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

var refusalMarker = []byte(`"stop_reason":"refusal"`)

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

// refusalSniffBody scans streaming bytes for refusalMarker (a fixed-width tail
// buffer survives markers split across chunk boundaries) and fires exactly once.
type refusalSniffBody struct {
	r     io.Reader
	keep  []byte
	found bool
	fire  func()
}

func newRefusalSniffBody(r io.Reader, fire func()) io.ReadCloser {
	return &refusalSniffBody{r: r, fire: fire, keep: make([]byte, 0, len(refusalMarker)+16)}
}

func (s *refusalSniffBody) Read(p []byte) (int, error) {
	if s.found {
		return s.r.Read(p)
	}
	n, err := s.r.Read(p)
	if n > 0 && !s.found {
		buf := append(s.keep, p[:n]...)
		if bytes.Index(buf, refusalMarker) >= 0 {
			s.found = true
			s.fire()
			s.keep = nil
		} else {
			// Keep only the longest suffix that could still complete the marker.
			k := len(buf)
			if k > len(refusalMarker)-1 {
				k = len(refusalMarker) - 1
			}
			tail := make([]byte, k)
			copy(tail, buf[len(buf)-k:])
			s.keep = tail
		}
	}
	return n, err
}

func (s *refusalSniffBody) Close() error {
	if c, ok := s.r.(io.Closer); ok {
		return c.Close()
	}
	return nil
}
