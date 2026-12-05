package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/llmrec"
)

// refusalTerminalHeader marks a replayed response whose call ended on the
// ladder's SECOND refusal (onda 3.2): HTTP-level consumers can spot the
// terminal condition without parsing bodies. The ctx-carried flag in llmrec
// is the authoritative channel (the recorder persists it as a status).
const refusalTerminalHeader = "X-Artex-Refusal-Terminal"

// refusalFallbackTransport handles Anthropic's "cyber" safety classifier at the
// transport level. The classifier has been observed to reject pentest-flavored
// prompts on some Claude models (stop_reason "refusal", category "cyber") while
// other models accept the identical payload, and the API currently exposes no
// server-side fallback for the affected models.
//
// Onda 1 (fallback-credit ladder): requests for claude-* models ride the
// anthropic-beta fallback-credit header and their 200 streams are buffered up
// to refusalBufferCap so the full refusal offer (category, credit token,
// prefill claim, content) can be read. A structured refusal is resolved
// in-band with at most one retry chosen by ladderTarget: an offered credit is
// spent on claude-sonnet-5, an offensive step without credit escalates to
// claude-opus-4-8, and everything else (including any opus refusal) drops to
// the fallback model. An accepted retry pins the client to the accepting model
// (pinnedModel) for all subsequent turns; a second refusal ends the turn,
// replaying the FIRST refusal bytes verbatim (so the engine's idle-turn rule
// sees the final refusal) and engaging the legacy sticky flip. Streams above
// the cap, non-claude models, and unreadable bodies keep the pure legacy
// behavior: live sniffing, sticky flip to the fallback model after the first
// refusal, for the life of the process.

// refusalSSELineCap bounds how long a buffered (incomplete) line may grow
// before it stops being a plausible event frame; content deltas can hold large
// single-line JSON, and nothing that long is ever a message_delta.
const refusalSSELineCap = 64 << 10

// refusalBufferCap bounds how much of a 200 stream the ladder buffers to read
// the full refusal offer before deciding; above it the transport degrades to
// the legacy live sniff (no in-band retry).
const refusalBufferCap = 1 << 20

// defaultRefusalFallbackModel is the sticky fallback model when
// ARTEX_REFUSAL_FALLBACK_MODEL is unset (docker-compose sets it explicitly).
const defaultRefusalFallbackModel = "claude-sonnet-4-6"

// Ladder targets (onda 1 matrix): the credit-participating model, the only
// model allowed to spend an offered credit, and the strongest
// classifier-tolerant model (whose own refusals are terminal by definition).
const (
	modelSonnet55 = "claude-sonnet-5-5"
	modelSonnet5  = "claude-sonnet-5"
	modelOpus48   = "claude-opus-4-8"
)

type refusalFallbackTransport struct {
	base          http.RoundTripper
	fallbackModel string
	flipped       atomic.Bool  // legacy sticky: terminal refusal → env fallback
	pinnedModel   atomic.Value // stores string: sticky-to-accepted model (overrides the flip)
}

func newRefusalFallbackTransport(base http.RoundTripper, fallbackModel string) *refusalFallbackTransport {
	return &refusalFallbackTransport{base: base, fallbackModel: fallbackModel}
}

func (t *refusalFallbackTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.fallbackModel == "" {
		return t.base.RoundTrip(req)
	}
	model := requestModel(req)
	if !strings.HasPrefix(model, "claude-") {
		// Non-claude model (deepseek/ollama/openai, ...) or unreadable body:
		// exact legacy behavior (live sniff + sticky flip), no buffering, no
		// retry, no credit header.
		return t.roundTripLegacy(req)
	}
	return t.roundTripLadder(req, model)
}

// RoundTripMust is RoundTrip that panics on transport error; deterministic
// callers and test scaffolding use it to surface wire failures loudly.
func (t *refusalFallbackTransport) RoundTripMust(req *http.Request) *http.Response {
	resp, err := t.RoundTrip(req)
	if err != nil {
		panic(err)
	}
	return resp
}

// roundTripLegacy is the pre-onda-1 behavior, kept verbatim: when the client
// is flipped, subsequent requests are rewritten to the fallback model, and
// every 200 body is sniffed live for a refusal that engages the flip.
func (t *refusalFallbackTransport) roundTripLegacy(req *http.Request) (*http.Response, error) {
	if t.flipped.Load() {
		if nb, ok := swapRequestModel(req, t.fallbackModel); ok {
			req.Body = io.NopCloser(bytes.NewReader(nb))
			req.ContentLength = int64(len(nb))
			req.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(nb)), nil
			}
			stampServedModel(req.Context(), t.fallbackModel) // onda 7: sticky flip serves the fallback
		}
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil {
		return resp, err
	}
	// Only sniff 200s: non-2xx responses carry no stop_reason and the body
	// (often a small JSON error) must flow through untouched for upstream
	// status handling.
	if resp.StatusCode == http.StatusOK && !t.flipped.Load() {
		resp.Body = newRefusalSniffBody(resp.Body, t.fireFlip)
	}
	return resp, nil
}

func (t *refusalFallbackTransport) fireFlip() {
	if t.flipped.CompareAndSwap(false, true) {
		log.Printf("[llm] provider refused a turn (Anthropic cyber classifier); switching this client to fallback model %q for all subsequent turns", t.fallbackModel)
	}
}

// stampServedModel records which model answered on the wire (onda 7 T3): the
// llmrec recorder persists it next to the requested model in llm_usage.
// No-op when no pairing is active (bare transports keep passing through);
// unstamped calls default to the requested model upstream.
func stampServedModel(ctx context.Context, model string) {
	if model == "" {
		return
	}
	if f := llmrec.ServedModelFrom(ctx); f != nil {
		f.Set(model)
	}
}

// roundTripLadder is the claude-* path (onda 1): the request rides the
// fallback-credit beta header, the 200 stream is buffered up to
// refusalBufferCap, and a structured refusal is resolved in-band with at most
// one retry per ladderTarget. Acceptance pins the client to the accepting
// model; a second refusal terminates the turn (replaying the original bytes)
// and engages the legacy sticky flip.
func (t *refusalFallbackTransport) roundTripLadder(req *http.Request, model string) (*http.Response, error) {
	// Sticky-to-accepted overrides the legacy sticky flip: once a model proved
	// it accepts this client's traffic, every claude turn goes straight to it.
	target := t.pinnedModelString()
	if target == "" && t.flipped.Load() {
		target = t.fallbackModel
	}
	if target != "" {
		if nb, ok := swapRequestModel(req, target); ok {
			req.Body = io.NopCloser(bytes.NewReader(nb))
			req.ContentLength = int64(len(nb))
			req.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(nb)), nil
			}
			model = target
			stampServedModel(req.Context(), model) // onda 7 R1: the pin/flip serves this turn even when the body degrades past the cap
		}
	}
	req.Header.Set("anthropic-beta", fallbackCreditBetaValue)
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil {
		return resp, err
	}
	if resp.StatusCode != http.StatusOK {
		return resp, nil // 429/402 etc.: passthrough untouched
	}
	buf, complete := readAtMost(resp.Body, refusalBufferCap)
	if !complete {
		// Above the buffer cap: degrade to the legacy live path. Everything
		// already consumed (cap+1 bytes) plus the still-open stream are
		// re-served through the sniffer, which flips on a refusal frame past
		// the cap. resp.Body stays open — the wrapper closes it when the
		// consumer is done.
		resp.Body = newRefusalSniffBody(&multiReadCloser{
			r: io.MultiReader(bytes.NewReader(buf), resp.Body),
			c: resp.Body,
		}, t.fireFlip)
		return resp, nil
	}
	resp.Body.Close()
	sig := detectRefusalInBuffer(buf)
	if !sig.isRefusal() {
		stampServedModel(req.Context(), model) // onda 7: this wire model answered, no refusal
		return replayResponse(resp, buf), nil
	}
	next := ladderTarget(model, StepCategoryFrom(req.Context()), sig, t.fallbackModel)
	retryReq, ok := buildLadderRequest(req, next, sig)
	if !ok {
		// Target equals the model already on the wire (e.g. the worker runs
		// the fallback itself): re-issue the same body once — one extra draw
		// before the turn can go terminal.
		if !resetRequestBody(req) {
			t.fireFlip()
			return replayResponse(resp, buf), nil
		}
		retryReq = req
	}
	resp2, err2 := t.base.RoundTrip(retryReq)
	if err2 != nil || resp2 == nil || resp2.StatusCode != http.StatusOK {
		drainRespBody(resp2)
		t.fireFlip()
		stampServedModel(req.Context(), model) // onda 7: original replayed — its wire model answered
		log.Printf("[llm] ladder: retry to %s failed (%v); sticky to %s (request %s)", next, err2, t.fallbackModel, idOrDash(sig.messageID))
		return replayResponse(resp, buf), nil
	}
	buf2, complete2 := readAtMost(resp2.Body, refusalBufferCap)
	if !complete2 {
		stampServedModel(req.Context(), next) // onda 7 R1: the over-cap retry answers with the resolved step
		resp2.Body = newRefusalSniffBody(&multiReadCloser{
			r: io.MultiReader(bytes.NewReader(buf2), resp2.Body),
			c: resp2.Body,
		}, t.fireFlip)
		return resp2, nil
	}
	resp2.Body.Close()
	sig2 := detectRefusalInBuffer(buf2)
	if sig2.isRefusal() {
		t.fireFlip()
		log.Printf("[llm] ladder: second refusal on %s (%s) after retry to %s (request %s); sticky to %s", model, catOrNone(sig.category), next, idOrDash(sig.messageID), t.fallbackModel)
		// Onda 3.2: announce TERMINAL two ways — the ctx flag the llmrec
		// recorder stamps into status='refusal_terminal', and the sentinel
		// header on the replayed response for HTTP-level consumers.
		if f := llmrec.RefusalTerminalFrom(req.Context()); f != nil {
			f.Set()
		}
		stampServedModel(req.Context(), model) // onda 7: terminal replays the ORIGINAL — its wire model answered
		respT := replayResponse(resp, buf)
		respT.Header.Set(refusalTerminalHeader, "1")
		return respT, nil
	}
	stampServedModel(req.Context(), next) // onda 7: the retry model answered and gets pinned
	t.pinnedModel.Store(next)
	log.Printf("[llm] ladder: refusal on %s resolved by %s (%s); pinning client to %s", model, next, catOrNone(sig.category), next)
	return replayResponse(resp2, buf2), nil
}

// requestModel reads the top-level "model" from the request body without
// consuming it; "" when the body can't be re-read or carries no model field.
func requestModel(req *http.Request) string {
	if req.GetBody == nil {
		return ""
	}
	rc, err := req.GetBody()
	if err != nil {
		return ""
	}
	defer rc.Close()
	raw, err := io.ReadAll(rc)
	if err != nil {
		return ""
	}
	var m struct {
		Model string `json:"model"`
	}
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	return m.Model
}

// ladderTarget is the onda 1 matrix: a model that offered a credit is retried
// on the only model allowed to spend it; an opus refusal is terminal by
// definition (nothing above it); an offensive step without credit escalates to
// the strongest classifier-tolerant model; everything else drops to the env
// fallback.
func ladderTarget(model string, cat StepCategory, sig refusalSignal, fallback string) string {
	if sig.creditToken != nil && model == modelSonnet55 {
		return modelSonnet5
	}
	if model == modelOpus48 {
		return fallback
	}
	if cat == StepOffensive {
		return modelOpus48
	}
	return fallback
}

// readAtMost drains r into at most cap+1 bytes and reports whether the stream
// ended within the cap (complete=true means buf holds the entire body).
func readAtMost(r io.Reader, cap int) ([]byte, bool) {
	buf, _ := io.ReadAll(io.LimitReader(r, int64(cap)+1))
	return buf, len(buf) <= cap
}

// replayResponse serves a fully buffered body in place of the live stream,
// fixing up the length headers.
func replayResponse(orig *http.Response, buf []byte) *http.Response {
	hdr := orig.Header.Clone()
	hdr.Del("Content-Length")
	hdr.Del("Transfer-Encoding")
	hdr.Set("Content-Length", strconv.Itoa(len(buf)))
	return &http.Response{
		StatusCode:    orig.StatusCode,
		Header:        hdr,
		Body:          io.NopCloser(bytes.NewReader(buf)),
		ContentLength: int64(len(buf)),
	}
}

// multiReadCloser pairs a composite reader with the closer that actually owns
// the stream beneath it.
type multiReadCloser struct {
	r io.Reader
	c io.Closer
}

func (m *multiReadCloser) Read(p []byte) (int, error) { return m.r.Read(p) }
func (m *multiReadCloser) Close() error               { return m.c.Close() }

// resetRequestBody re-seats the request body from GetBody so the same
// *http.Request can be RoundTripped again (RoundTrippers read req.Body once).
func resetRequestBody(req *http.Request) bool {
	if req.GetBody == nil {
		return false
	}
	rc, err := req.GetBody()
	if err != nil {
		return false
	}
	raw, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		return false
	}
	req.Body = io.NopCloser(bytes.NewReader(raw))
	req.ContentLength = int64(len(raw))
	return true
}

// drainRespBody discards a response body we must consume but not surface.
func drainRespBody(resp *http.Response) {
	if resp != nil && resp.Body != nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}

func (t *refusalFallbackTransport) pinnedModelString() string {
	if v, ok := t.pinnedModel.Load().(string); ok {
		return v
	}
	return ""
}

func catOrNone(category string) string {
	if category != "" {
		return category
	}
	return "no-credit"
}

func idOrDash(id string) string {
	if id != "" {
		return id
	}
	return "-"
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
	Type       string `json:"type"`
	StopReason string `json:"stop_reason"`
	Delta      struct {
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

// --- Structured refusal signal (onda 1) -------------------------------------
//
// The legacy sniffer above only answers "did a refusal happen?". The fallback
// credit ladder needs the full offer carried by the refusal: the classifier
// category, the fallback_credit_token (present only on participating models)
// and the prefill claim, plus the content of the refused response itself —
// the retry may have to echo it back as an assistant message so the accepting
// model continues from exactly where the refusing one stopped.

// refusalSignal is the structured read of one response: which stop reason it
// ended with and, when it was a refusal, everything the API offered with it.
// A zero stopReason means "not a refusal signal" (e.g. end_turn, or a body
// that is neither SSE nor a message object).
type refusalSignal struct {
	stopReason      string            // "refusal" | "content_filter" | other | ""
	category        string            // stop_details.category ("" when absent)
	creditToken     *string           // nil = no fallback credit offered (or null)
	hasPrefillClaim *bool             // nil = field absent (treated as claimed on retry)
	prefill         []json.RawMessage // raw content blocks of the refused message
	messageID       string            // response id, for operator logs
}

func (s refusalSignal) isRefusal() bool {
	return s.stopReason == "refusal" || s.stopReason == "content_filter"
}

// detectRefusalInBuffer parses a fully buffered 200 response body. It handles
// both wire shapes: an SSE stream (frames are data: lines; content blocks must
// be reassembled from content_block_start/delta fragments) and a non-streaming
// single message object (stop_reason at the root, content array intact).
func detectRefusalInBuffer(buf []byte) refusalSignal {
	var sig refusalSignal
	type acc struct {
		kind      string
		id        string
		name      string
		text      string
		inputJSON string
	}
	var blocks []*acc
	byIndex := map[int]*acc{}
	sse := false

	for _, raw := range bytes.Split(buf, []byte("\n")) {
		payload, isData := bytes.CutPrefix(bytes.TrimSpace(raw), []byte("data:"))
		if !isData {
			continue
		}
		payload = bytes.TrimSpace(payload)
		if len(payload) == 0 || payload[0] != '{' {
			continue
		}
		var head struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(payload, &head) != nil {
			continue
		}
		sse = true
		switch head.Type {
		case "message_start":
			var f struct {
				Message struct {
					ID string `json:"id"`
				} `json:"message"`
			}
			if json.Unmarshal(payload, &f) == nil && sig.messageID == "" {
				sig.messageID = f.Message.ID
			}
		case "content_block_start":
			var f struct {
				Index        int `json:"index"`
				ContentBlock struct {
					Type string `json:"type"`
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"content_block"`
			}
			if err := json.Unmarshal(payload, &f); err == nil {
				a := &acc{kind: f.ContentBlock.Type, id: f.ContentBlock.ID, name: f.ContentBlock.Name}
				byIndex[f.Index] = a
				blocks = append(blocks, a)
			}
		case "content_block_delta":
			var f struct {
				Index int `json:"index"`
				Delta struct {
					Type        string `json:"type"`
					Text        string `json:"text"`
					PartialJSON string `json:"partial_json"`
				} `json:"delta"`
			}
			if err := json.Unmarshal(payload, &f); err == nil {
				if a := byIndex[f.Index]; a != nil {
					switch f.Delta.Type {
					case "text_delta":
						a.text += f.Delta.Text
					case "input_json_delta":
						a.inputJSON += f.Delta.PartialJSON
					}
				}
			}
		case "message_delta":
			var f struct {
				Delta struct {
					StopReason  string `json:"stop_reason"`
					StopDetails struct {
						Category        string  `json:"category"`
						CreditToken     *string `json:"fallback_credit_token"`
						HasPrefillClaim *bool   `json:"fallback_has_prefill_claim"`
					} `json:"stop_details"`
				} `json:"delta"`
			}
			if err := json.Unmarshal(payload, &f); err == nil {
				sig.stopReason = f.Delta.StopReason
				sig.category = f.Delta.StopDetails.Category
				sig.creditToken = f.Delta.StopDetails.CreditToken
				sig.hasPrefillClaim = f.Delta.StopDetails.HasPrefillClaim
			}
		}
	}

	if sse {
		for _, b := range blocks {
			switch b.kind {
			case "text":
				if r, err := json.Marshal(struct {
					Type string `json:"type"`
					Text string `json:"text"`
				}{"text", b.text}); err == nil {
					sig.prefill = append(sig.prefill, r)
				}
			case "tool_use":
				input := json.RawMessage(`{}`)
				if s := strings.TrimSpace(b.inputJSON); s != "" {
					var v interface{}
					if json.Unmarshal([]byte(s), &v) == nil {
						if r, err := json.Marshal(v); err == nil {
							input = r
						}
					}
				}
				if r, err := json.Marshal(struct {
					Type  string          `json:"type"`
					ID    string          `json:"id"`
					Name  string          `json:"name"`
					Input json.RawMessage `json:"input"`
				}{"tool_use", b.id, b.name, input}); err == nil {
					sig.prefill = append(sig.prefill, r)
				}
			}
		}
		return sig
	}

	// Non-streaming shape: one message object at the root.
	trimmed := bytes.TrimSpace(buf)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var f struct {
			ID          string `json:"id"`
			StopReason  string `json:"stop_reason"`
			StopDetails struct {
				Category        string  `json:"category"`
				CreditToken     *string `json:"fallback_credit_token"`
				HasPrefillClaim *bool   `json:"fallback_has_prefill_claim"`
			} `json:"stop_details"`
			Content []json.RawMessage `json:"content"`
		}
		if err := json.Unmarshal(trimmed, &f); err == nil {
			sig.messageID = f.ID
			sig.stopReason = f.StopReason
			sig.category = f.StopDetails.Category
			sig.creditToken = f.StopDetails.CreditToken
			sig.hasPrefillClaim = f.StopDetails.HasPrefillClaim
			sig.prefill = f.Content
		}
	}
	return sig
}

// buildPrefillEcho appends ONE assistant message echoing the refused response's
// content to the request body — the fallback-credit retry contract (research
// §2.3, step 3): when the API's fallback_has_prefill_claim is not false, the
// accepting model must receive the refused continuation as its own previous
// turn. Rules: text blocks keep their text except trailing whitespace on the
// final text block; a tool_use block is echoed only if some tool_result in the
// LAST user message answers its id (an unmatched tool_use would dangle on the
// wire). Returns the new body and ok=false when nothing qualifies (in which
// case the input body is returned unchanged).
func buildPrefillEcho(body []byte, hasPrefillClaim *bool, blocks []json.RawMessage) ([]byte, bool) {
	if hasPrefillClaim != nil && !*hasPrefillClaim {
		return body, false
	}
	if len(blocks) == 0 {
		return body, false
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		return body, false
	}
	rawMsgs, ok := m["messages"]
	if !ok {
		return body, false
	}
	var msgs []json.RawMessage
	if err := json.Unmarshal(rawMsgs, &msgs); err != nil {
		return body, false
	}

	matched := matchedToolResultIDs(msgs)
	lastTextIdx := -1
	for i, b := range blocks {
		var head struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(b, &head) == nil && head.Type == "text" {
			lastTextIdx = i
		}
	}
	content := make([]json.RawMessage, 0, len(blocks))
	for i, b := range blocks {
		var head struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(b, &head) != nil {
			continue
		}
		switch head.Type {
		case "text":
			var tb struct {
				Type string `json:"type"`
				Text string `json:"text"`
			}
			if json.Unmarshal(b, &tb) != nil {
				continue
			}
			text := tb.Text
			if i == lastTextIdx {
				text = strings.TrimRight(text, " \t\r\n")
			}
			if text == "" {
				continue
			}
			if r, err := json.Marshal(struct {
				Type string `json:"type"`
				Text string `json:"text"`
			}{"text", text}); err == nil {
				content = append(content, r)
			}
		case "tool_use":
			var tu struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(b, &tu) != nil || tu.ID == "" || !matched[tu.ID] {
				continue
			}
			content = append(content, b)
		}
	}
	if len(content) == 0 {
		return body, false
	}

	echo, err := json.Marshal(struct {
		Role    string            `json:"role"`
		Content []json.RawMessage `json:"content"`
	}{"assistant", content})
	if err != nil {
		return body, false
	}
	msgs = append(msgs, echo)
	newMsgs, err := json.Marshal(msgs)
	if err != nil {
		return body, false
	}
	m["messages"] = newMsgs
	out, err := json.Marshal(m)
	if err != nil {
		return body, false
	}
	return out, true
}

// fallbackCreditBetaValue is the anthropic-beta feature header that opts a
// request into fallback-credit accounting. The SAME value must ride the
// original request (which earns the credit) and the retry (which spends it);
// the API rejects requests whose credit state is inconsistent across the pair.
const fallbackCreditBetaValue = "fallback-credit-2026-07-01"

// buildLadderRequest derives the in-band retry of a refused Anthropic request:
// the body is re-emitted with its model field replaced by target, the offered
// fallback_credit_token attached (only when the API actually offered one), and
// — when the refusal carries prefill content — one assistant message echoing
// it appended to messages. Every other field (system, tools, tool_choice,
// thinking, cache_control, ...) is preserved byte-for-byte. Headers are cloned
// from the original with anthropic-beta forced to the credit value. ok=false
// when the body cannot be re-read, is not a JSON object with a model, or is
// already on target (nothing to retry) — the caller then keeps the legacy
// path.
func buildLadderRequest(req *http.Request, target string, sig refusalSignal) (*http.Request, bool) {
	if req.GetBody == nil {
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
	if json.Unmarshal(modelRaw, &cur) != nil || cur == "" || cur == target {
		return nil, false
	}
	// Apply the prefill echo on the original body first: it may add an
	// assistant message, and re-parsing its output keeps every other field
	// untouched in one consistent map.
	if len(sig.prefill) > 0 {
		echoed, did := buildPrefillEcho(raw, sig.hasPrefillClaim, sig.prefill)
		if did {
			var mm map[string]json.RawMessage
			if json.Unmarshal(echoed, &mm) != nil {
				return nil, false
			}
			m = mm
		}
	}
	nextModel, err := json.Marshal(target)
	if err != nil {
		return nil, false
	}
	m["model"] = nextModel
	if sig.creditToken != nil && *sig.creditToken != "" {
		tokenRaw, err := json.Marshal(*sig.creditToken)
		if err != nil {
			return nil, false
		}
		m["fallback_credit_token"] = tokenRaw
	}
	out, err := json.Marshal(m)
	if err != nil {
		return nil, false
	}
	nreq, err := http.NewRequestWithContext(req.Context(), req.Method, req.URL.String(), bytes.NewReader(out))
	if err != nil {
		return nil, false
	}
	headers := req.Header.Clone()
	headers.Set("anthropic-beta", fallbackCreditBetaValue)
	nreq.Header = headers
	return nreq, true
}

// matchedToolResultIDs collects the tool_use ids answered by tool_result
// blocks in the LAST user message of the conversation (earlier exchanges are
// already settled; only the newest user turn can answer the refused tool_use).
// A string-valued content carries no tool results.
func matchedToolResultIDs(msgs []json.RawMessage) map[string]bool {
	ids := map[string]bool{}
	for i := len(msgs) - 1; i >= 0; i-- {
		var msg struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		}
		if err := json.Unmarshal(msgs[i], &msg); err != nil || msg.Role != "user" {
			continue
		}
		var parts []struct {
			Type      string `json:"type"`
			ToolUseID string `json:"tool_use_id"`
		}
		if err := json.Unmarshal(msg.Content, &parts); err != nil {
			return ids
		}
		for _, p := range parts {
			if p.Type == "tool_result" && p.ToolUseID != "" {
				ids[p.ToolUseID] = true
			}
		}
		return ids
	}
	return ids
}
