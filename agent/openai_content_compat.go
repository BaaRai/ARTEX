package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// openAIMaxBufferedResponseBytes matches Norma's non-streaming response limit
// (64 MiB). The adapter buffers JSON replies to normalize content chunks, so it
// must enforce the same bound before reading the body.
const openAIMaxBufferedResponseBytes int64 = 64 << 20

// openAIContentCompatTransport normalizes OpenAI-compatible reply content that
// arrives as a list of typed chunks instead of a string. Mistral reasoning
// models do this for both non-streaming `choices[].message.content` and
// streaming `choices[].delta.content`, while Norma decodes both fields as
// strings: non-streaming calls fail to decode and streaming frames carrying an
// array are dropped whole (losing their first text token, tool calls, stop
// reason and usage). Plain string/null content and every non-content field are
// passed through unchanged.
type openAIContentCompatTransport struct {
	base http.RoundTripper
}

func (t openAIContentCompatTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	// Norma accepts only HTTP 200 for Chat Completions; leave failed responses
	// untouched so its smaller diagnostic read limit still applies.
	if err != nil || resp == nil || resp.Body == nil || resp.StatusCode != http.StatusOK {
		return resp, err
	}
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	// Follow the requested streaming mode, not the response media type. A
	// non-streaming request whose response is mislabeled text/event-stream must
	// not enter the SSE line reader, and a requested stream labeled JSON must
	// stay incremental.
	acceptSSE := strings.Contains(strings.ToLower(req.Header.Get("Accept")), "text/event-stream")
	if acceptSSE {
		resp.Body = &openAIContentSSEBody{rc: resp.Body, br: bufio.NewReader(resp.Body)}
		resp.ContentLength = -1
		if resp.Header != nil {
			resp.Header.Del("Content-Length")
		}
		return resp, nil
	}
	if contentType != "" && !strings.Contains(contentType, "json") {
		return resp, nil
	}

	// Buffer lazily on the response body, not inside RoundTrip: a body read
	// error must surface to the caller's response reader without looking like a
	// failed connection and causing Norma to retry the completion POST.
	resp.Body = &openAIContentJSONBody{rc: resp.Body, limit: openAIMaxBufferedResponseBytes}
	resp.ContentLength = -1
	if resp.Header != nil {
		resp.Header.Del("Content-Length")
	}
	return resp, nil
}

// openAIContentJSONBody reads and normalizes a non-streaming JSON response on
// first Read, bounded to limit bytes. Errors are returned from Read, keeping
// them after the transport handoff so Norma does not retry a response it already
// received.
type openAIContentJSONBody struct {
	rc     io.ReadCloser
	limit  int64
	reader io.Reader
	err    error
	loaded bool
}

func (b *openAIContentJSONBody) load() {
	b.loaded = true
	limit := b.limit
	if limit <= 0 {
		limit = openAIMaxBufferedResponseBytes
	}
	raw, err := io.ReadAll(io.LimitReader(b.rc, limit+1))
	if err != nil {
		b.err = err
		return
	}
	if int64(len(raw)) > limit {
		b.err = fmt.Errorf("response body exceeds %d bytes", limit)
		return
	}
	normalized, changed := normalizeOpenAIContentJSON(raw, "message")
	if changed {
		raw = normalized
	}
	b.reader = bytes.NewReader(raw)
}

func (b *openAIContentJSONBody) Read(p []byte) (int, error) {
	if !b.loaded {
		b.load()
	}
	if b.err != nil {
		return 0, b.err
	}
	return b.reader.Read(p)
}

func (b *openAIContentJSONBody) Close() error {
	return b.rc.Close()
}

// normalizeOpenAIContentJSON rewrites `choices[].<container>.content` arrays of
// typed chunks into the concatenated text of their text chunks. container is
// "message" for a complete reply and "delta" for one SSE frame. Other fields
// are kept verbatim as json.RawMessage, so tool calls, finish_reason and usage
// survive a frame that previously failed to decode.
func normalizeOpenAIContentJSON(raw []byte, container string) ([]byte, bool) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(raw, &root); err != nil {
		return raw, false
	}
	choicesRaw, ok := root["choices"]
	if !ok {
		return raw, false
	}
	var choices []map[string]json.RawMessage
	if err := json.Unmarshal(choicesRaw, &choices); err != nil {
		return raw, false
	}
	changed := false
	for i := range choices {
		containerRaw, ok := choices[i][container]
		if !ok || len(bytes.TrimSpace(containerRaw)) == 0 {
			continue
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(containerRaw, &fields); err != nil {
			continue
		}
		contentRaw, ok := fields["content"]
		if !ok {
			continue
		}
		text, isArray := openAIContentArrayText(contentRaw)
		if !isArray {
			continue
		}
		encodedText, err := json.Marshal(text)
		if err != nil {
			continue
		}
		fields["content"] = encodedText
		encodedFields, err := json.Marshal(fields)
		if err != nil {
			continue
		}
		choices[i][container] = encodedFields
		changed = true
	}
	if !changed {
		return raw, false
	}
	encodedChoices, err := json.Marshal(choices)
	if err != nil {
		return raw, false
	}
	root["choices"] = encodedChoices
	out, err := json.Marshal(root)
	if err != nil {
		return raw, false
	}
	return out, true
}

// openAIContentArrayText reports whether raw is a JSON array of content chunks
// and returns the text of its text chunks. Thinking chunks (whose own text is
// model reasoning, not reply text) and unknown chunk types are ignored. A
// malformed array or text/type field reports false so the original array is
// left for Norma's decoder to reject clearly.
func openAIContentArrayText(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return "", false
	}
	var chunks []json.RawMessage
	if err := json.Unmarshal(trimmed, &chunks); err != nil {
		return "", false
	}
	var b strings.Builder
	for _, chunkRaw := range chunks {
		chunkTrimmed := bytes.TrimSpace(chunkRaw)
		if len(chunkTrimmed) == 0 {
			continue
		}
		if chunkTrimmed[0] == '"' {
			var s string
			if err := json.Unmarshal(chunkTrimmed, &s); err != nil {
				return "", false
			}
			b.WriteString(s)
			continue
		}
		var chunk map[string]json.RawMessage
		if err := json.Unmarshal(chunkTrimmed, &chunk); err != nil {
			return "", false
		}
		var typ string
		if rawType, ok := chunk["type"]; ok {
			if err := json.Unmarshal(rawType, &typ); err != nil {
				return "", false
			}
		}
		switch strings.ToLower(strings.TrimSpace(typ)) {
		case "thinking", "reasoning", "redacted_thinking":
			continue
		case "", "text", "output_text":
		default:
			continue
		}
		var text string
		if rawText, ok := chunk["text"]; ok {
			if err := json.Unmarshal(rawText, &text); err != nil {
				return "", false
			}
		}
		b.WriteString(text)
	}
	return b.String(), true
}

// transformOpenAISSEEvent normalizes one SSE event block. Multiple data: lines
// in one event are joined with '\n' before normalization, matching how SSE
// readers parse them; a changed event becomes one data: line while all other
// fields stay in place.
func transformOpenAISSEEvent(lines [][]byte) []byte {
	if len(lines) == 0 {
		return nil
	}
	joinedLines := bytes.Join(lines, nil)
	var payloads []string
	var eol []byte
	for _, line := range lines {
		body := bytes.TrimRight(line, "\r\n")
		if !bytes.HasPrefix(body, []byte("data:")) {
			continue
		}
		if eol == nil {
			switch {
			case bytes.HasSuffix(line, []byte("\r\n")):
				eol = []byte("\r\n")
			case bytes.HasSuffix(line, []byte("\n")):
				eol = []byte("\n")
			default:
				eol = []byte("\n")
			}
		}
		value := body[len("data:"):]
		if len(value) > 0 && value[0] == ' ' {
			value = value[1:]
		}
		payloads = append(payloads, string(value))
	}
	if len(payloads) == 0 {
		return joinedLines
	}
	trimmed := bytes.TrimSpace([]byte(strings.Join(payloads, "\n")))
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("[DONE]")) {
		return joinedLines
	}
	normalized, changed := normalizeOpenAIContentJSON(trimmed, "delta")
	if !changed {
		return joinedLines
	}
	out := make([]byte, 0, len(joinedLines)+len(normalized))
	emitted := false
	for _, line := range lines {
		body := bytes.TrimRight(line, "\r\n")
		if bytes.HasPrefix(body, []byte("data:")) {
			if !emitted {
				out = append(out, "data: "...)
				out = append(out, normalized...)
				out = append(out, eol...)
				emitted = true
			}
			continue
		}
		out = append(out, line...)
	}
	return out
}

// openAIContentSSEBody transforms SSE events while keeping streaming
// incremental: lines are read until the blank line that ends an event, the
// event's data payloads are normalized together, and the event is emitted as
// soon as it completes.
type openAIContentSSEBody struct {
	rc      io.ReadCloser
	br      *bufio.Reader
	pending []byte
	event   [][]byte
	tailErr error
}

func (b *openAIContentSSEBody) Read(p []byte) (int, error) {
	for len(b.pending) == 0 {
		if b.tailErr != nil {
			return 0, b.tailErr
		}
		line, err := b.br.ReadBytes('\n')
		if len(line) > 0 {
			if len(bytes.TrimRight(line, "\r\n")) == 0 {
				b.pending = append(b.pending, transformOpenAISSEEvent(b.event)...)
				b.pending = append(b.pending, line...)
				b.event = nil
			} else {
				b.event = append(b.event, line)
			}
		}
		if err != nil {
			if len(b.pending) == 0 && len(b.event) > 0 {
				b.pending = transformOpenAISSEEvent(b.event)
				b.event = nil
			}
			if len(b.pending) > 0 {
				b.tailErr = err
				break
			}
			return 0, err
		}
	}
	n := copy(p, b.pending)
	b.pending = b.pending[n:]
	return n, nil
}

func (b *openAIContentSSEBody) Close() error {
	return b.rc.Close()
}
