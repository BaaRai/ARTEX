package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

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
	if err != nil || resp == nil || resp.Body == nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp, err
	}
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	acceptSSE := strings.Contains(strings.ToLower(req.Header.Get("Accept")), "text/event-stream")
	isSSE := strings.Contains(contentType, "text/event-stream") || (acceptSSE && !strings.Contains(contentType, "json"))
	if isSSE {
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

	raw, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	normalized, changed := normalizeOpenAIContentJSON(raw, "message")
	if !changed {
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return resp, nil
	}
	resp.Body = io.NopCloser(bytes.NewReader(normalized))
	resp.ContentLength = -1
	if resp.Header != nil {
		resp.Header.Del("Content-Length")
	}
	return resp, nil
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
// model reasoning, not reply text) and unknown chunk types are ignored.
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
			if json.Unmarshal(chunkTrimmed, &s) == nil {
				b.WriteString(s)
			}
			continue
		}
		var chunk map[string]json.RawMessage
		if err := json.Unmarshal(chunkTrimmed, &chunk); err != nil {
			continue
		}
		var typ string
		if rawType, ok := chunk["type"]; ok {
			_ = json.Unmarshal(rawType, &typ)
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
			_ = json.Unmarshal(rawText, &text)
		}
		b.WriteString(text)
	}
	return b.String(), true
}

func transformOpenAISSELine(line []byte) []byte {
	if !bytes.HasPrefix(line, []byte("data:")) {
		return line
	}
	body := bytes.TrimRight(line, "\r\n")
	suffix := line[len(body):]
	payload := bytes.TrimSpace(body[len("data:"):])
	if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
		return line
	}
	normalized, changed := normalizeOpenAIContentJSON(payload, "delta")
	if !changed {
		return line
	}
	out := make([]byte, 0, len("data: ")+len(normalized)+len(suffix))
	out = append(out, "data: "...)
	out = append(out, normalized...)
	out = append(out, suffix...)
	return out
}

// openAIContentSSEBody transforms SSE frames line by line so streaming stays
// streaming: each line is emitted as soon as it is complete, and lines split
// across network reads are buffered by bufio.Reader until their newline arrives.
type openAIContentSSEBody struct {
	rc      io.ReadCloser
	br      *bufio.Reader
	pending []byte
	tailErr error
}

func (b *openAIContentSSEBody) Read(p []byte) (int, error) {
	for len(b.pending) == 0 {
		if b.tailErr != nil {
			return 0, b.tailErr
		}
		line, err := b.br.ReadBytes('\n')
		if len(line) > 0 {
			b.pending = transformOpenAISSELine(line)
		}
		if err != nil {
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
