package llmreplay

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
)

// The Anthropic Messages dialect, as the adapter of the SDK reads it: named
// events, message_start carrying the input side of usage, content blocks with
// text, thinking (plus a signature) and tool_use (input as partial_json), and
// message_delta carrying the stop reason and usage. The adapter does not need
// message_stop but a complete stream ends with it.

func init() {
	dialectTable[dialectAnthropicMessages] = &dialectOps{parse: parseAnthropicRequest, write: writeAnthropic, malformed: writeAnthropicMalformed}
}

type anRequestIn struct {
	Model    string          `json:"model"`
	Stream   bool            `json:"stream"`
	System   json.RawMessage `json:"system"`
	Messages []struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	} `json:"messages"`
	Tools []struct {
		Name string `json:"name"`
	} `json:"tools"`
}

func parseAnthropicRequest(body []byte) (*requestInfo, error) {
	var in anRequestIn
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errors.New("llmreplay: request is not valid JSON")
	}
	ri := &requestInfo{model: in.Model, stream: in.Stream, messages: len(in.Messages)}
	ri.system = textPieces(in.System)
	for _, t := range in.Tools {
		ri.tools = append(ri.tools, t.Name)
	}
	for _, m := range in.Messages {
		if m.Role == "assistant" {
			break
		}
		if m.Role == "user" {
			ri.userText = append(ri.userText, textPieces(m.Content)...)
		}
	}
	markers, err := scanCacheMarkers(body)
	if err != nil {
		return nil, err
	}
	ri.cacheMarkers = markers
	return ri, nil
}

// cacheBlockPath matches the places a cache_control marker has a meaning in a
// request: a system block, a content block of a message, a tool.
var cacheBlockPath = regexp.MustCompile(`^(system\[[0-9]+\]|messages\[[0-9]+\]\.content\[[0-9]+\]|tools\[[0-9]+\])$`)

// scanCacheMarkers finds the blocks of a request body that carry a
// cache_control key, in the order they close, with the byte offset just past
// each block. It does not read the marker's value.
func scanCacheMarkers(body []byte) ([]CacheMarker, error) {
	type frame struct {
		obj       bool
		path      string
		idx       int
		key       string
		expectKey bool
		marked    bool
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	var stack []*frame
	var out []CacheMarker
	childPath := func() string {
		if len(stack) == 0 {
			return ""
		}
		top := stack[len(stack)-1]
		if top.obj {
			if top.path == "" {
				return top.key
			}
			return top.path + "." + top.key
		}
		return top.path + "[" + strconv.Itoa(top.idx) + "]"
	}
	valueDone := func() {
		if len(stack) == 0 {
			return
		}
		top := stack[len(stack)-1]
		if top.obj {
			top.expectKey = true
		} else {
			top.idx++
		}
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			if len(stack) != 0 {
				return nil, errors.New("llmreplay: request is not valid JSON")
			}
			return out, nil
		}
		if err != nil {
			return nil, errors.New("llmreplay: request is not valid JSON")
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				stack = append(stack, &frame{obj: d == '{', path: childPath(), expectKey: d == '{'})
			default:
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				if top.marked {
					out = append(out, CacheMarker{Path: top.path, End: int(dec.InputOffset())})
				}
				valueDone()
			}
			continue
		}
		if len(stack) > 0 {
			if top := stack[len(stack)-1]; top.obj && top.expectKey {
				key, _ := tok.(string)
				top.key = key
				top.expectKey = false
				if key == "cache_control" && cacheBlockPath.MatchString(top.path) {
					top.marked = true
				}
				continue
			}
		}
		valueDone()
	}
}

// ---- answer shapes

type anUsage struct {
	InputTokens              int64 `json:"input_tokens"`
	OutputTokens             int64 `json:"output_tokens"`
	CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
	CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
}

// anUsageOf maps the step's numbers to the Anthropic usage object. The
// adapter adds the cache fields back into the input it reports, so the wire
// input_tokens is the fresh part: what the fixture calls input, less the
// cached part. output is the output count.
func anUsageOf(u *StepUsage, output int64) *anUsage {
	if u == nil {
		return nil
	}
	fresh := u.Input - u.CacheRead - u.CacheWrite
	if fresh < 0 {
		fresh = 0
	}
	return &anUsage{InputTokens: fresh, OutputTokens: output, CacheReadInputTokens: u.CacheRead, CacheCreationInputTokens: u.CacheWrite}
}

const (
	anID        = "msg_replay"
	anSignature = "replay-signature"
)

type anBlockOut struct {
	Type      string          `json:"type"`
	Text      *string         `json:"text,omitempty"`
	Thinking  *string         `json:"thinking,omitempty"`
	Signature string          `json:"signature,omitempty"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
}

type anMessageOut struct {
	ID           string       `json:"id"`
	Type         string       `json:"type"`
	Role         string       `json:"role"`
	Model        string       `json:"model"`
	Content      []anBlockOut `json:"content"`
	StopReason   *string      `json:"stop_reason"`
	StopSequence *string      `json:"stop_sequence"`
	Usage        *anUsage     `json:"usage,omitempty"`
}

func strp(s string) *string { return &s }

func writeAnthropic(w http.ResponseWriter, ri *requestInfo, model string, a *answer, cut int) (bool, error) {
	if !ri.stream {
		return writeAnthropicJSON(w, model, a, cut)
	}
	return writeAnthropicStream(w, model, a, cut)
}

func writeAnthropicJSON(w http.ResponseWriter, model string, a *answer, cut int) (bool, error) {
	content := []anBlockOut{}
	if a.thinking != "" {
		content = append(content, anBlockOut{Type: "thinking", Thinking: strp(a.thinking), Signature: anSignature})
	}
	if a.text != "" {
		content = append(content, anBlockOut{Type: "text", Text: strp(a.text)})
	}
	for _, c := range a.calls {
		content = append(content, anBlockOut{Type: "tool_use", ID: c.id, Name: c.name, Input: json.RawMessage(c.args)})
	}
	out := anMessageOut{
		ID: anID, Type: "message", Role: "assistant", Model: model, Content: content,
		StopReason: strp(a.stop), Usage: anUsageOf(a.usage, outputOf(a.usage)),
	}
	body, err := marshalJSON(out)
	if err != nil {
		return false, errors.New("llmreplay: answer cannot be encoded")
	}
	return writeJSONBody(w, body, cut)
}

func outputOf(u *StepUsage) int64 {
	if u == nil {
		return 0
	}
	return u.Output
}

func writeAnthropicStream(w http.ResponseWriter, model string, a *answer, cut int) (bool, error) {
	e := newSSE(w, cut)
	e.commit()
	type ev = map[string]any
	// message_start carries the input side; its output count is a placeholder
	// the adapter drops.
	start := anMessageOut{ID: anID, Type: "message", Role: "assistant", Model: model, Content: []anBlockOut{}, Usage: anUsageOf(a.usage, 1)}
	ok := e.send("message_start", ev{"type": "message_start", "message": start})
	idx := 0
	block := func(start ev, deltaType, field string, parts []string, sig bool) {
		if !ok {
			return
		}
		ok = e.send("content_block_start", ev{"type": "content_block_start", "index": idx, "content_block": start})
		for _, p := range parts {
			if !ok {
				return
			}
			ok = e.send("content_block_delta", ev{"type": "content_block_delta", "index": idx, "delta": ev{"type": deltaType, field: p}})
		}
		if ok && sig {
			ok = e.send("content_block_delta", ev{"type": "content_block_delta", "index": idx, "delta": ev{"type": "signature_delta", "signature": anSignature}})
		}
		if ok {
			ok = e.send("content_block_stop", ev{"type": "content_block_stop", "index": idx})
		}
		idx++
	}
	if a.thinking != "" {
		block(ev{"type": "thinking", "thinking": ""}, "thinking_delta", "thinking", fragments(a.thinking, streamChunk), true)
	}
	if a.text != "" {
		block(ev{"type": "text", "text": ""}, "text_delta", "text", fragments(a.text, streamChunk), false)
	}
	for _, c := range a.calls {
		block(ev{"type": "tool_use", "id": c.id, "name": c.name, "input": ev{}}, "input_json_delta", "partial_json", fragments(c.args, streamChunk), false)
	}
	if ok {
		d := ev{"type": "message_delta", "delta": ev{"stop_reason": a.stop, "stop_sequence": nil}}
		if u := anUsageOf(a.usage, outputOf(a.usage)); u != nil {
			d["usage"] = u
		}
		ok = e.send("message_delta", d)
	}
	if ok {
		e.send("message_stop", ev{"type": "message_stop"})
	}
	return e.cutHit, e.err
}

// writeAnthropicMalformed answers 200 with a frame (a stream) or a body (not a
// stream) that is not valid JSON.
func writeAnthropicMalformed(w http.ResponseWriter, ri *requestInfo) error {
	if !ri.stream {
		_, err := writeJSONBody(w, `{"content":[{"type":`, -1)
		return err
	}
	e := newSSE(w, -1)
	e.commit()
	e.raw("message_start", `{"type":"message_start","message":`)
	return e.err
}
