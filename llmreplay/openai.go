package llmreplay

import (
	"encoding/json"
	"errors"
	"net/http"
)

// The OpenAI Chat Completions dialect, as the adapter of the SDK reads it:
// a stream is bare "data:" lines, tool calls start with an id and a name and
// continue as argument fragments, usage comes in a last chunk when the request
// set stream_options.include_usage, and the stream ends with [DONE].

func init() {
	dialectTable[dialectOpenAIChat] = &dialectOps{parse: parseOpenAIRequest, write: writeOpenAI, malformed: writeOpenAIMalformed}
}

type oaRequestIn struct {
	Model         string `json:"model"`
	Stream        bool   `json:"stream"`
	StreamOptions *struct {
		IncludeUsage bool `json:"include_usage"`
	} `json:"stream_options"`
	Messages []struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	} `json:"messages"`
	Tools []struct {
		Function struct {
			Name string `json:"name"`
		} `json:"function"`
	} `json:"tools"`
}

func parseOpenAIRequest(body []byte) (*requestInfo, error) {
	var in oaRequestIn
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errors.New("llmreplay: request is not valid JSON")
	}
	ri := &requestInfo{model: in.Model, stream: in.Stream, messages: len(in.Messages)}
	ri.includeUsage = in.StreamOptions != nil && in.StreamOptions.IncludeUsage
	for _, t := range in.Tools {
		ri.tools = append(ri.tools, t.Function.Name)
	}
	seenAssistant := false
	for _, m := range in.Messages {
		if m.Role == "assistant" {
			seenAssistant = true
		}
		if seenAssistant {
			continue
		}
		switch m.Role {
		case "system", "developer":
			ri.system = append(ri.system, textPieces(m.Content)...)
		case "user":
			ri.userText = append(ri.userText, textPieces(m.Content)...)
		}
	}
	return ri, nil
}

// ---- answer shapes

type oaUsage struct {
	PromptTokens        int64 `json:"prompt_tokens"`
	CompletionTokens    int64 `json:"completion_tokens"`
	TotalTokens         int64 `json:"total_tokens"`
	PromptTokensDetails struct {
		CachedTokens int64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
}

// oaUsageOf maps the step's numbers to the OpenAI usage object. Input is the
// whole prompt (cached part included); the dialect has no field for cache
// writes, so CacheWrite is not carried.
func oaUsageOf(u *StepUsage) *oaUsage {
	if u == nil {
		return nil
	}
	o := &oaUsage{PromptTokens: u.Input, CompletionTokens: u.Output, TotalTokens: u.Input + u.Output}
	o.PromptTokensDetails.CachedTokens = u.CacheRead
	return o
}

type oaToolCallOut struct {
	Index    int      `json:"index"`
	ID       string   `json:"id,omitempty"`
	Type     string   `json:"type,omitempty"`
	Function *oaFnOut `json:"function,omitempty"`
}

type oaFnOut struct {
	Name      string `json:"name,omitempty"`
	Arguments string `json:"arguments"`
}

type oaDelta struct {
	Role             string          `json:"role,omitempty"`
	Content          string          `json:"content,omitempty"`
	ReasoningContent string          `json:"reasoning_content,omitempty"`
	ToolCalls        []oaToolCallOut `json:"tool_calls,omitempty"`
}

type oaMessageOut struct {
	Role             string          `json:"role"`
	Content          *string         `json:"content"`
	ReasoningContent string          `json:"reasoning_content,omitempty"`
	ToolCalls        []oaToolCallOut `json:"tool_calls,omitempty"`
}

type oaChoiceOut struct {
	Index        int           `json:"index"`
	Delta        *oaDelta      `json:"delta,omitempty"`
	Message      *oaMessageOut `json:"message,omitempty"`
	FinishReason *string       `json:"finish_reason"`
}

type oaChunkOut struct {
	ID      string        `json:"id"`
	Object  string        `json:"object"`
	Created int64         `json:"created"`
	Model   string        `json:"model"`
	Choices []oaChoiceOut `json:"choices"`
	Usage   *oaUsage      `json:"usage,omitempty"`
}

func oaFinish(stop string) string {
	switch stop {
	case "tool_use":
		return "tool_calls"
	case "max_tokens":
		return "length"
	}
	return "stop"
}

const oaID = "chatcmpl-replay"

func writeOpenAI(w http.ResponseWriter, ri *requestInfo, model string, a *answer, cut int) (bool, error) {
	if !ri.stream {
		return writeOpenAIJSON(w, model, a, cut)
	}
	return writeOpenAIStream(w, ri, model, a, cut)
}

func writeOpenAIJSON(w http.ResponseWriter, model string, a *answer, cut int) (bool, error) {
	msg := &oaMessageOut{Role: "assistant", ReasoningContent: a.thinking}
	if a.text != "" {
		t := a.text
		msg.Content = &t
	}
	for i, c := range a.calls {
		msg.ToolCalls = append(msg.ToolCalls, oaToolCallOut{
			Index: i, ID: c.id, Type: "function", Function: &oaFnOut{Name: c.name, Arguments: c.args},
		})
	}
	fin := oaFinish(a.stop)
	out := oaChunkOut{
		ID: oaID, Object: "chat.completion", Model: model,
		Choices: []oaChoiceOut{{Index: 0, Message: msg, FinishReason: &fin}},
		Usage:   oaUsageOf(a.usage),
	}
	body, err := marshalJSON(out)
	if err != nil {
		return false, errors.New("llmreplay: answer cannot be encoded")
	}
	return writeJSONBody(w, body, cut)
}

func writeOpenAIStream(w http.ResponseWriter, ri *requestInfo, model string, a *answer, cut int) (bool, error) {
	e := newSSE(w, cut)
	e.commit()
	chunk := func(d oaDelta, finish *string) oaChunkOut {
		return oaChunkOut{
			ID: oaID, Object: "chat.completion.chunk", Model: model,
			Choices: []oaChoiceOut{{Index: 0, Delta: &d, FinishReason: finish}},
		}
	}
	ok := e.send("", chunk(oaDelta{Role: "assistant"}, nil))
	for _, f := range fragments(a.thinking, streamChunk) {
		if !ok {
			break
		}
		ok = e.send("", chunk(oaDelta{ReasoningContent: f}, nil))
	}
	for _, f := range fragments(a.text, streamChunk) {
		if !ok {
			break
		}
		ok = e.send("", chunk(oaDelta{Content: f}, nil))
	}
	// Calls go one after the other: the accumulator appends argument
	// fragments to the call started last.
	for i, c := range a.calls {
		if !ok {
			break
		}
		ok = e.send("", chunk(oaDelta{ToolCalls: []oaToolCallOut{{
			Index: i, ID: c.id, Type: "function", Function: &oaFnOut{Name: c.name, Arguments: ""},
		}}}, nil))
		for _, f := range fragments(c.args, streamChunk) {
			if !ok {
				break
			}
			ok = e.send("", chunk(oaDelta{ToolCalls: []oaToolCallOut{{Index: i, Function: &oaFnOut{Arguments: f}}}}, nil))
		}
	}
	if ok {
		fin := oaFinish(a.stop)
		ok = e.send("", chunk(oaDelta{}, &fin))
	}
	if ok && ri.includeUsage && a.usage != nil {
		ok = e.send("", oaChunkOut{ID: oaID, Object: "chat.completion.chunk", Model: model, Choices: []oaChoiceOut{}, Usage: oaUsageOf(a.usage)})
	}
	if ok {
		e.raw("", "[DONE]")
	}
	return e.cutHit, e.err
}

// writeOpenAIMalformed answers 200 with a frame (a stream) or a body (not a
// stream) that is not valid JSON. A stream then ends with [DONE], so the
// adapter, which skips the frame, sees an answer with no content.
func writeOpenAIMalformed(w http.ResponseWriter, ri *requestInfo) error {
	if !ri.stream {
		_, err := writeJSONBody(w, `{"choices":[{"message":`, -1)
		return err
	}
	e := newSSE(w, -1)
	e.commit()
	if e.raw("", `{"choices":[{"delta":`) {
		e.raw("", "[DONE]")
	}
	return e.err
}
