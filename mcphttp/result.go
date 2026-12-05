package mcphttp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	actool "github.com/mkilijanek/Norma/tool"
)

// Result handling shared by the agent tool wrapper and the backend Call helpers.
//
// Representation per consumer (documented contract):
//
//   - Agent tool (CoreTool from Tools): the content blocks are rendered in order and joined
//     one per line into a single text block, so block boundaries survive. Image/audio, resource
//     links, embedded resources and unknown block types become an explicit marker naming the
//     type (and the uri for links); nothing is ever fetched from a uri. structuredContent is
//     appended as "structuredContent: <compact json>" unless a text block already is that JSON.
//     isError is preserved. The text is bounded like any tool output (actool.Capture).
//   - Call (text consumers such as the ScopeSentry sync): the concatenated text of the text
//     blocks, exactly as before. A result with no text block but structuredContent returns the
//     compact structuredContent JSON as its text; a result whose only content is unsupported
//     blocks is an error rather than an empty success.
//   - CallResult: everything - rendered segments, concatenated text, structuredContent, isError.
//
// structuredContent is validated against the tool's advertised outputSchema (bounded subset of
// JSON Schema, see actool.ValidateInput) when one is known; a non-conforming or oversized
// value, or a schema with an external $ref, is an error. The schema is learned from Tools().

const (
	// maxArgumentBytes bounds what one tools/call sends.
	maxArgumentBytes = 4 << 20
	// maxStructuredBytes bounds the structuredContent that is validated against an outputSchema.
	maxStructuredBytes = 1 << 20
)

// Result is a decoded tools/call result.
type Result struct {
	IsError bool
	// Segments are the rendered content blocks in order: text blocks verbatim, other blocks as
	// explicit markers.
	Segments []string
	// Text is the concatenation of the text blocks only.
	Text string
	// Structured is structuredContent as received (nil when absent).
	Structured json.RawMessage
	// Unsupported counts non-text blocks (markers in Segments).
	Unsupported int
}

type toolCallResult struct {
	Content           json.RawMessage `json:"content"`
	IsError           bool            `json:"isError"`
	StructuredContent json.RawMessage `json:"structuredContent"`
}

type contentBlock struct {
	Type        string `json:"type"`
	Text        string `json:"text"`
	Data        string `json:"data"`
	MimeType    string `json:"mimeType"`
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Resource    *struct {
		URI      string  `json:"uri"`
		MimeType string  `json:"mimeType"`
		Text     *string `json:"text"`
		Blob     string  `json:"blob"`
	} `json:"resource"`
}

// decodeResult decodes a tools/call result and validates structuredContent against outputSchema
// (nil = none advertised). The error is a validation/decoding failure, not an isError result.
func decodeResult(raw json.RawMessage, outputSchema map[string]any) (*Result, error) {
	var in toolCallResult
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("bad MCP response: %w", err)
	}
	res := &Result{IsError: in.IsError}
	if len(in.Content) > 0 && string(in.Content) != "null" {
		var blocks []json.RawMessage
		if err := json.Unmarshal(in.Content, &blocks); err != nil {
			return nil, fmt.Errorf("bad MCP response: content must be an array")
		}
		var text strings.Builder
		for i, b := range blocks {
			seg, isText := renderBlock(i, b)
			res.Segments = append(res.Segments, seg)
			if isText {
				text.WriteString(seg)
			} else {
				res.Unsupported++
			}
		}
		res.Text = text.String()
	}
	if sc := bytes.TrimSpace(in.StructuredContent); len(sc) > 0 && string(sc) != "null" {
		if outputSchema != nil && !in.IsError {
			if msg := validateStructured(outputSchema, sc); msg != "" {
				return nil, fmt.Errorf("%s", msg)
			}
		}
		res.Structured = sc
	}
	return res, nil
}

// agentText renders the result for the agent: segments joined by newlines (empty ones dropped),
// then the structuredContent unless a text segment already carries it.
func (r *Result) agentText() string {
	segs := make([]string, 0, len(r.Segments)+1)
	for _, s := range r.Segments {
		if s != "" {
			segs = append(segs, s)
		}
	}
	if r.Structured != nil && !textCarries(segs, r.Structured) {
		var buf bytes.Buffer
		if json.Compact(&buf, r.Structured) != nil {
			buf.Reset()
			buf.Write(r.Structured)
		}
		segs = append(segs, "structuredContent: "+buf.String())
	}
	return strings.Join(segs, "\n")
}

// callText is the representation for text consumers (Call).
func (r *Result) callText() (string, error) {
	if r.Text != "" {
		return r.Text, nil
	}
	if r.Structured != nil {
		var buf bytes.Buffer
		if json.Compact(&buf, r.Structured) != nil {
			return string(r.Structured), nil
		}
		return buf.String(), nil
	}
	if r.Unsupported > 0 {
		return "", fmt.Errorf("mcp result has only unsupported content (%s)", strings.Join(r.Segments, " "))
	}
	return "", nil
}

func renderBlock(i int, raw json.RawMessage) (seg string, isText bool) {
	var b contentBlock
	if err := json.Unmarshal(raw, &b); err != nil {
		return fmt.Sprintf("[MCP content block %d is not an object (%d bytes); not shown]", i, len(raw)), false
	}
	switch b.Type {
	case "text":
		return b.Text, true
	case "image", "audio":
		return fmt.Sprintf("[MCP %s content not shown: mimeType=%s, %d base64 bytes]", b.Type, truncate(b.MimeType, 100), len(b.Data)), false
	case "resource_link":
		s := "[MCP resource link (not fetched): uri=" + truncate(b.URI, 500)
		if b.Name != "" {
			s += ", name=" + truncate(b.Name, 200)
		}
		if b.MimeType != "" {
			s += ", mimeType=" + truncate(b.MimeType, 100)
		}
		if b.Description != "" {
			s += ", description=" + truncate(b.Description, 500)
		}
		return s + "]", false
	case "resource":
		if b.Resource == nil {
			return "[MCP embedded resource without a resource object; not shown]", false
		}
		head := "[MCP embedded resource: uri=" + truncate(b.Resource.URI, 500)
		if b.Resource.MimeType != "" {
			head += ", mimeType=" + truncate(b.Resource.MimeType, 100)
		}
		if b.Resource.Text != nil {
			return head + "]\n" + *b.Resource.Text, false
		}
		return fmt.Sprintf("%s, binary content not shown: %d base64 bytes]", head, len(b.Resource.Blob)), false
	case "":
		return fmt.Sprintf("[MCP content block %d has no type (%d bytes); not shown]", i, len(raw)), false
	}
	return fmt.Sprintf("[MCP content of unsupported type %q not shown (%d bytes)]", truncate(b.Type, 60), len(raw)), false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

// textCarries reports whether a text segment already is the structured value.
func textCarries(segments []string, structured json.RawMessage) bool {
	var want any
	if json.Unmarshal(structured, &want) != nil {
		return false
	}
	w, err := json.Marshal(want)
	if err != nil {
		return false
	}
	for _, s := range segments {
		var got any
		if json.Unmarshal([]byte(s), &got) != nil {
			continue
		}
		if g, err := json.Marshal(got); err == nil && bytes.Equal(g, w) {
			return true
		}
	}
	return false
}

func validateStructured(schema map[string]any, sc json.RawMessage) string {
	if ref := externalRef(schema, 0); ref != "" {
		return fmt.Sprintf("the tool's outputSchema refers to %q, which this client does not resolve; structured output not accepted", truncate(ref, 100))
	}
	if len(sc) > maxStructuredBytes {
		return fmt.Sprintf("structuredContent is %d bytes, over the %d byte validation limit", len(sc), maxStructuredBytes)
	}
	if err := actool.ValidateInput(schema, sc); err != nil {
		return "structuredContent does not match the tool's outputSchema: " + err.Error()
	}
	return ""
}

// externalRef returns a $ref that is not a same-document reference ("#..."), searching to a
// bounded depth.
func externalRef(v any, depth int) string {
	if depth > 32 {
		return ""
	}
	switch t := v.(type) {
	case map[string]any:
		if r, ok := t["$ref"].(string); ok && !strings.HasPrefix(r, "#") {
			return r
		}
		for _, c := range t {
			if r := externalRef(c, depth+1); r != "" {
				return r
			}
		}
	case []any:
		for _, c := range t {
			if r := externalRef(c, depth+1); r != "" {
				return r
			}
		}
	}
	return ""
}

// outboundArguments turns tool input into the "arguments" of tools/call. MCP arguments are a JSON
// object: invalid JSON, a non-object, or an oversized input is refused before anything is sent.
// An empty or null input means no arguments. Bytes are only compacted, so large integers survive.
func outboundArguments(in []byte) (json.RawMessage, error) {
	t := bytes.TrimSpace(in)
	if len(t) == 0 || string(t) == "null" {
		return json.RawMessage("{}"), nil
	}
	if len(t) > maxArgumentBytes {
		return nil, fmt.Errorf("arguments are %d bytes, over the %d byte limit", len(t), maxArgumentBytes)
	}
	var v any
	if err := json.Unmarshal(t, &v); err != nil {
		return nil, fmt.Errorf("arguments are not valid JSON: %w", err)
	}
	if _, ok := v.(map[string]any); !ok {
		return nil, fmt.Errorf("arguments must be a JSON object, got %s", jsonKind(v))
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, t); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func jsonKind(v any) string {
	switch v.(type) {
	case []any:
		return "an array"
	case string:
		return "a string"
	case float64:
		return "a number"
	case bool:
		return "a boolean"
	}
	return "a non-object value"
}
