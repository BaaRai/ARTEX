package llmrec

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
)

type captureContextKey struct{}

// Capture collects the untouched wire bodies of one logical LLM call. The
// Recorder creates it and puts it on the context; the HTTP transport that norma
// dials through (agent.quotaAwareTransport) finds it there and fills it in.
//
// This exists because everything the Recorder itself sees is already normalized:
// llm.CompletionRequest is re-serialized rather than the body buildBody() sent,
// and the response arrives as decoded StreamEvents, not the SSE frames. For
// debugging a live provider, the bytes on the wire are the only ground truth.
//
// norma's doStream retries the request-establishment phase, so one Stream can
// issue several HTTP attempts. Each attempt is kept: the discarded ones (see
// norma/llm/retry.go, which closes non-final bodies unread) are exactly what
// makes rate-limit and gateway failures diagnosable.
//
// The transport writes from norma's stream-reading goroutine while the Recorder
// snapshots at stream end, so all state is mutex-guarded.
type Capture struct {
	mu       sync.Mutex
	request  string
	attempts []*attempt
}

type attempt struct {
	status int
	body   strings.Builder
	full   bool // true once body hit maxAttemptBody; further reads are not stored
}

// maxAttemptBody is the captured size of one HTTP attempt. The stream still
// reaches the caller in full; only the in-memory mirror stops.
const maxAttemptBody = 1 << 20 // 1 MiB

// maxCaptureAttempts is how many HTTP attempts one Capture keeps. Further
// attempts pass through unread into the mirror.
const maxCaptureAttempts = 8

// NewCapture returns a context carrying a fresh Capture, plus the Capture itself.
func NewCapture(ctx context.Context) (context.Context, *Capture) {
	c := &Capture{}
	return context.WithValue(ctx, captureContextKey{}, c), c
}

// CaptureFrom returns the Capture attached to ctx, or nil when raw capture is
// off. Callers must tolerate nil — recording is a toggle, and non-recorded
// providers dial through the same transport.
func CaptureFrom(ctx context.Context) *Capture {
	if ctx == nil {
		return nil
	}
	c, _ := ctx.Value(captureContextKey{}).(*Capture)
	return c
}

// SetRequest stores the outgoing request body. Retries re-send identical bytes,
// so only the first attempt's body is kept.
func (c *Capture) SetRequest(body string) {
	if c == nil || body == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.request == "" {
		c.request = body
	}
}

// TeeResponse opens a new attempt and wraps rc so everything read from it is
// mirrored into that attempt. It tees rather than reads because a successful
// response is an SSE stream that must keep streaming to the caller.
func (c *Capture) TeeResponse(status int, rc io.ReadCloser) io.ReadCloser {
	if c == nil || rc == nil {
		return rc
	}
	c.mu.Lock()
	if len(c.attempts) >= maxCaptureAttempts {
		c.mu.Unlock()
		return rc
	}
	a := &attempt{status: status}
	c.attempts = append(c.attempts, a)
	c.mu.Unlock()
	return &teeBody{rc: rc, c: c, a: a}
}

// RawRequest returns the request body as sent, or "" if nothing was captured.
func (c *Capture) RawRequest() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.request
}

// RawResponse returns the response bytes as received. A single attempt yields
// the untouched original (copy-pasteable straight into a replay); multiple
// attempts are concatenated behind per-attempt header lines so a retry sequence
// stays readable.
func (c *Capture) RawResponse() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch len(c.attempts) {
	case 0:
		return ""
	case 1:
		return c.attempts[0].body.String()
	}
	var b strings.Builder
	for i, a := range c.attempts {
		fmt.Fprintf(&b, "===== attempt %d/%d — HTTP %d =====\n", i+1, len(c.attempts), a.status)
		body := a.body.String()
		b.WriteString(body)
		if !strings.HasSuffix(body, "\n") {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// Attempt is one HTTP round trip's status code and response bytes.
type Attempt struct {
	Status int
	Body   string
}

// Attempts returns every round trip in order. Unlike RawResponse — which drops
// the header line for a lone attempt so the bytes stay replayable — this always
// carries the status code, for callers that must report "HTTP 401 + body".
func (c *Capture) Attempts() []Attempt {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Attempt, 0, len(c.attempts))
	for _, a := range c.attempts {
		out = append(out, Attempt{Status: a.status, Body: a.body.String()})
	}
	return out
}

// teeBody mirrors reads into a Capture attempt, guarded by the Capture's mutex
// so a snapshot taken mid-stream never races the writer.
type teeBody struct {
	rc io.ReadCloser
	c  *Capture
	a  *attempt
}

func (t *teeBody) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	if n > 0 {
		t.c.mu.Lock()
		if !t.a.full {
			remain := maxAttemptBody - t.a.body.Len()
			if n > remain {
				t.a.body.Write(p[:remain])
				t.a.full = true
			} else {
				t.a.body.Write(p[:n])
			}
		}
		t.c.mu.Unlock()
	}
	return n, err
}

func (t *teeBody) Close() error { return t.rc.Close() }

// ToolCallWireFormat identifies how tool calls appeared on the untouched wire
// response captured from an OpenAI-compatible provider (e.g. vLLM qwen3_xml vs
// llama-server --jinja). Detection is strictly read-only and never alters the
// captured bytes.
type ToolCallWireFormat string

const (
	ToolCallFormatNone      ToolCallWireFormat = "none"
	ToolCallFormatOpenAI    ToolCallWireFormat = "openai_structured"
	ToolCallFormatQwen3XML  ToolCallWireFormat = "qwen3_xml"
	ToolCallFormatJinjaJSON ToolCallWireFormat = "jinja_json_xml"
	ToolCallFormatMixed     ToolCallWireFormat = "mixed"
)

// DetectToolCallFormat inspects the captured raw response bytes and classifies
// the wire tool-call format without mutating the capture.
func (c *Capture) DetectToolCallFormat() ToolCallWireFormat {
	if c == nil {
		return ToolCallFormatNone
	}
	return DetectToolCallFormatFromBody(c.RawResponse())
}

// DetectToolCallFormatFromBody classifies the wire tool-call format in a raw
// JSON or SSE response body.
func DetectToolCallFormatFromBody(raw string) ToolCallWireFormat {
	if strings.TrimSpace(raw) == "" {
		return ToolCallFormatNone
	}
	hasStructured := strings.Contains(raw, `"tool_calls":[`) || strings.Contains(raw, `"tool_calls": [`)
	hasQwen3XML := strings.Contains(raw, "<function=") && (strings.Contains(raw, "</function>") || strings.Contains(raw, "<parameter="))
	hasJinjaJSON := strings.Contains(raw, "<tool_call>") && !hasQwen3XML && (strings.Contains(raw, `"name"`) || strings.Contains(raw, `\"name\"`))

	count := 0
	if hasStructured {
		count++
	}
	if hasQwen3XML {
		count++
	}
	if hasJinjaJSON {
		count++
	}
	switch {
	case count == 0:
		return ToolCallFormatNone
	case count > 1:
		return ToolCallFormatMixed
	case hasStructured:
		return ToolCallFormatOpenAI
	case hasQwen3XML:
		return ToolCallFormatQwen3XML
	default:
		return ToolCallFormatJinjaJSON
	}
}
