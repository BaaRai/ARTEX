package traffic

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

// Onda 9 (E5) — WS/SSE stream replay & tamper. The recorded frames of one
// exchange go back over the wire through the recording proxy with an honest
// tamper vocabulary (payload replace / drop / duplicate ×N / repeat_all), so
// the crypto-ws skill's promises ("replay the same client_order_id twice",
// "bind every finding to its frame pair") become executable evidence instead
// of prose. Everything bounded: selection, edits, duplicates, collection.

const (
	streamReplayMaxEdits       = 50
	streamReplayDupCap         = 5
	streamReplayRepeatCap      = 10
	streamReplayDefaultTimeout = 30 * time.Second
	streamReplayMaxTimeout     = 120 * time.Second
	// streamRecvFrameCap / streamRecvByteCap bound collected responses; either
	// ends collection with Truncated=true (partial counts, not an error).
	streamRecvFrameCap     = 200
	streamRecvByteCap      = 1 << 20
	streamRecvPreviewBytes = 256
	streamRecvHashBytes    = 8
	// streamReplayQuiet ends collection after this gap without a frame once
	// every send completed (echo servers answer instantly; fire-and-forget
	// protocols never do — the gap IS the completion signal).
	streamReplayQuiet = 1500 * time.Millisecond
)

// StreamReplayEdit is one tamper instruction keyed by the recorded frame's
// seq. Action "payload" replaces the content (raw UTF-8, or base64 when
// Binary), "drop" removes the frame from the wire, "duplicate" re-sends the
// SAME frame Times extra times right after it (1..streamReplayDupCap).
type StreamReplayEdit struct {
	Seq     int64  `json:"seq"`
	Action  string `json:"action"`
	Payload string `json:"payload,omitempty"`
	Binary  bool   `json:"binary,omitempty"`
	Times   int    `json:"times,omitempty"`
}

// StreamReplayRequest selects the frames and the tamper for one replay.
// Direction defaults to "c2s" (s2c is observed history, never a re-send
// source); FromSeq/ToSeq are inclusive (<=0 opens that end); RepeatAll re-sends
// the whole selection N times (1..streamReplayRepeatCap); TimeoutMS clamps into
// (0, streamReplayMaxTimeout]; ApplyRules mirrors the HTTP replay (false =
// rules bypassed through the one-shot nonce); LastEventID drives the SSE
// reconnect scenario.
type StreamReplayRequest struct {
	ExchangeID  string             `json:"id"`
	Direction   string             `json:"direction,omitempty"`
	FromSeq     int64              `json:"from_seq,omitempty"`
	ToSeq       int64              `json:"to_seq,omitempty"`
	Edits       []StreamReplayEdit `json:"edits,omitempty"`
	RepeatAll   int                `json:"repeat_all,omitempty"`
	TimeoutMS   int                `json:"timeout_ms,omitempty"`
	ApplyRules  bool               `json:"apply_rules,omitempty"`
	LastEventID string             `json:"last_event_id,omitempty"`
}

// StreamSentFrame is one frame the replay put on the wire (or decided not to).
type StreamSentFrame struct {
	Seq         int64  `json:"seq"`
	Kind        string `json:"kind"`   // text|binary|event
	Action      string `json:"action"` // sent|dropped|duplicated
	PayloadHash string `json:"payload_hash"`
	Preview     string `json:"preview"`
	Size        int    `json:"size"`
	// SourceTruncated marks a frame the RECORDER had already cut at its own
	// payload cap: the re-send is honest about what went out, including that
	// what went out was a clipped memory of the original.
	SourceTruncated bool `json:"source_truncated,omitempty"`
}

// StreamReceivedFrame is one response frame collected from the target.
type StreamReceivedFrame struct {
	Seq         int64  `json:"seq"`
	Kind        string `json:"kind"`               // text|binary|event
	Event       string `json:"event,omitempty"`    // SSE event name
	EventID     string `json:"event_id,omitempty"` // SSE id: field
	DurationMS  int64  `json:"duration_ms"`
	PayloadHash string `json:"payload_hash"`
	Preview     string `json:"preview"`
	Size        int    `json:"size"`
}

// StreamReplayResult reports what the wire did: per-frame truth for sends and
// collected responses, totals, recording metadata, and honest truncation.
type StreamReplayResult struct {
	TargetURL       string                `json:"target_url"`
	Sent            []StreamSentFrame     `json:"sent"`
	Received        []StreamReceivedFrame `json:"received"`
	SentTotal       int                   `json:"sent_total"`
	RecvTotal       int                   `json:"recv_total"`
	DroppedTotal    int                   `json:"dropped_total"`
	DuplicatedTotal int                   `json:"duplicated_total"`
	Recorded        bool                  `json:"recorded"`
	Truncated       bool                  `json:"truncated,omitempty"`
	DurationMS      int64                 `json:"duration_ms"`
}

// StreamReplay replays (and tampers with) the recorded frames of one stream
// exchange. Timeouts and collection caps degrade to a partial result with
// Truncated=true; selection problems, unknown edits and cap violations are
// errors (the sent/received rows collected so far travel along).
func (t *Traffic) StreamReplay(ctx context.Context, req StreamReplayRequest) (StreamReplayResult, error) {
	start := time.Now()
	if req.ExchangeID == "" {
		return StreamReplayResult{}, replayInvalid("stream replay needs an exchange id")
	}
	if len(req.Edits) > streamReplayMaxEdits {
		return StreamReplayResult{}, replayInvalid("%d edits exceed the cap of %d", len(req.Edits), streamReplayMaxEdits)
	}
	edits := map[int64]StreamReplayEdit{}
	for _, e := range req.Edits {
		switch e.Action {
		case "payload", "drop", "duplicate":
		default:
			return StreamReplayResult{}, replayInvalid("edit seq=%d has unknown action %q", e.Seq, e.Action)
		}
		if e.Action == "duplicate" && (e.Times < 1 || e.Times > streamReplayDupCap) {
			return StreamReplayResult{}, replayInvalid("duplicate times=%d outside 1..%d", e.Times, streamReplayDupCap)
		}
		if prior, dup := edits[e.Seq]; dup {
			return StreamReplayResult{}, replayInvalid("two edits target seq=%d (%q and %q)", e.Seq, prior.Action, e.Action)
		}
		edits[e.Seq] = e
	}
	repeat := req.RepeatAll
	if repeat == 0 {
		repeat = 1
	}
	if repeat > streamReplayRepeatCap {
		return StreamReplayResult{}, replayInvalid("repeat_all=%d exceeds the cap of %d", repeat, streamReplayRepeatCap)
	}
	timeout := streamReplayDefaultTimeout
	if req.TimeoutMS > 0 {
		timeout = time.Duration(req.TimeoutMS) * time.Millisecond
		if timeout > streamReplayMaxTimeout {
			timeout = streamReplayMaxTimeout // clamp: an oversized ask is not an error
		}
	}

	var exURL, contentType string
	if err := t.DB().QueryRow(`SELECT url, content_type FROM exchanges WHERE id=?`, req.ExchangeID).Scan(&exURL, &contentType); err != nil {
		return StreamReplayResult{}, replayInvalid("exchange %q: %v", req.ExchangeID, err)
	}
	target, err := url.Parse(exURL)
	if err != nil {
		return StreamReplayResult{}, replayInvalid("exchange url %q: %v", exURL, err)
	}
	res := StreamReplayResult{TargetURL: exURL, Recorded: t.replayRecorded(target.Scheme, target.Host)}

	// The recorded request head feeds both branches: the WS handshake carries
	// the same declared face the original session had, and SSE re-issues its
	// headers verbatim (transport-owned ones skipped by the parser).
	var rawHead string
	_ = t.DB().QueryRow(`SELECT COALESCE(req_head,'') FROM exchange_bodies WHERE id=?`, req.ExchangeID).Scan(&rawHead)

	// SSE first: its frames are all s2c history, so the c2s selection below
	// would find nothing — the branch re-issues the recorded GET instead. The
	// recorder stores the real MIME type (text/event-stream), not "sse".
	if contentType == "sse" || strings.HasPrefix(contentType, "text/event-stream") {
		return t.streamSSEReplay(ctx, res, req, target, timeout, start, rawHead)
	}
	if contentType != "websocket" {
		return StreamReplayResult{}, replayInvalid("exchange %q is a %q, not a stream", req.ExchangeID, contentType)
	}

	direction := strings.ToLower(strings.TrimSpace(req.Direction)) // sibling parity: traffic_messages normalizes the same way
	if direction == "" {
		direction = "c2s" // s2c is observed history, never a re-send source
	}
	frames, err := t.SelectStreamFrames(req.ExchangeID, direction, req.FromSeq, req.ToSeq)
	if err != nil {
		return StreamReplayResult{}, err
	}

	// ---- Plan phase (pure): resolve payloads, apply edits, stamp hashes. ----
	type sendStep struct {
		data   []byte
		binary bool
	}
	used := map[int64]bool{}
	var steps []sendStep
	for round := 0; round < repeat; round++ {
		for _, f := range frames {
			e, edited := edits[f.Seq]
			if edited {
				used[f.Seq] = true
			}
			data, binary, err := t.framePayload(f)
			if err != nil {
				return res, err
			}
			if edited && e.Action == "drop" {
				res.Sent = append(res.Sent, StreamSentFrame{Seq: f.Seq, Kind: f.Type, Action: "dropped", SourceTruncated: f.Truncated})
				res.DroppedTotal++
				continue
			}
			action := "sent"
			if edited && e.Action == "payload" {
				data, binary = editPayload(e)
			}
			if edited && e.Action == "duplicate" && e.Times >= 1 {
				for k := 0; k <= e.Times; k++ { // the original plus its copies
					if k > 0 {
						action = "duplicated"
					}
					h, prev, size := streamHashPreview(data)
					res.Sent = append(res.Sent, StreamSentFrame{Seq: f.Seq, Kind: f.Type, Action: action, PayloadHash: h, Preview: prev, Size: size, SourceTruncated: f.Truncated})
					res.SentTotal++
					if action == "duplicated" {
						res.DuplicatedTotal++
					}
					steps = append(steps, sendStep{data: data, binary: binary})
				}
				continue
			}
			h, prev, size := streamHashPreview(data)
			res.Sent = append(res.Sent, StreamSentFrame{Seq: f.Seq, Kind: f.Type, Action: action, PayloadHash: h, Preview: prev, Size: size, SourceTruncated: f.Truncated})
			res.SentTotal++
			steps = append(steps, sendStep{data: data, binary: binary})
		}
	}
	var orphans []string
	for _, e := range req.Edits { // input order keeps the message deterministic
		if !used[e.Seq] {
			orphans = append(orphans, fmt.Sprintf("%d", e.Seq))
		}
	}
	if len(orphans) > 0 {
		return res, replayInvalid("edit seq(s)=%s match no selected frame", strings.Join(orphans, ","))
	}

	// ---- Wire phase: dial through the recording proxy, send, collect. ----
	dialer, derr := t.streamReplayDialer(timeout)
	if derr != nil {
		return res, derr
	}
	header := http.Header{}
	for _, h := range parseRecordedHeaders(rawHead) {
		if streamHandshakeOwned[strings.ToLower(h.name)] {
			continue
		}
		header.Add(h.name, h.value) // handshake fidelity: the recorded face goes back out, duplicates included
	}
	if !req.ApplyRules && res.Recorded {
		nonce, nerr := registerReplayNonce()
		if nerr != nil {
			return res, nerr
		}
		header.Set(replayNonceHeader, nonce)
		defer deleteReplayNonce(nonce)
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, resp, err := dialer.DialContext(cctx, exURL, header)
	if err != nil {
		if resp != nil {
			resp.Body.Close()
		}
		return res, fmt.Errorf("stream replay dial %s: %w", target.Redacted(), err)
	}
	_ = conn.SetWriteDeadline(start.Add(timeout))
	_ = conn.SetReadDeadline(start.Add(timeout))

	sendErr := func() error {
		for _, s := range steps {
			mt := websocket.TextMessage
			if s.binary {
				mt = websocket.BinaryMessage
			}
			if werr := conn.WriteMessage(mt, s.data); werr != nil {
				return werr
			}
		}
		return nil
	}()

	ch := make(chan streamRecvMsg, 32)
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		defer close(ch)
		for {
			mt, data, rerr := conn.ReadMessage()
			if rerr != nil {
				return
			}
			if mt != websocket.TextMessage && mt != websocket.BinaryMessage {
				continue // control chatter is not evidence
			}
			select {
			case ch <- streamRecvMsg{mt: mt, data: data}:
			case <-cctx.Done():
				return
			}
		}
	}()

	var recvBytes int
	quiet := time.NewTimer(streamReplayQuiet)
collect:
	for {
		select {
		case m, ok := <-ch:
			if !ok {
				break collect
			}
			capHit := len(res.Received) >= streamRecvFrameCap || recvBytes+len(m.data) > streamRecvByteCap
			if capHit {
				res.Truncated = true
				if len(res.Received) > 0 {
					break collect
				}
				// The FIRST frame already blows the byte cap: record it anyway —
				// an answer exists and hiding it would be the silent lie.
			}
			recvBytes += len(m.data)
			kind := "text"
			if m.mt != websocket.TextMessage {
				kind = "binary"
			}
			h, prev, size := streamHashPreview(m.data)
			res.Received = append(res.Received, StreamReceivedFrame{
				Seq: int64(len(res.Received)) + 1, Kind: kind,
				DurationMS:  time.Since(start).Milliseconds(),
				PayloadHash: h, Preview: prev, Size: size,
			})
			if !quiet.Stop() {
				select {
				case <-quiet.C:
				default:
				}
			}
			quiet.Reset(streamReplayQuiet)
		case <-quiet.C:
			break collect // the gap after the last send IS the completion signal
		case <-cctx.Done():
			res.Truncated = true
			break collect
		}
	}
	quiet.Stop()

	_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(250*time.Millisecond))
	select {
	case <-doneCh:
	case <-time.After(250 * time.Millisecond):
	}
	_ = conn.Close()

	res.RecvTotal = len(res.Received)
	res.DurationMS = time.Since(start).Milliseconds()
	if sendErr != nil {
		return res, fmt.Errorf("stream replay send %s: %w", target.Redacted(), sendErr)
	}
	return res, nil
}

// streamReplayRenderRows caps how many per-frame rows the tool text carries;
// totals always travel, the "+N more" marker keeps the truncation honest.
const streamReplayRenderRows = 50

// streamHandshakeOwned are the headers gorilla/websocket (or the transport)
// stamps itself; replaying the recorded copies would collide — gorilla fails
// hard on a duplicated Sec-Websocket-Key. Everything else the recorder saw
// (Origin, Cookie, custom face) goes back out verbatim.
var streamHandshakeOwned = map[string]bool{
	"sec-websocket-key": true, "sec-websocket-version": true,
	"sec-websocket-extensions": true, "sec-websocket-accept": true,
	"upgrade": true, "connection": true, "host": true, "content-length": true,
}

// renderStreamReplayResult turns an engine result into the tool/operator text
// face: a totals header, capped per-frame rows with hash+preview (the P43
// evidence pairs), and the honest flags. Pure — unit-testable without a wire.
func renderStreamReplayResult(res StreamReplayResult, maxRows int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[stream replay %s] sent=%d dropped=%d duplicated=%d recv=%d truncated=%v recorded=%v duration_ms=%d\n",
		res.TargetURL, res.SentTotal, res.DroppedTotal, res.DuplicatedTotal, res.RecvTotal,
		res.Truncated, res.Recorded, res.DurationMS)
	shown := 0
	for _, s := range res.Sent {
		if shown == maxRows {
			fmt.Fprintf(&b, "... +%d more sent rows\n", len(res.Sent)-shown)
			break
		}
		srcTag := ""
		if s.SourceTruncated {
			srcTag = " source_truncated" // the recorder had already clipped this frame
		}
		fmt.Fprintf(&b, "sent seq=%d kind=%s action=%s size=%d hash=%s preview=%q%s\n",
			s.Seq, s.Kind, s.Action, s.Size, s.PayloadHash, s.Preview, srcTag)
		shown++
	}
	shown = 0
	for _, rc := range res.Received {
		if shown == maxRows {
			fmt.Fprintf(&b, "... +%d more received rows\n", len(res.Received)-shown)
			break
		}
		fmt.Fprintf(&b, "recv seq=%d kind=%s event=%s event_id=%s size=%d hash=%s preview=%q\n",
			rc.Seq, rc.Kind, rc.Event, rc.EventID, rc.Size, rc.PayloadHash, rc.Preview)
		shown++
	}
	return b.String()
}

// streamReplayToolSchema is the agent-facing JSON face of the tool. It lives
// apart from Build so stream_tool_test.go can pin it against the engine's json
// tags — a rename must not desync the surface silently.
func streamReplayToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":        map[string]any{"type": "string", "description": "the stream record id from traffic_search (WebSocket status-101 or SSE record)"},
			"direction": map[string]any{"type": "string", "enum": []any{"c2s", "s2c"}, "description": "frame source side; default c2s"},
			"from_seq":  map[string]any{"type": "integer", "description": "first frame seq, inclusive; omit or 0 = start"},
			"to_seq":    map[string]any{"type": "integer", "description": "last frame seq, inclusive; omit or 0 = end"},
			"edits": map[string]any{
				"type":     "array",
				"maxItems": 50,
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"seq":     map[string]any{"type": "integer", "description": "the recorded frame's seq"},
						"action":  map[string]any{"type": "string", "enum": []any{"payload", "drop", "duplicate"}, "description": "replace the payload / remove the frame / send it Times extra copies right after"},
						"payload": map[string]any{"type": "string", "description": "replacement content (UTF-8, or base64 when binary=true)"},
						"binary":  map[string]any{"type": "boolean", "description": "payload is base64-encoded binary"},
						"times":   map[string]any{"type": "integer", "description": "duplicate: extra copies (1..5)"},
					},
					"required": []any{"seq", "action"},
				},
				"description": "per-frame tamper instructions, keyed by seq",
			},
			"repeat_all":    map[string]any{"type": "integer", "description": "re-send the whole selection N times (1..10)"},
			"timeout_ms":    map[string]any{"type": "integer", "description": "overall budget in ms; default 30000, max 120000"},
			"apply_rules":   map[string]any{"type": "boolean", "description": "run capture rewrite rules on this replay (default false = bypass via one-shot nonce)"},
			"last_event_id": map[string]any{"type": "string", "description": "SSE only: Last-Event-ID header for the reconnect scenario"},
		},
		"required": []any{"id"},
	}
}

type streamRecvMsg struct {
	mt   int
	data []byte
}

// streamSSEReplay re-issues the recorded GET through the same trust/proxy
// story as the WS branch and collects the FRESH events under the shared caps.
// Streams may legitimately pause, so the WS quiet window does not apply here:
// EOF, the deadline or the caps end collection (partial counts + Truncated,
// never a silent lie). LastEventID drives the reconnect scenario.
func (t *Traffic) streamSSEReplay(ctx context.Context, res StreamReplayResult, req StreamReplayRequest, target *url.URL, timeout time.Duration, start time.Time, rawHead string) (StreamReplayResult, error) {
	// The SSE branch re-issues the recorded GET; there is no frame plan to
	// tamper with. Silence here would be a lie — say so instead.
	if len(req.Edits) > 0 || req.RepeatAll > 1 || req.FromSeq > 0 || req.ToSeq > 0 {
		return res, replayInvalid("edits/repeat_all/seq range are WebSocket-only; the SSE branch re-issues the recorded GET")
	}
	client, closeIdle, err := t.replayClient()
	if err != nil {
		return res, err
	}
	defer closeIdle()
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(cctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return res, replayInvalid("%v", err)
	}
	for _, h := range parseRecordedHeaders(rawHead) {
		httpReq.Header.Add(h.name, h.value) // duplicates survive (two Cookie lines stay two)
	}
	httpReq.Header.Set("Accept", "text/event-stream")
	if req.LastEventID != "" {
		httpReq.Header.Set("Last-Event-ID", req.LastEventID)
	}
	if !req.ApplyRules && res.Recorded {
		nonce, nerr := registerReplayNonce()
		if nerr != nil {
			return res, nerr
		}
		httpReq.Header.Set(replayNonceHeader, nonce)
		defer deleteReplayNonce(nonce)
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return res, fmt.Errorf("stream replay sse %s: %w", target.Redacted(), err)
	}
	defer resp.Body.Close()

	// Scan ceiling with an honest counter: hitting it means the stream had
	// more to give before the reader cut — Truncated must say so.
	const sseScanCap = int64(streamRecvByteCap)*2 + 4096
	var pulled int64
	sc := bufio.NewScanner(countingReader{r: io.LimitReader(resp.Body, sseScanCap), n: &pulled})
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	var (
		recvBytes int
		evName    string
		evID      string
		dataLines []string
		stopped   bool
	)
	for sc.Scan() {
		line := sc.Text()
		if line != "" {
			field, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			value = strings.TrimPrefix(value, " ")
			switch field {
			case "event":
				evName = value
			case "id":
				evID = value
			case "data":
				dataLines = append(dataLines, value)
			case "retry": // recorded metadata; nothing to re-send
			}
			continue
		}
		if len(dataLines) == 0 && evName == "" && evID == "" {
			continue // blank between blank lines
		}
		data := strings.Join(dataLines, "\n")
		if len(res.Received) >= streamRecvFrameCap || recvBytes+len(data) > streamRecvByteCap {
			res.Truncated = true
			if len(res.Received) > 0 {
				stopped = true
				break
			}
			// First event already over the byte cap: record it anyway.
		}
		recvBytes += len(data)
		h, prev, size := streamHashPreview([]byte(data))
		name := evName
		if name == "" {
			name = "message" // the recorder's own default for id-less events
		}
		res.Received = append(res.Received, StreamReceivedFrame{
			Seq: int64(len(res.Received)) + 1, Kind: "event",
			Event: name, EventID: evID,
			DurationMS:  time.Since(start).Milliseconds(),
			PayloadHash: h, Preview: prev, Size: size,
		})
		evName, evID, dataLines = "", "", nil
	}
	if !stopped && sc.Err() != nil {
		res.Truncated = true // deadline/reader error mid-stream: honest partial
	}
	if !stopped && sc.Err() == nil && pulled >= sseScanCap {
		res.Truncated = true // the reader hit its own ceiling: more existed
	}
	res.RecvTotal = len(res.Received)
	res.DurationMS = time.Since(start).Milliseconds()
	return res, nil
}

// countingReader tallies the bytes pulled through it — the scanner's view of
// "did we hit our own ceiling or did the stream end?" cannot come from the
// EOF alone.
type countingReader struct {
	r io.Reader
	n *int64
}

func (c countingReader) Read(p []byte) (int, error) {
	k, err := c.r.Read(p)
	*c.n += int64(k)
	return k, err
}

// recordedHeader preserves duplicates: two Cookie lines stay two lines.
type recordedHeader struct{ name, value string }

// parseRecordedHeaders pulls the Name: Value lines out of a recorded request
// head. Any HTTP request line (GET/POST/HEAD/CONNECT — the plain tunnel records
// CONNECT host:443 as the request line) is skipped, along with transport-owned
// Host / Content-Length / stale replay-nonce entries. Duplicate names survive:
// callers Add them in order.
func parseRecordedHeaders(raw string) []recordedHeader {
	var out []recordedHeader
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if f := strings.Fields(line); len(f) >= 3 && strings.HasPrefix(f[2], "HTTP/") {
			continue // request line of any method
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" || strings.EqualFold(name, "Host") || strings.EqualFold(name, "Content-Length") || strings.EqualFold(name, replayNonceHeader) {
			continue
		}
		out = append(out, recordedHeader{name: name, value: strings.TrimSpace(value)})
	}
	return out
}

// streamReplayDialer mirrors replayClient()'s trust story for the WebSocket
// hand: through the local recording proxy, trusting its CA alongside the
// system roots (a passthrough host's real certificate still verifies).
func (t *Traffic) streamReplayDialer(timeout time.Duration) (*websocket.Dialer, error) {
	proxyURL, err := url.Parse(t.ProxyAddr())
	if err != nil {
		return nil, fmt.Errorf("proxy address: %w", err)
	}
	if proxyURL.Hostname() == "0.0.0.0" {
		proxyURL.Host = "127.0.0.1:" + proxyURL.Port()
	}
	pem, err := os.ReadFile(t.CACertPath())
	if err != nil {
		return nil, fmt.Errorf("proxy CA: %w", err)
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("proxy CA: no certificate in %s", t.CACertPath())
	}
	return &websocket.Dialer{
		Proxy:            http.ProxyURL(proxyURL),
		TLSClientConfig:  &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		HandshakeTimeout: timeout,
	}, nil
}

// framePayload resolves a recorded frame's wire bytes: spilled payloads come
// back from the blob store, inline payloads decode by their own encoding.
func (t *Traffic) framePayload(f StreamMessage) ([]byte, bool, error) {
	binary := f.Encoding == "base64"
	data := []byte(f.Payload)
	if binary {
		decoded, err := base64.StdEncoding.DecodeString(f.Payload)
		if err != nil {
			return nil, binary, fmt.Errorf("stream frame seq=%d: base64 payload: %w", f.Seq, err)
		}
		data = decoded
	}
	if f.Blob != "" {
		full, _, err := t.BlobRange(f.Blob, 0, 1<<20)
		if err == nil && len(full) > 0 {
			return full, binary, nil
		}
	}
	return data, binary, nil
}

func editPayload(e StreamReplayEdit) ([]byte, bool) {
	if e.Binary {
		if decoded, err := base64.StdEncoding.DecodeString(e.Payload); err == nil {
			return decoded, true
		}
		return []byte(e.Payload), true
	}
	return []byte(e.Payload), false
}

func streamHashPreview(data []byte) (hash, preview string, size int) {
	sum := sha256.Sum256(data)
	hash = hex.EncodeToString(sum[:])
	if len(hash) > streamRecvHashBytes*2 {
		hash = hash[:streamRecvHashBytes*2]
	}
	preview = truncateUTF8(data, streamRecvPreviewBytes)
	size = len(data)
	return hash, preview, size
}
