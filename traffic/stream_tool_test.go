package traffic

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// Onda-9 T4: the render face is pure — totals always travel, per-frame rows
// cap with an honest "+N more" marker, flags surface verbatim.

func TestRenderStreamReplayResultCapsAndFlags(t *testing.T) {
	res := StreamReplayResult{
		TargetURL: "wss://x/ws", SentTotal: 60, DroppedTotal: 1, DuplicatedTotal: 2,
		RecvTotal: 60, Truncated: true, Recorded: true, DurationMS: 42,
	}
	for i := 0; i < 60; i++ {
		res.Sent = append(res.Sent, StreamSentFrame{Seq: int64(i + 1), Kind: "text", Action: "sent", PayloadHash: "h", Preview: "p", Size: 1})
		res.Received = append(res.Received, StreamReceivedFrame{Seq: int64(i + 1), Kind: "text", Event: "e", EventID: "i", PayloadHash: "h", Preview: "p", Size: 1})
	}
	out := renderStreamReplayResult(res, streamReplayRenderRows)

	wantHeader := "sent=60 dropped=1 duplicated=2 recv=60 truncated=true recorded=true duration_ms=42"
	if !strings.Contains(out, wantHeader) {
		t.Fatalf("header missing in %q", out)
	}
	if n := strings.Count(out, "sent seq="); n != streamReplayRenderRows {
		t.Fatalf("sent rows = %d, want the %d cap", n, streamReplayRenderRows)
	}
	if n := strings.Count(out, "recv seq="); n != streamReplayRenderRows {
		t.Fatalf("received rows = %d, want the %d cap", n, streamReplayRenderRows)
	}
	if !strings.Contains(out, "... +10 more sent rows") || !strings.Contains(out, "... +10 more received rows") {
		t.Fatalf("honest '+N more' markers missing in %q", out)
	}
}

func TestToolsIncludeStreamReplay(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	found := false
	for _, tool := range tr.Tools() {
		if tool.Name() == "traffic_stream_replay" {
			found = true
		}
	}
	if !found {
		t.Fatal("Tools() must register traffic_stream_replay")
	}
}

// ---- reviewer fix-pass pins ----

func jsonTagNames(v any) map[string]bool {
	out := map[string]bool{}
	rt := reflect.TypeOf(v)
	for i := 0; i < rt.NumField(); i++ {
		tag := strings.Split(rt.Field(i).Tag.Get("json"), ",")[0]
		if tag != "" && tag != "-" {
			out[tag] = true
		}
	}
	return out
}

func propKeys(m map[string]any) map[string]bool {
	out := map[string]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}

// TestStreamReplayToolSchemaMatchesEngineTags: renaming a json tag without the
// schema (or vice-versa) desyncs the agent face silently — pin them together.
func TestStreamReplayToolSchemaMatchesEngineTags(t *testing.T) {
	schema := streamReplayToolSchema()
	props, _ := schema["properties"].(map[string]any)
	if props == nil {
		t.Fatal("schema properties missing")
	}
	want, got := jsonTagNames(StreamReplayRequest{}), propKeys(props)
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("request surface desynced: tags=%v schema=%v", want, got)
	}
	edits, _ := props["edits"].(map[string]any)
	items, _ := edits["items"].(map[string]any)
	itemProps, _ := items["properties"].(map[string]any)
	if w, g := jsonTagNames(StreamReplayEdit{}), propKeys(itemProps); !reflect.DeepEqual(w, g) {
		t.Fatalf("edit surface desynced: tags=%v schema=%v", w, g)
	}
	req, _ := schema["required"].([]any)
	if len(req) != 1 || req[0] != "id" {
		t.Fatalf("required = %v, want [id]", req)
	}
	itemReq, _ := items["required"].([]any)
	if len(itemReq) != 2 || itemReq[0] != "seq" || itemReq[1] != "action" {
		t.Fatalf("edit required = %v, want [seq action]", itemReq)
	}
	enumOf := func(m map[string]any) map[string]bool {
		a, _ := m["enum"].([]any)
		out := map[string]bool{}
		for _, v := range a {
			out[v.(string)] = true
		}
		return out
	}
	if e := enumOf(props["direction"].(map[string]any)); !e["c2s"] || !e["s2c"] {
		t.Fatalf("direction enum = %v", e)
	}
	if e := enumOf(itemProps["action"].(map[string]any)); !e["payload"] || !e["drop"] || !e["duplicate"] {
		t.Fatalf("action enum = %v", e)
	}
}

func TestParseRecordedHeadersSkipsAnyRequestLineKeepsDuplicates(t *testing.T) {
	raw := "CONNECT ws.example.com:443 HTTP/1.1\r\n" +
		"Cookie: a=1\r\nCookie: b=2\r\nHost: x\r\nContent-Length: 5\r\nOrigin: https://o.test\r\n"
	got := parseRecordedHeaders(raw)
	want := []recordedHeader{{"Cookie", "a=1"}, {"Cookie", "b=2"}, {"Origin", "https://o.test"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsed %#v, want %#v", got, want)
	}
}

func TestStreamReplaySSERejectsWSOnlyParams(t *testing.T) {
	tr, id, _ := recordSSESession(t, 1, nil)
	_, err := tr.StreamReplay(context.Background(), StreamReplayRequest{
		ExchangeID: id,
		Edits:      []StreamReplayEdit{{Seq: 1, Action: "payload", Payload: "x"}},
	})
	if err == nil || !strings.Contains(err.Error(), "WebSocket-only") {
		t.Fatalf("sse+edits err = %v, want the WebSocket-only refusal", err)
	}
	_, err = tr.StreamReplay(context.Background(), StreamReplayRequest{ExchangeID: id, FromSeq: 1})
	if err == nil || !errors.Is(err, ErrReplayInvalid) {
		t.Fatalf("sse+from_seq err = %v, want ErrReplayInvalid", err)
	}
}

func TestStreamReplayDirectionNormalizedAndOrphanEditsDeterministic(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	srv := echoWSServer(t)
	id := recordWSSession(t, tr, proxyURL, srv, []string{"ping"})

	res, err := tr.StreamReplay(context.Background(), StreamReplayRequest{ExchangeID: id, Direction: "  C2S "})
	if err != nil {
		t.Fatalf("normalized direction rejected: %v", err)
	}
	if res.SentTotal < 1 {
		t.Fatalf("normalized direction sent nothing: %+v", res)
	}

	_, err = tr.StreamReplay(context.Background(), StreamReplayRequest{ExchangeID: id,
		Edits: []StreamReplayEdit{{Seq: 98, Action: "drop"}, {Seq: 99, Action: "drop"}}})
	if err == nil || !strings.Contains(err.Error(), "edit seq(s)=98,99") {
		t.Fatalf("orphan message not deterministic/input-ordered: %v", err)
	}
}

func TestStreamReplaySSEByteCapCutStaysHonest(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	// Two 2/3-cap events: the first records, the second blows the byte cap —
	// the cut must leave an honest partial (recv=1 + Truncated), not zero.
	half := strings.Repeat("x", streamRecvByteCap*2/3)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		for _, chunk := range []string{half, half} {
			w.Write([]byte("event: tick\ndata: " + chunk + "\n\n"))
		}
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}))
	t.Cleanup(srv.Close)
	resp, err := proxyClient(t, tr, proxyURL).Get(localhostURL(srv.URL) + "/events")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(resp.Body); err != nil { // drain: the recorder must see the whole stream
		t.Fatal(err)
	}
	resp.Body.Close()
	var ex streamExchange
	waitFor(t, "sse end", func() bool {
		exs := streamExchanges(t, tr, "%event-stream%")
		if len(exs) != 1 || exs[0].respLen == 0 {
			return false
		}
		ex = exs[0]
		return true
	})
	res, err := tr.StreamReplay(context.Background(), StreamReplayRequest{ExchangeID: ex.id})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Received) != 1 || !res.Truncated {
		t.Fatalf("oversized cut: recv=%d truncated=%v, want 1 recorded + honest flag", len(res.Received), res.Truncated)
	}
}
