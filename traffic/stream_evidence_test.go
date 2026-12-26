package traffic

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// sseStream records the events on one event-stream exchange, through the hooks
// of the recorder, and returns its id.
func sseStream(t *testing.T, host string, events ...*mproxy.SSEEvent) (*Traffic, string) {
	t.Helper()
	tr, _ := openTraffic(t)
	return tr, addSSE(t, tr, host, events...)
}

func addSSE(t *testing.T, tr *Traffic, host string, events ...*mproxy.SSEEvent) string {
	t.Helper()
	u := &url.URL{Scheme: "https", Host: host, Path: "/events"}
	f := &mproxy.Flow{
		Request:  &mproxy.Request{Method: "POST", URL: u, Proto: "HTTP/1.1", Header: http.Header{}, Body: []byte(`{"ask":1}`)},
		Response: &mproxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream; charset=utf-8"}}},
		SSE:      &mproxy.SSEData{Events: events},
	}
	for _, e := range events {
		e.Raw, e.Time = "data: "+e.Data, time.Now()
	}
	s := tr.proxy.Addons[0].(*sink)
	s.SSEStart(f)
	s.SSEMessage(f)
	s.SSEEnd(f)
	var id string
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE host=? ORDER BY rowid DESC`, u.Hostname()).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func transcript(t *testing.T, tr *Traffic, id string) (c2s, s2c string, ok bool) {
	t.Helper()
	c, s, ok, err := tr.StreamTranscript(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return string(c), string(s), ok
}

func TestStreamTranscriptKeepsTheSidesApart(t *testing.T) {
	tr, s, f := unitStream(t, "sides.test")
	long := strings.Repeat("0123456789", 1024) // spilled, the row keeps a preview
	addWS(f, true, websocket.TextMessage, []byte("ask \xc3\xa9"))
	addWS(f, false, websocket.TextMessage, []byte("line one\nline two"))
	addWS(f, true, websocket.BinaryMessage, []byte(`{"a":1}`)) // text all the same
	addWS(f, false, websocket.TextMessage, []byte(long))
	addWS(f, false, websocket.TextMessage, []byte("nul\x00"))
	addWS(f, false, websocket.TextMessage, []byte("bad\xff"))
	addWS(f, false, websocket.BinaryMessage, bytes.Repeat([]byte{0xab}, 5000))
	s.WebSocketMessage(f)
	s.WebSocketEnd(f)
	c2s, s2c, ok := transcript(t, tr, onlyExchange(t, tr))
	if want := "#1\nask \xc3\xa9\n#3\n{\"a\":1}\n"; !ok || c2s != want {
		t.Errorf("sent side = %q (%v), want %q", c2s, ok, want)
	}
	want := "#2\nline one\nline two\n#4\n" + long + "\n#5\nhex:6e756c00\n#6\nhex:626164ff\n#7\nhex:" + strings.Repeat("ab", 5000) + "\n"
	if s2c != want {
		t.Errorf("received side = %d bytes %.80q, want %d", len(s2c), s2c, len(want))
	}
}

// The agent quotes what traffic_messages shows, so a binary message looks there as it
// does in the evidence.
func TestToolPreviewOfBinaryMessages(t *testing.T) {
	for payload, want := range map[string]string{
		`{"owner":"mallory"}`:                `{"owner":"mallory"}`,
		"x" + strings.Repeat("\u00e9", 1000): "x" + strings.Repeat("\u00e9", toolStreamPreview/2-1),
		"nul\x00":                            "hex:6e756c00",
		"bad\xff":                            "hex:626164ff",
	} {
		m := StreamMessage{Type: "binary", Payload: base64.StdEncoding.EncodeToString([]byte(payload)), Encoding: "base64"}
		if got := streamToolPreview(m); got != want {
			t.Errorf("%.20q: preview %.40q, want %.40q", payload, got, want)
		}
	}
}

func TestStreamTranscriptOfEvents(t *testing.T) {
	tr, id := sseStream(t, "events.test",
		&mproxy.SSEEvent{Event: "message", Data: "plain"},
		&mproxy.SSEEvent{Event: "account", Data: "named"},
		&mproxy.SSEEvent{Event: "a\x00b", Data: "odd name"})
	c2s, s2c, ok := transcript(t, tr, id)
	if want := "#1\nplain\n#2 account\nnamed\n#3 hex:610062\nodd name\n"; !ok || c2s != "" || s2c != want {
		t.Fatalf("transcript = %q / %q (%v), want %q", c2s, s2c, ok, want)
	}
}

func TestStreamTranscriptWithoutMessages(t *testing.T) {
	tr, _, _ := unitStream(t, "silent.test")
	if c2s, s2c, ok := transcript(t, tr, onlyExchange(t, tr)); ok || c2s != "" || s2c != "" {
		t.Fatalf("transcript of a silent stream = %q / %q (%v), want none", c2s, s2c, ok)
	}
}

// Past the limit a side keeps its newest messages, whole and in order, and the
// other side is not touched. The limit marker is no message.
func TestStreamTranscriptKeepsTheNewestMessages(t *testing.T) {
	tr, s, f := unitStream(t, "long.test")
	chunk := strings.Repeat("x", maxStreamPayload-1)
	addWS(f, true, websocket.TextMessage, []byte("the only question"))
	// It would fit, but it would hide that messages after it are missing.
	addWS(f, false, websocket.TextMessage, []byte("early"))
	for range 5 {
		addWS(f, false, websocket.TextMessage, []byte(chunk))
	}
	addWS(f, false, websocket.TextMessage, []byte("last"))
	s.WebSocketMessage(f)
	id := onlyExchange(t, tr)
	if _, err := tr.DB().Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload) VALUES(?,9,1,'meta',0,2,'{}')`, id); err != nil {
		t.Fatal(err)
	}
	c2s, s2c, _ := transcript(t, tr, id)
	want := "#5\n" + chunk + "\n#6\n" + chunk + "\n#7\n" + chunk + "\n#8\nlast\n"
	if s2c != want {
		t.Errorf("received side = %d bytes starting %.10q, want %d from message 5 on", len(s2c), s2c, len(want))
	}
	if c2s != "#1\nthe only question\n" {
		t.Errorf("sent side = %q", c2s)
	}
}

func TestStreamTranscriptUsesTheWholeLimit(t *testing.T) {
	tr, s, f := unitStream(t, "edge.test")
	// Four frames of exactly a quarter of the limit each: "#n\n", payload, "\n".
	for range 4 {
		addWS(f, false, websocket.TextMessage, bytes.Repeat([]byte("y"), maxStreamTranscript/4-4))
	}
	s.WebSocketMessage(f)
	if _, s2c, _ := transcript(t, tr, onlyExchange(t, tr)); len(s2c) != maxStreamTranscript || !strings.HasPrefix(s2c, "#1\n") {
		t.Fatalf("received side = %d bytes, want all four messages in %d", len(s2c), maxStreamTranscript)
	}
}

// One message is cut at maxStreamPayload, which can be the middle of a
// character. The half character must not turn the text into hex.
func TestStreamTranscriptOfACutMessageStaysText(t *testing.T) {
	for _, kind := range []int{websocket.TextMessage, websocket.BinaryMessage} {
		tr, s, f := unitStream(t, "cut.test")
		addWS(f, false, kind, []byte("a"+strings.Repeat("\xc3\xa9", maxStreamPayload/2)))
		s.WebSocketMessage(f)
		_, s2c, _ := transcript(t, tr, onlyExchange(t, tr))
		if want := "#1\na" + strings.Repeat("\xc3\xa9", maxStreamPayload/2-1) + "\n"; s2c != want {
			t.Fatalf("cut message of kind %d = %d bytes %.20q, want %d bytes of text", kind, len(s2c), s2c, len(want))
		}
	}
}

// The preview of a spilled message is never shown as the message.
func TestStreamTranscriptRefusesALostOrDamagedMessage(t *testing.T) {
	tr, s, f := unitStream(t, "lost.test")
	addWS(f, false, websocket.TextMessage, bytes.Repeat([]byte("z"), 10*1024))
	s.WebSocketMessage(f)
	id := onlyExchange(t, tr)
	blobs, err := filepath.Glob(filepath.Join(tr.dir, "_blobs", "sha256", "*", "*.bin"))
	if err != nil || len(blobs) != 1 {
		t.Fatalf("blobs = %v, %v, want one", blobs, err)
	}
	if err := os.WriteFile(blobs[0], []byte("zz"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := tr.StreamTranscript(context.Background(), id); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("damaged message = %v, want an error", err)
	}
	if err := os.Remove(blobs[0]); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := tr.StreamTranscript(context.Background(), id); err == nil {
		t.Fatal("a lost message was replaced by its preview")
	}
}

// The evidence store reads the transcript while ReadEvidence holds the writer
// lock.
func TestStreamTranscriptInsideReadEvidence(t *testing.T) {
	tr, id := directionStream(t, 2)
	done := make(chan error, 1)
	var got string
	go func() {
		done <- tr.ReadEvidence(context.Background(), []string{id}, func(e EvidenceExchange) error {
			_, s2c, _, err := tr.StreamTranscript(context.Background(), e.ID)
			got = string(s2c)
			return err
		})
	}()
	select {
	case err := <-done:
		if err != nil || got != "#2\na0\n#4\na1\n" {
			t.Fatalf("transcript = %q, %v", got, err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("StreamTranscript waits for the lock that ReadEvidence holds")
	}
}

func TestStreamTranscriptBinaryFits(t *testing.T) {
	// The largest message as hex, with its number, must fit, or a stream that
	// ends in one would have an empty side.
	if n := len("#10000\nhex:\n") + hex.EncodedLen(maxStreamPayload); n > maxStreamTranscript {
		t.Fatalf("one message can take %d bytes of %d", n, maxStreamTranscript)
	}
}
