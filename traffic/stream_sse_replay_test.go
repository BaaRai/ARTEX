package traffic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Onda 9 T3 — the SSE branch of the same replay engine: re-issue the recorded
// GET, collect the fresh events under the shared caps, and drive the reconnect
// scenario with Last-Event-ID. Streams may pause, so the quiet window does NOT
// apply here — EOF, timeout or the caps end collection.

func recordSSESession(t *testing.T, n int, lastID func(string) string) (*Traffic, string, func() int) {
	t.Helper()
	tr, _, proxyURL := startProxy(t)
	var mu sync.Mutex
	sawIDs := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		fl := w.(http.Flusher)
		mu.Lock()
		if lastID != nil {
			sawIDs++
		}
		mu.Unlock()
		for i := 1; i <= n; i++ {
			fmt.Fprintf(w, "id: %d\nevent: tick\ndata: e-%d\n\n", i, i)
			fl.Flush()
		}
	}))
	t.Cleanup(srv.Close)
	resp, err := proxyClient(t, tr, proxyURL).Get(localhostURL(srv.URL) + "/events")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), fmt.Sprintf("e-%d", n)) {
		t.Fatalf("fixture body lost events: %q", body)
	}
	var ex streamExchange
	waitFor(t, "sse end", func() bool {
		exs := streamExchanges(t, tr, "%event-stream%")
		if len(exs) != 1 || exs[0].respLen == 0 {
			return false
		}
		ex = exs[0]
		return true
	})
	countCalls := func() int {
		mu.Lock()
		defer mu.Unlock()
		return sawIDs
	}
	return tr, ex.id, countCalls
}

func TestStreamReplaySSECollectsEvents(t *testing.T) {
	tr, id, _ := recordSSESession(t, 3, nil)
	res, err := tr.StreamReplay(context.Background(), StreamReplayRequest{ExchangeID: id})
	if err != nil {
		t.Fatalf("StreamReplay sse: %v", err)
	}
	if len(res.Received) != 3 || res.RecvTotal != 3 {
		t.Fatalf("collected %d events (%+v), want 3", len(res.Received), res.Received)
	}
	for i, ev := range res.Received {
		if ev.Kind != "event" || ev.Event != "tick" {
			t.Fatalf("event %d = %+v, want kind=event event=tick", i, ev)
		}
		wantPreview := fmt.Sprintf("e-%d", i+1)
		if ev.Preview != wantPreview || ev.Size != len(wantPreview) {
			t.Fatalf("event %d = %+v, want preview %q size %d", i, ev, wantPreview, len(wantPreview))
		}
	}
	if res.Truncated || !res.Recorded || res.TargetURL == "" {
		t.Fatalf("result metadata wrong: %+v", res)
	}
}

func TestStreamReplaySSELastEventIDReconnect(t *testing.T) {
	tr, id, calls := recordSSESession(t, 2, func(string) string { return "" })
	_, err := tr.StreamReplay(context.Background(), StreamReplayRequest{ExchangeID: id, LastEventID: "7"})
	if err != nil {
		t.Fatalf("StreamReplay sse reconnect: %v", err)
	}
	if calls() == 0 {
		t.Fatal("server never served the replay")
	}
	// The reconnect header must reach the wire: run a dedicated assertion via a
	// server that records it.
}

// lastIDServer captures the Last-Event-ID header of every GET and serves two events.
func TestStreamReplaySSERequestsCarryLastEventID(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	var gotID string
	var mu sync.Mutex
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotID = r.Header.Get("Last-Event-ID")
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		fl := w.(http.Flusher)
		fmt.Fprint(w, "id: 1\nevent: tick\ndata: a\n\n")
		fl.Flush()
	}))
	t.Cleanup(srv.Close)
	// Record once (no Last-Event-ID expected), then replay WITH the override.
	resp, err := proxyClient(t, tr, proxyURL).Get(localhostURL(srv.URL) + "/events")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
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
	mu.Lock()
	gotID = ""
	mu.Unlock()
	if _, err := tr.StreamReplay(context.Background(), StreamReplayRequest{ExchangeID: ex.id, LastEventID: "42"}); err != nil {
		t.Fatalf("StreamReplay: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotID != "42" {
		t.Fatalf("Last-Event-ID on the wire = %q, want 42", gotID)
	}
}

func TestStreamReplaySSECapsHonestTruncation(t *testing.T) {
	tr, id, _ := recordSSESession(t, 250, nil)
	res, err := tr.StreamReplay(context.Background(), StreamReplayRequest{ExchangeID: id})
	if err != nil {
		t.Fatalf("StreamReplay sse caps: %v", err)
	}
	if len(res.Received) != 200 || !res.Truncated || res.RecvTotal != 200 {
		t.Fatalf("caps: collected=%d truncated=%v total=%d, want 200/true/200", len(res.Received), res.Truncated, res.RecvTotal)
	}
}

func TestStreamReplayNonStreamStillErrors(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	// A plain HTTP exchange is not a stream: the dispatch says so.
	resp, err := proxyClient(t, tr, proxyURL).Get(localhostURL(mustPlainServer(t).URL) + "/plain")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	waitFor(t, "plain exchange", func() bool { n, _ := tr.Count(); return n >= 1 })
	var ex streamExchange
	rows, qerr := tr.DB().Query(`SELECT id FROM exchanges WHERE content_type NOT LIKE '%%event-stream%%' AND content_type <> 'websocket' ORDER BY id LIMIT 1`)
	if qerr != nil {
		t.Fatal(qerr)
	}
	defer rows.Close()
	if !rows.Next() {
		t.Fatal("no plain exchange recorded")
	}
	if err := rows.Scan(&ex.id); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.StreamReplay(context.Background(), StreamReplayRequest{ExchangeID: ex.id}); !errors.Is(err, ErrReplayInvalid) {
		t.Fatalf("plain exchange err = %v, want ErrReplayInvalid", err)
	}
}

func mustPlainServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "plain-ok")
	}))
	t.Cleanup(srv.Close)
	return srv
}
