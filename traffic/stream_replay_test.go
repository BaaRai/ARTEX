package traffic

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gorilla/websocket"
)

// Onda 9 T2 — the WS replay engine: tamper vocabulary on the wire (payload /
// drop / duplicate ×N / repeat_all), collected responses with honest caps, and
// the double-spend proof the crypto-ws skill promises.

// recordWSSession trades msgs through the recorder against srv and returns the
// exchange id (the generic twin of recordSelectSession).
func recordWSSession(t *testing.T, tr *Traffic, proxyURL string, srv *httptest.Server, msgs []string) string {
	t.Helper()
	target := "wss://" + strings.TrimPrefix(localhostURL(srv.URL), "https://") + "/ws?room=replay"
	c, _, err := wsDialer(t, tr, proxyURL).Dial(target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, m := range msgs {
		if err := c.WriteMessage(websocket.TextMessage, []byte(m)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.ReadMessage(); err != nil {
			t.Fatalf("read after %d: %v", i, err)
		}
	}
	closeWS(c)
	var ex streamExchange
	waitFor(t, "websocket end", func() bool {
		exs := streamExchanges(t, tr, "websocket")
		if len(exs) != 1 || exs[0].reqLen == 0 {
			return false
		}
		ex = exs[0]
		return true
	})
	return ex.id
}

// seenServer answers every text message with its per-key arrival counter:
// {"key":"x","seen":N}.
func seenServer(t *testing.T) (*httptest.Server, func(string) int) {
	t.Helper()
	var mu sync.Mutex
	seen := map[string]int{}
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			mt, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			if mt != websocket.TextMessage {
				continue
			}
			mu.Lock()
			seen[string(msg)]++
			n := seen[string(msg)]
			mu.Unlock()
			if err := c.WriteMessage(mt, []byte(fmt.Sprintf(`{"key":%q,"seen":%d}`, string(msg), n))); err != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	count := func(key string) int {
		mu.Lock()
		defer mu.Unlock()
		return seen[key]
	}
	return srv, count
}

func TestStreamReplayDuplicateProvesDoubleSpend(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	srv, count := seenServer(t)
	id := recordWSSession(t, tr, proxyURL, srv, []string{"bet-1"})
	if got := count("bet-1"); got != 1 {
		t.Fatalf("baseline arrivals = %d, want 1", got)
	}
	res, err := tr.StreamReplay(context.Background(), StreamReplayRequest{
		ExchangeID: id,
		Edits:      []StreamReplayEdit{{Seq: 1, Action: "duplicate", Times: 2}},
	})
	if err != nil {
		t.Fatalf("StreamReplay: %v", err)
	}
	// The wire re-sent the same frame 3 times (original + 2 duplicates) on top
	// of the recorded arrival: the target counts 1 + 3 = 4.
	if got := count("bet-1"); got != 4 {
		t.Fatalf("arrivals after duplicate×2 = %d, want 4 (1 recorded + 3 replayed)", got)
	}
	if res.SentTotal != 3 || res.DuplicatedTotal != 2 {
		t.Fatalf("totals: sent=%d duplicated=%d, want 3/2 (%+v)", res.SentTotal, res.DuplicatedTotal, res)
	}
	dups := 0
	for _, s := range res.Sent {
		if s.Action == "duplicated" {
			dups++
		}
	}
	if dups != 2 {
		t.Fatalf("sent rows = %+v, want 2 duplicated entries", res.Sent)
	}
	if !res.Recorded || res.TargetURL == "" {
		t.Fatalf("result lost recording metadata: %+v", res)
	}
	if res.RecvTotal < 2 {
		t.Fatalf("received %d frames, want >=2 duplicate answers", res.RecvTotal)
	}
}

func TestStreamReplayPlainReplay(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	srv, count := seenServer(t)
	id := recordWSSession(t, tr, proxyURL, srv, []string{"keep", "again"})
	res, err := tr.StreamReplay(context.Background(), StreamReplayRequest{ExchangeID: id})
	if err != nil {
		t.Fatalf("StreamReplay: %v", err)
	}
	if count("keep") != 2 || count("again") != 2 {
		t.Fatalf("plain replay arrivals: keep=%d again=%d, want 2/2", count("keep"), count("again"))
	}
	if res.SentTotal != 2 || res.DroppedTotal != 0 {
		t.Fatalf("totals = %+v, want 2 sent, 0 dropped", res)
	}
	if res.RecvTotal != 2 {
		t.Fatalf("recv = %d, want 2 echoes", res.RecvTotal)
	}
}

func TestStreamReplayDropAndPayloadReplace(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	srv, count := seenServer(t)
	id := recordWSSession(t, tr, proxyURL, srv, []string{"keep", "old"})
	// c2s seqs are 1 ("keep") and 3 ("old"): drop the first, rewrite the second.
	res, err := tr.StreamReplay(context.Background(), StreamReplayRequest{
		ExchangeID: id,
		Edits: []StreamReplayEdit{
			{Seq: 1, Action: "drop"},
			{Seq: 3, Action: "payload", Payload: "new"},
		},
	})
	if err != nil {
		t.Fatalf("StreamReplay: %v", err)
	}
	if res.DroppedTotal != 1 {
		t.Fatalf("dropped = %d, want 1", res.DroppedTotal)
	}
	if count("old") != 1 || count("new") != 1 || count("keep") != 1 {
		t.Fatalf("wire truth broken: old=%d new=%d keep=%d, want 1/1/1", count("old"), count("new"), count("keep"))
	}
	if res.SentTotal != 1 {
		t.Fatalf("sent = %d, want 1 (only the replaced frame)", res.SentTotal)
	}
	foundNew := false
	for _, s := range res.Sent {
		if s.Action == "sent" && strings.Contains(s.Preview, "new") {
			foundNew = true
		}
	}
	if !foundNew {
		t.Fatalf("sent rows lost the replaced payload: %+v", res.Sent)
	}
}

func TestStreamReplayRepeatAll(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	srv, count := seenServer(t)
	id := recordWSSession(t, tr, proxyURL, srv, []string{"r1", "r2"})
	res, err := tr.StreamReplay(context.Background(), StreamReplayRequest{ExchangeID: id, RepeatAll: 2})
	if err != nil {
		t.Fatalf("StreamReplay: %v", err)
	}
	if count("r1") != 3 || count("r2") != 3 {
		t.Fatalf("repeat_all=2 arrivals: r1=%d r2=%d, want 3/3 (1 recorded + 2 replayed)", count("r1"), count("r2"))
	}
	if res.SentTotal != 4 {
		t.Fatalf("sent = %d, want 4", res.SentTotal)
	}
}

func TestStreamReplayCapsAndErrors(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	srv, _ := seenServer(t)
	id := recordWSSession(t, tr, proxyURL, srv, []string{"x"})
	manyEdits := make([]StreamReplayEdit, 0, 51)
	for i := 0; i < 51; i++ {
		manyEdits = append(manyEdits, StreamReplayEdit{Seq: 1, Action: "drop"})
	}
	if _, err := tr.StreamReplay(context.Background(), StreamReplayRequest{ExchangeID: id, Edits: manyEdits}); !errors.Is(err, ErrReplayInvalid) {
		t.Fatalf("51 edits err = %v, want ErrReplayInvalid", err)
	}
	if _, err := tr.StreamReplay(context.Background(), StreamReplayRequest{ExchangeID: id, Edits: []StreamReplayEdit{{Seq: 1, Action: "duplicate", Times: 6}}}); !errors.Is(err, ErrReplayInvalid) {
		t.Fatalf("times=6 err = %v, want ErrReplayInvalid", err)
	}
	if _, err := tr.StreamReplay(context.Background(), StreamReplayRequest{ExchangeID: id, RepeatAll: 11}); !errors.Is(err, ErrReplayInvalid) {
		t.Fatalf("repeat_all=11 err = %v, want ErrReplayInvalid", err)
	}
	if _, err := tr.StreamReplay(context.Background(), StreamReplayRequest{ExchangeID: "nope"}); !errors.Is(err, ErrReplayInvalid) {
		t.Fatalf("missing exchange err = %v, want ErrReplayInvalid", err)
	}
	if _, err := tr.StreamReplay(context.Background(), StreamReplayRequest{ExchangeID: id, Direction: "x2s"}); !errors.Is(err, ErrBadStreamDirection) {
		t.Fatalf("bad direction err = %v, want ErrBadStreamDirection", err)
	}
}

func TestStreamReplayCollectionCapsHonestTruncation(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	srv, _ := seenServer(t)
	msgs := make([]string, 205)
	for i := range msgs {
		msgs[i] = fmt.Sprintf("m-%d", i)
	}
	id := recordWSSession(t, tr, proxyURL, srv, msgs)
	res, err := tr.StreamReplay(context.Background(), StreamReplayRequest{ExchangeID: id})
	if err != nil {
		t.Fatalf("StreamReplay: %v", err)
	}
	if len(res.Received) != 200 || !res.Truncated || res.RecvTotal != 200 || res.SentTotal != 205 {
		t.Fatalf("caps: collected=%d truncated=%v recvTotal=%d sentTotal=%d, want 200/true/200/205",
			len(res.Received), res.Truncated, res.RecvTotal, res.SentTotal)
	}
}
