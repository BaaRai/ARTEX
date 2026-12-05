package traffic

import (
	"errors"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
)

// Onda 9 T1 — selection over the recorded frames: the vocabulary a replay
// consumes. Seq is GLOBAL across directions (c2s occupies 1,3,5… when every
// message is echoed), meta markers stay invisible to replay, ranges are
// inclusive on both ends, <=0 opens an end.

// recordSelectSession dials the echo server through the recorder and trades n
// text rounds, returning the recorder plus the exchange id.
func recordSelectSession(t *testing.T, n int) (*Traffic, string) {
	t.Helper()
	tr, _, proxyURL := startProxy(t)
	srv := echoWSServer(t)
	target := "wss://" + strings.TrimPrefix(localhostURL(srv.URL), "https://") + "/ws?room=sel"
	c, _, err := wsDialer(t, tr, proxyURL).Dial(target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if err := c.WriteMessage(websocket.TextMessage, []byte{byte('a' + i)}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.ReadMessage(); err != nil {
			t.Fatal(err)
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
	return tr, ex.id
}

func TestSelectStreamFramesAllC2SInOrder(t *testing.T) {
	tr, id := recordSelectSession(t, 3)
	frames, err := tr.SelectStreamFrames(id, "c2s", 0, 0)
	if err != nil {
		t.Fatalf("SelectStreamFrames: %v", err)
	}
	if len(frames) != 3 {
		t.Fatalf("frames = %d, want 3 c2s frames: %+v", len(frames), frames)
	}
	for i, f := range frames {
		if f.Direction != "c2s" || f.Type == "meta" {
			t.Fatalf("frame %d = %+v, want a c2s non-meta frame", i, f)
		}
		if f.Type != "text" || f.Payload != string(rune('a'+i)) {
			t.Fatalf("frame %d = %+v, want text %q", i, f, string(rune('a'+i)))
		}
	}
}

func TestSelectStreamFramesSeqRange(t *testing.T) {
	tr, id := recordSelectSession(t, 3)
	// c2s seqs are 1,3,5; the inclusive range [1,3] must yield frames a and b only.
	frames, err := tr.SelectStreamFrames(id, "c2s", 1, 3)
	if err != nil {
		t.Fatalf("SelectStreamFrames: %v", err)
	}
	if len(frames) != 2 || frames[0].Payload != "a" || frames[1].Payload != "b" {
		t.Fatalf("range [1,3] = %+v, want frames a,b", frames)
	}
	// An open lower bound with a closed upper still slices from the start.
	frames, err = tr.SelectStreamFrames(id, "c2s", 0, 3)
	if err != nil || len(frames) != 2 {
		t.Fatalf("range [_,3] = %+v err=%v, want frames a,b", frames, err)
	}
}

func TestSelectStreamFramesS2CSide(t *testing.T) {
	tr, id := recordSelectSession(t, 2)
	frames, err := tr.SelectStreamFrames(id, "s2c", 0, 0)
	if err != nil {
		t.Fatalf("SelectStreamFrames: %v", err)
	}
	if len(frames) != 2 {
		t.Fatalf("s2c frames = %d, want 2 echoes: %+v", len(frames), frames)
	}
	for i, f := range frames {
		if f.Direction != "s2c" || !strings.HasPrefix(f.Payload, "echo:") {
			t.Fatalf("s2c frame %d = %+v", i, f)
		}
	}
}

func TestSelectStreamFramesErrors(t *testing.T) {
	tr, id := recordSelectSession(t, 1)
	if _, err := tr.SelectStreamFrames(id, "x2s", 0, 0); !errors.Is(err, ErrBadStreamDirection) {
		t.Fatalf("bad direction err = %v, want ErrBadStreamDirection", err)
	}
	if _, err := tr.SelectStreamFrames("", "c2s", 0, 0); !errors.Is(err, ErrNoStreamFrames) {
		t.Fatalf("missing exchange err = %v, want ErrNoStreamFrames", err)
	}
	if _, err := tr.SelectStreamFrames(id, "c2s", 99, 0); !errors.Is(err, ErrNoStreamFrames) {
		t.Fatalf("empty range err = %v, want ErrNoStreamFrames", err)
	}
}
