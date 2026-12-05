package traffic

import (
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
