package agent

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/llmrec"
)

// Onda 3.2: the SECOND refusal (the one the ladder answers by replaying the
// first refusal's bytes and sticking to the env fallback) must announce
// itself two ways so upstream layers can persist it as TERMINAL:
//   - an HTTP sentinel header on the replayed response (HTTP-level consumers)
//   - the ctx-carried flag the llmrec recorder reads to stamp llm_records.status
const ladTerminalHeader = "X-Artex-Refusal-Terminal"

func TestLadderTerminalRefusalSetsSentinelAndFlag(t *testing.T) {
	rt := &scriptedRT{responses: []io.ReadCloser{scriptBody(ladRefusalPlain), scriptBody(ladRefusalCyber)}}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")
	ctx, flag := llmrec.WithRefusalTerminalFlag(context.Background())

	resp, err := fb.RoundTrip(ladderReq(t, ctx, ladS46Body))
	if err != nil || resp == nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	out, _ := io.ReadAll(resp.Body)
	if string(out) != ladRefusalPlain {
		t.Fatalf("terminal replay must return the first refusal bytes, got %q", out)
	}
	if got := resp.Header.Get(ladTerminalHeader); got != "1" {
		t.Fatalf("sentinel header = %q, want \"1\" on the terminal replay", got)
	}
	if !flag.Terminal() {
		t.Fatal("ctx flag not set on the second refusal")
	}
}

func TestLadderResolvedRefusalLeavesSentinelClear(t *testing.T) {
	rt := &scriptedRT{responses: []io.ReadCloser{scriptBody(ladRefusalPlain), scriptBody(ladAccept)}}
	fb := newRefusalFallbackTransport(rt, "claude-sonnet-4-6")
	ctx, flag := llmrec.WithRefusalTerminalFlag(context.Background())

	resp, err := fb.RoundTrip(ladderReq(t, ctx, ladS46Body))
	if err != nil || resp == nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	out, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(out), "end_turn") {
		t.Fatalf("resolved retry must return the accepting body, got %q", out)
	}
	if got := resp.Header.Get(ladTerminalHeader); got != "" {
		t.Fatalf("sentinel header = %q on a RESOLVED refusal, want empty", got)
	}
	if flag.Terminal() {
		t.Fatal("ctx flag set on a resolved refusal, want clean")
	}
}
