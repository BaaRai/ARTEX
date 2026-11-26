package replaytest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/agent"
)

// What a context window does to a run. At a small window the host asks the model for a
// summary of the earlier turns once the reported size makes the next turn overflow, and
// the request after the summary is smaller than the one before. At a large window it
// never asks. The size the model reports comes from the fixture (a provider report is
// the thing the host acts on), so the same script runs at both windows.

const windowTurns = 12

// windowRun is one run of the scenario's worker at a configured window.
type windowRun struct {
	window      int // tokens, as the compaction sees it
	reqs        []request
	agentReqs   []request
	summaryReqs []request
	out         outcome
}

func runWindow(t *testing.T, windowK int) *windowRun {
	t.Helper()
	r := newRig(t)
	g := r.newGraph("window goal", markerAlpha+" probe")
	if err := os.WriteFile(filepath.Join(r.dir, "context-source.txt"), []byte(strings.Repeat("line of the local source 0123456789\n", 400)), 0o600); err != nil {
		t.Fatal(err)
	}
	w := startWire(t, trackedFixture(t, "context-window"), r.placeholders())
	cfg := providerConfig(ollamaStream, w, noRetry)
	cfg.ContextWindowK = windowK
	// The rig's worker is limited to six turns; this run needs more.
	wk := agent.NewWorker(r.recorder(cfg), cfg.Model, r.dir, nil, cfg.CompactionWindow(), windowTurns)
	wk.SetNonStreaming(func() bool { return !cfg.Stream })
	run := &windowRun{window: cfg.CompactionWindow()}
	run.out = r.runWorker(wk, g)
	run.reqs = w.requests(t)
	for _, rq := range run.reqs {
		if rq.Lane == "summary" {
			run.summaryReqs = append(run.summaryReqs, rq)
		} else {
			run.agentReqs = append(run.agentReqs, rq)
		}
	}
	return run
}

func TestScenarioContextWindowSmallAsksForASummaryAndLargeDoesNot(t *testing.T) {
	// 8K is below the smallest window the configuration allows (32K): the smallest one
	// stands for a small window.
	small := runWindow(t, 8)
	large := runWindow(t, 1000)
	if small.window != 32000 || large.window != 1000000 {
		t.Fatalf("windows %d and %d tokens, want 32000 and 1000000", small.window, large.window)
	}
	for name, run := range map[string]*windowRun{"small": small, "large": large} {
		if run.out.err != nil || run.out.reason != "completed" {
			t.Fatalf("%s window: reason %q, error %v", name, run.out.reason, run.out.err)
		}
		if len(run.agentReqs) != 7 {
			t.Fatalf("%s window: %d agent requests, want 7 (six reads and the end)", name, len(run.agentReqs))
		}
	}

	// Large: no summary request, and the request grows with every turn.
	if n := len(large.summaryReqs); n != 0 {
		t.Errorf("a window of %d tokens asked for %d summaries", large.window, n)
	}
	for i := 1; i < len(large.agentReqs); i++ {
		if large.agentReqs[i].BodyBytes <= large.agentReqs[i-1].BodyBytes {
			t.Errorf("large window: request %d is %d bytes, not more than request %d (%d)", i, large.agentReqs[i].BodyBytes, i-1, large.agentReqs[i-1].BodyBytes)
		}
	}

	// Small: one summary request, without tools, that carries the earlier turns; the
	// request after it is smaller than the one before; no request is above the window's
	// estimate (four bytes to a token, the estimate of the harness).
	if len(small.summaryReqs) != 1 {
		t.Fatalf("a window of %d tokens asked for %d summaries, want 1", small.window, len(small.summaryReqs))
	}
	sum := small.summaryReqs[0]
	if sum.Tools != 0 || sum.Sections.Messages < 5000 {
		t.Errorf("the summary request has %d tools and %d bytes of messages: it must carry the earlier turns and no tools", sum.Tools, sum.Sections.Messages)
	}
	// Up to the summary the two runs sent the same requests (the ids differ by a few
	// bytes at most); from the request after it on, every request of the small window is
	// smaller than the one of the large window at the same turn, by the earlier turns the
	// summary replaced.
	first := -1
	for i, rq := range small.agentReqs {
		if rq.Seq > sum.Seq {
			first = i
			break
		}
	}
	if first < 1 {
		t.Fatalf("no agent request follows the summary: %v", sizes(small.agentReqs))
	}
	for i := range small.agentReqs {
		s, l := small.agentReqs[i].BodyBytes, large.agentReqs[i].BodyBytes
		switch {
		case i < first && (s-l > 16 || l-s > 16):
			t.Errorf("request %d, before the summary: %d bytes at the small window and %d at the large one", i, s, l)
		case i >= first && l-s < 3000:
			t.Errorf("request %d, after the summary: %d bytes at the small window and %d at the large one, less than 3000 bytes smaller", i, s, l)
		}
	}
	for _, rq := range small.reqs {
		if est := (rq.BodyBytes + 3) / 4; est > small.window {
			t.Errorf("request %d (lane %s) is about %d tokens, above the window of %d", rq.Seq, rq.Lane, est, small.window)
		}
	}
	// The window changes how much the model is sent: the largest request is smaller
	// at the small window than at the large one.
	if ms, ml := maxBytes(small.agentReqs), maxBytes(large.agentReqs); ms >= ml {
		t.Errorf("the largest request is %d bytes at the small window and %d at the large one", ms, ml)
	}
	t.Logf("small window: agent requests %v, summary request %d bytes; large window: %v", sizes(small.agentReqs), sum.BodyBytes, sizes(large.agentReqs))
}

func sizes(reqs []request) []int {
	out := make([]int, len(reqs))
	for i, rq := range reqs {
		out[i] = rq.BodyBytes
	}
	return out
}

func maxBytes(reqs []request) int {
	m := 0
	for _, rq := range reqs {
		m = max(m, rq.BodyBytes)
	}
	return m
}
