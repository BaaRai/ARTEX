package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// scriptedCompactionProvider records every compaction request (output cap and
// the members its prompt names) and answers through script. It never raises.
type scriptedCompactionProvider struct {
	llm.Provider
	mu     sync.Mutex
	caps   []int
	prompt [][]string // member markers per request, in marker order
	script func(caps int, members []string) (text, stop string)
}

func (p *scriptedCompactionProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	in := req.Messages[0].Text()
	var members []string
	for i := 0; i < 8; i++ {
		if m := fmt.Sprintf("marker-%d", i); strings.Contains(in, m) {
			members = append(members, m)
		}
	}
	p.mu.Lock()
	p.caps = append(p.caps, req.MaxTokens)
	p.prompt = append(p.prompt, members)
	p.mu.Unlock()
	text, stop := p.script(req.MaxTokens, members)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(text)}}, stop, llm.Usage{}, nil
}

// truncationBlock is a block of n intents joined to one parent fact-free chain;
// member i carries the summary "marker-i".
func truncationBlock(n int) (*coldGraph, block, map[int64]*db.Node) {
	var cg []cgNode
	var edges []cgEdge
	nodes := map[int64]*db.Node{}
	var members []int64
	for i := 0; i < n; i++ {
		id := int64(100 + i)
		members = append(members, id)
		cg = append(cg, cgNode{ID: id, Kind: db.KindIntent, State: "done"})
		if i > 0 {
			edges = append(edges, cgEdge{From: id - 1, Rel: db.RelSpawns, To: id})
		}
		payload, _ := json.Marshal(map[string]string{"summary": fmt.Sprintf("marker-%d", i)})
		nodes[id] = &db.Node{ID: id, Kind: db.KindIntent, State: "done", Payload: payload}
	}
	return newColdGraph(cg, edges), block{Members: members}, nodes
}

func ended(members []string) string { return "S[" + strings.Join(members, "+") + "]" }

// A summary cut off at max_tokens is retried with a doubled cap, bounded by the
// ceiling; the profile cap is the ceiling when it states one.
func TestCompactionTruncationRaisesCapThenSucceeds(t *testing.T) {
	g, b, nodes := truncationBlock(2)
	prov := &scriptedCompactionProvider{script: func(caps int, m []string) (string, string) {
		if caps < 3000 {
			return "cut off", "max_tokens"
		}
		return ended(m), "end_turn"
	}}
	c := NewCompactor(prov, "m")
	body, err := c.compress(context.Background(), g, b, nodes)
	if err != nil {
		t.Fatal(err)
	}
	if body != "S[marker-0+marker-1]" {
		t.Errorf("body = %q, want %q", body, "S[marker-0+marker-1]")
	}
	if fmt.Sprint(prov.caps) != "[1500 3000]" {
		t.Errorf("caps = %v, want [1500 3000]", prov.caps)
	}

	// Positive twin: a summary that fits is requested once, at the base cap.
	ok := &scriptedCompactionProvider{script: func(_ int, m []string) (string, string) { return ended(m), "end_turn" }}
	if _, err := NewCompactor(ok, "m").compress(context.Background(), g, b, nodes); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(ok.caps) != "[1500]" {
		t.Errorf("untruncated caps = %v, want [1500]", ok.caps)
	}

	// A profile cap is the ceiling: 2000 allows one raise, to 2000.
	capped := &scriptedCompactionProvider{script: func(caps int, m []string) (string, string) {
		if caps < 2000 {
			return "cut off", "max_tokens"
		}
		return ended(m), "end_turn"
	}}
	cc := NewCompactor(capped, "m")
	cc.SetMaxTokens(func() int { return 2000 })
	if _, err := cc.compress(context.Background(), g, b, nodes); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(capped.caps) != "[2000]" {
		t.Errorf("profile 2000: caps = %v, want [2000] (the profile cap is already above the base)", capped.caps)
	}
}

// A block still truncated at the ceiling is split, each half is summarised
// alone, and the two summaries are joined.
func TestCompactionTruncationSplitsBlockAtCeiling(t *testing.T) {
	g, b, nodes := truncationBlock(4)
	prov := &scriptedCompactionProvider{script: func(_ int, m []string) (string, string) {
		if len(m) > 2 {
			return "cut off", "max_tokens"
		}
		return ended(m), "end_turn"
	}}
	c := NewCompactor(prov, "m")
	body, err := c.compress(context.Background(), g, b, nodes)
	if err != nil {
		t.Fatal(err)
	}
	if want := "S[marker-0+marker-1]\n\nS[marker-2+marker-3]"; body != want {
		t.Errorf("body = %q, want %q", body, want)
	}
	if fmt.Sprint(prov.caps) != "[1500 3000 4096 1500 1500]" {
		t.Errorf("caps = %v, want [1500 3000 4096 1500 1500]", prov.caps)
	}
	if fmt.Sprint(prov.prompt) != "[[marker-0 marker-1 marker-2 marker-3] [marker-0 marker-1 marker-2 marker-3] [marker-0 marker-1 marker-2 marker-3] [marker-0 marker-1] [marker-2 marker-3]]" {
		t.Errorf("prompts = %v", prov.prompt)
	}

	// A profile cap at or below the base leaves no room to raise: split at once.
	low := &scriptedCompactionProvider{script: prov.script}
	lc := NewCompactor(low, "m")
	lc.SetMaxTokens(func() int { return 1000 })
	body, err = lc.compress(context.Background(), g, b, nodes)
	if err != nil {
		t.Fatal(err)
	}
	if body != "S[marker-0+marker-1]\n\nS[marker-2+marker-3]" || fmt.Sprint(low.caps) != "[1500 1500 1500]" {
		t.Errorf("profile 1000: body=%q caps=%v, want the two halves after one request at 1500", body, low.caps)
	}
}

// The same block is never requested again with a cap or input that already
// came back truncated: a later round starts above the cap that failed, and a
// block that cannot be summarised at all costs no request on the next round.
func TestCompactionTruncationNeverRepeatsAFailedRequest(t *testing.T) {
	g, b, nodes := truncationBlock(2)
	prov := &scriptedCompactionProvider{script: func(caps int, m []string) (string, string) {
		if caps < 3000 {
			return "cut off", "max_tokens"
		}
		return ended(m), "end_turn"
	}}
	c := NewCompactor(prov, "m")
	if _, err := c.compress(context.Background(), g, b, nodes); err != nil {
		t.Fatal(err)
	}
	if _, err := c.compress(context.Background(), g, b, nodes); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(prov.caps) != "[1500 3000 3000]" {
		t.Errorf("caps over two rounds = %v, want [1500 3000 3000] (round two starts above 1500)", prov.caps)
	}

	never := &scriptedCompactionProvider{script: func(int, []string) (string, string) { return "cut off", "max_tokens" }}
	nc := NewCompactor(never, "m")
	const wantErr = "compaction summary truncated (max_tokens)"
	_, err := nc.compress(context.Background(), g, b, nodes)
	if err == nil || err.Error() != wantErr {
		t.Fatalf("err = %v, want %q", err, wantErr)
	}
	// 3 caps for the block, then 3 for its first single-member half, which fails
	// the pass: the second half is not tried.
	if fmt.Sprint(never.caps) != "[1500 3000 4096 1500 3000 4096]" {
		t.Fatalf("round one caps = %v, want [1500 3000 4096 1500 3000 4096]", never.caps)
	}
	if _, err = nc.compress(context.Background(), g, b, nodes); err == nil || err.Error() != wantErr {
		t.Fatalf("round two err = %v, want %q", err, wantErr)
	}
	if len(never.caps) != 6 {
		t.Errorf("round two sent %d more requests, want 0", len(never.caps)-6)
	}
}

// A block whose member changed after every cap failed is a new request: it is
// retried from the first cap instead of waiting for a restart. The control
// leaves the content alone and costs no request.
func TestCompactionTruncationRetriesBlockWhoseMemberChanged(t *testing.T) {
	g, b, nodes := truncationBlock(2)
	prov := &scriptedCompactionProvider{script: func(int, []string) (string, string) { return "cut off", "max_tokens" }}
	c := NewCompactor(prov, "m")
	if _, err := c.compress(context.Background(), g, b, nodes); err == nil {
		t.Fatal("round one: want the truncation error")
	}
	if fmt.Sprint(prov.caps) != "[1500 3000 4096 1500 3000 4096]" {
		t.Fatalf("round one caps = %v, want [1500 3000 4096 1500 3000 4096]", prov.caps)
	}
	if _, err := c.compress(context.Background(), g, b, nodes); err == nil || len(prov.caps) != 6 {
		t.Fatalf("unchanged round two: err=%v caps=%v, want the error and no new request", err, prov.caps)
	}

	nodes[100].Payload, _ = json.Marshal(map[string]string{"summary": "marker-0 edited"})
	if _, err := c.compress(context.Background(), g, b, nodes); err == nil {
		t.Fatal("changed round three: want the truncation error")
	}
	if fmt.Sprint(prov.caps[6:]) != "[1500 3000 4096 1500 3000 4096]" {
		t.Errorf("changed round three caps = %v, want [1500 3000 4096 1500 3000 4096]", prov.caps[6:])
	}
}

// Retries are bounded: a block that is never summarised costs 3 requests per
// split level (1500, 3000, 4096) down its first half, whatever its size.
func TestCompactionTruncationIsBounded(t *testing.T) {
	g, b, nodes := truncationBlock(8)
	prov := &scriptedCompactionProvider{script: func(int, []string) (string, string) { return "cut off", "max_tokens" }}
	c := NewCompactor(prov, "m")
	if _, err := c.compress(context.Background(), g, b, nodes); err == nil || err.Error() != "compaction summary truncated (max_tokens)" {
		t.Fatalf("err = %v", err)
	}
	// blocks of 8, 4, 2 and 1 members: 4 levels, 3 requests each.
	if len(prov.caps) != 12 {
		t.Errorf("requests = %d, want 12", len(prov.caps))
	}
}
