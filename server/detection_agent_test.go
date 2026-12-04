package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// agentScript is a scripted model for the detector: step n returns tool calls (or, when calls is empty, a final text).
type agentScript struct {
	mu    sync.Mutex
	tools [][]string
	n     atomic.Int32
	steps func(n int) []llm.ContentBlock
}

func (a *agentScript) provider() retestProvider {
	return retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		names := []string{}
		for _, t := range req.Tools {
			names = append(names, t.Name)
		}
		sort.Strings(names)
		a.mu.Lock()
		a.tools = append(a.tools, names)
		a.mu.Unlock()
		n := int(a.n.Add(1))
		blocks := a.steps(n)
		if len(blocks) == 0 {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: blocks}, "tool_use", llm.Usage{}, nil
	}}
}

func toolUse(id, name, input string) llm.ContentBlock {
	return llm.ContentBlock{Type: llm.BlockToolUse, ID: id, Name: name, Input: json.RawMessage(input)}
}

// startAgentRun starts an agent-path run through the API and returns its run id and conversation id.
func startAgentRun(t *testing.T, h *detHarness, body string) (int64, int64) {
	t.Helper()
	w := h.a.post(fmt.Sprintf("/api/exploration/findings/%d/detections", h.a.finding), body)
	if w.Code != http.StatusAccepted {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	var run db.FindingDetection
	if err := json.Unmarshal(w.Body.Bytes(), &run); err != nil {
		t.Fatal(err)
	}
	if run.ConversationID == nil {
		t.Fatal("agent run without a conversation")
	}
	return run.ID, *run.ConversationID
}

func agentHarness(t *testing.T, script *agentScript) *detHarness {
	t.Helper()
	h := newDetHarness(t, nil)
	h.a.s.chatAgent = agent.NewChatAgent(script.provider(), "test", h.a.s.m.dir, nil, 10000)
	h.a.s.chatAgent.SetNonStreaming(func() bool { return true })
	t.Cleanup(func() {
		_, _ = h.a.s.m.pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_detections WHERE finding_id=$1 AND conversation_id IS NOT NULL)`, h.a.finding)
		_, _ = h.a.s.m.pg.Exec(`DELETE FROM finding_detections WHERE finding_id=$1`, h.a.finding)
	})
	return h
}

func waitStatus(t *testing.T, h *detHarness, id int64, want ...string) *db.FindingDetection {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		r, err := h.a.s.m.pg.GetFindingDetection(context.Background(), id)
		if err == nil && r != nil && slices.Contains(want, r.Status) {
			return r
		}
		time.Sleep(20 * time.Millisecond)
	}
	r, _ := h.a.s.m.pg.GetFindingDetection(context.Background(), id)
	t.Fatalf("run %d did not reach %v: %+v", id, want, r)
	return nil
}

const agentSigma = "title: outbound shell\\nlogsource:\\n  category: firewall\\ndetection:\\n  s:\\n    dst_port: 4444\\n  condition: s\\n"

func TestDetectorAgentFullRunAndExactToolList(t *testing.T) {
	script := &agentScript{}
	script.steps = func(n int) []llm.ContentBlock {
		switch n {
		case 1:
			return []llm.ContentBlock{toolUse("1", "get_finding_detection_context", `{}`)}
		case 2:
			return []llm.ContentBlock{toolUse("2", "record_detection_rule",
				`{"stage":"attempt","data_source":"network","technology":"","title":"t","rule_body":"`+agentSigma+`","covers":"c","does_not_cover":"d","attack_techniques":["T1190"],"finding_id":999999,"run_id":1}`)}
		case 3:
			return []llm.ContentBlock{toolUse("3", "record_detection_result", `{"summary":"one rule, unvalidated: no workspace"}`)}
		}
		return nil
	}
	h := agentHarness(t, script)
	id, conv := startAgentRun(t, h, `{"path":"agent","notes":"n"}`)
	run := waitStatus(t, h, id, "completed", "failed", "stopped")
	if run.Status != "completed" || run.Outcome == "" {
		t.Fatalf("run: %+v", run)
	}
	rules := h.rules(id)
	if len(rules) != 1 || rules[0].FindingID != h.a.finding || rules[0].Validation != "unvalidated" {
		t.Fatalf("rules: %+v", rules)
	}
	want := append([]string(nil), detectorToolNames...)
	sort.Strings(want)
	script.mu.Lock()
	defer script.mu.Unlock()
	for i, got := range script.tools {
		if !slices.Equal(got, want) {
			t.Errorf("request %d: the model was given %v", i, got)
		}
	}
	if conv == 0 {
		t.Error("no conversation")
	}
}

func TestDetectorAgentNoResultFails(t *testing.T) {
	script := &agentScript{steps: func(int) []llm.ContentBlock { return nil }}
	h := agentHarness(t, script)
	id, _ := startAgentRun(t, h, `{"path":"agent"}`)
	run := waitStatus(t, h, id, "completed", "failed", "stopped")
	if run.Status != "failed" || run.EndCode != "no_result" || run.Outcome != "" {
		t.Fatalf("run: %+v", run)
	}
}

func TestDetectorAgentToolsAreScopedToTheConversation(t *testing.T) {
	script := &agentScript{steps: func(int) []llm.ContentBlock { return nil }}
	h := agentHarness(t, script)
	s := h.a.s
	// no conversation, an unrelated conversation: every tool refuses.
	for _, tool := range s.detectorTools() {
		for _, ctx := range []context.Context{context.Background(), intercept.WithConvID(context.Background(), 987654321)} {
			res, err := tool.Call(ctx, json.RawMessage(`{"summary":"x","rule_body":"x","data_source":"network","technology":"","binding_id":1}`), nil)
			if err != nil || !res.IsError {
				t.Errorf("%s accepted a call outside a detection run: %v %v", tool.Name(), res, err)
			}
		}
	}
	// no schema carries a finding, run, task or workspace argument.
	for _, tool := range s.detectorTools() {
		raw, _ := json.Marshal(tool.InputSchema())
		for _, bad := range []string{"finding_id", "run_id", "task_id", "workspace", "window", "query\""} {
			if strings.Contains(string(raw), bad) {
				t.Errorf("%s schema names %s", tool.Name(), bad)
			}
		}
	}
	// a sealed run takes no write.
	id, conv := startAgentRun(t, h, `{"path":"agent"}`)
	waitStatus(t, h, id, "failed", "completed")
	ctx := intercept.WithConvID(context.Background(), conv)
	for _, tool := range s.detectorTools() {
		switch tool.Name() {
		case "record_detection_rule", "record_detection_result", "run_detection_query":
			res, err := tool.Call(ctx, json.RawMessage(`{"summary":"x","rule_body":"x","stage":"attempt","data_source":"network","technology":""}`), nil)
			if err != nil || !res.IsError {
				t.Errorf("%s wrote to a sealed run", tool.Name())
			}
		}
	}
}

func TestDetectorAgentStartRefusals(t *testing.T) {
	script := &agentScript{steps: func(int) []llm.ContentBlock { return nil }}
	h := agentHarness(t, script)
	s := h.a.s
	if w := h.a.post(fmt.Sprintf("/api/exploration/findings/%d/detections", h.a.finding), `{"path":"bogus"}`); w.Code != 400 {
		t.Fatalf("bad path: %d", w.Code)
	}
	// a conversation cannot be created for the detector by any other route.
	if _, err := s.m.pg.CreateConversation(db.FindingDetectionAgentKey, "x", nil); err == nil {
		t.Fatal("CreateConversation accepted the detector key")
	}
	w := h.a.post("/api/conversations", `{"agent_key":"detector"}`)
	if w.Code < 400 {
		t.Fatalf("conversation route accepted the detector: %d", w.Code)
	}
	// a skill bound to the detector refuses the start with a 409 that names it.
	a, _ := s.m.pg.GetAgentByKey(db.FindingDetectionAgentKey)
	if a == nil {
		t.Fatal("detector agent not seeded")
	}
	if names, err := s.detectorForeignBindings(a); err != nil || len(names) != 0 {
		t.Fatalf("fresh detector has bindings: %v %v", names, err)
	}
}

func TestDetectorAgentRegisteredWithoutTheSwitch(t *testing.T) {
	h := newDetHarness(t, nil)
	h.a.s.det.enabled = false
	if !agent.HasRestrictedToolProfile(db.FindingDetectionAgentKey) {
		t.Fatal("the profile must be registered whether or not detection is on")
	}
	if w := h.a.post(fmt.Sprintf("/api/exploration/findings/%d/detections", h.a.finding), `{"path":"agent"}`); w.Code != 409 {
		t.Fatalf("switched off: %d %s", w.Code, w.Body)
	}
}
