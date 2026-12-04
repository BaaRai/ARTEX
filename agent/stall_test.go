package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestStallGuardRefusesAfterLimitAndResetsOnWriteBack(t *testing.T) {
	ctx := context.Background()
	h := StallHooks(nil, 3)
	call := func(name string, isErr bool) (bool, string) {
		block, msg, _ := h.PreToolUse(ctx, name, nil)
		if !block {
			h.PostToolUse(ctx, name, nil, nil, isErr)
		}
		return block, msg
	}
	for i := range 3 {
		if block, _ := call("Bash", false); block {
			t.Fatalf("call %d refused before the limit", i+1)
		}
	}
	block, msg := call("Bash", false)
	if !block || !strings.Contains(msg, "record_fact") {
		t.Fatalf("4th action call: block=%v msg=%q, want a refusal pointing at record_fact", block, msg)
	}
	if block, _ := call("http_request", false); !block {
		t.Fatal("other action tools must also be refused while stalled")
	}
	if block, _ := call("ask_operator", false); block {
		t.Fatal("ask_operator must never be refused")
	}
	if block, _ := call("record_fact", true); block {
		t.Fatal("write-back tools must never be refused")
	}
	if block, _ := call("Bash", false); !block {
		t.Fatal("a FAILED record_fact must not reset the count")
	}
	if block, _ := call("record_fact", false); block {
		t.Fatal("write-back refused")
	}
	if block, _ := call("Bash", false); block {
		t.Fatal("a successful write-back must reset the count")
	}
}

func TestStallGuardUnwrapsDeferredAndIgnoresReads(t *testing.T) {
	ctx := context.Background()
	h := StallHooks(nil, 2)
	run := func(name, input string) bool {
		block, _, _ := h.PreToolUse(ctx, name, []byte(input))
		if !block {
			h.PostToolUse(ctx, name, []byte(input), nil, false)
		}
		return block
	}
	run("Bash", "")
	run("Bash", "")
	if !run("ExecuteExtraTool", `{"tool_name":"port_scan","params":{}}`) {
		t.Fatal("a deferred action tool must be refused once stalled")
	}
	if run("node_detail", "") || run("TaskOutput", "") {
		t.Fatal("graph reads and job polling must stay available")
	}
	if run("ExecuteExtraTool", `{"tool_name":"record_coverage","params":{}}`) {
		t.Fatal("a deferred write-back must be allowed")
	}
	if run("Bash", "") {
		t.Fatal("a deferred write-back must reset the count")
	}
}

type blockingHooks struct{}

func (blockingHooks) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return true, "steer: change course", nil
}
func (blockingHooks) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (blockingHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}

func TestStallGuardLetsInnerHooksSpeakFirst(t *testing.T) {
	h := StallHooks(blockingHooks{}, 1)
	if _, msg, _ := h.PreToolUse(context.Background(), "Bash", nil); msg != "steer: change course" {
		t.Fatalf("msg=%q, want the inner hook's steering message", msg)
	}
}

func TestStallGuardLimitFromEnv(t *testing.T) {
	for _, tc := range []struct {
		env  string
		want int
	}{{"", DefaultWorkerStallLimit}, {"35", 35}, {"0", 0}, {"-2", DefaultWorkerStallLimit}, {"x", DefaultWorkerStallLimit}} {
		t.Setenv("ARTEX_WORKER_STALL_LIMIT", tc.env)
		if got := workerStallLimit(); got != tc.want {
			t.Fatalf("ARTEX_WORKER_STALL_LIMIT=%q: %d, want %d", tc.env, got, tc.want)
		}
	}
	if StallHooks(nil, 0) != nil {
		t.Fatal("limit 0 must leave the hooks untouched")
	}
}
