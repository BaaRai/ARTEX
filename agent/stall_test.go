package agent

import (
	"context"
	"strings"
	"testing"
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
