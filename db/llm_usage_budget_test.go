package db

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/mkilijanek/artex/budget"
)

// TestTaskBudgetSeed pins the aggregates the budget ledger starts from: per (intent, profile) sums
// with the fresh input clamped per row, NULL intent and profile folded to 0 and "", the tool rows of
// the same task per intent, and nothing from another task.
func TestTaskBudgetSeed(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	taskNum := time.Now().UnixNano()%1_000_000_000 + 8_000_000_000
	task, other := strconv.FormatInt(taskNum, 10), strconv.FormatInt(taskNum+1, 10)
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id IN ($1,$2)`, task, other)
		_, _ = d.Exec(`DELETE FROM tool_usage WHERE task_id IN ($1,$2)`, taskNum, taskNum+1)
	}
	cleanup()
	defer cleanup()

	rows := []*LLMUsage{
		{TaskID: task, ProfileName: "pa", InputTokens: 1000, OutputTokens: 100, CacheRead: 400, CacheWrite: 100, LatencyMs: 10, Status: "ok"},
		// buckets reported separately: input < cache_read + cache_write, so the fresh input of this row is 0
		{TaskID: task, ProfileName: "pa", InputTokens: 50, OutputTokens: 5, CacheRead: 200, CacheWrite: 30, LatencyMs: 20, Status: "ok"},
		{TaskID: task, ProfileName: "pa", IntentID: 5, InputTokens: 300, OutputTokens: 30, LatencyMs: 5, Status: "ok"},
		{TaskID: task, ProfileName: "pb", IntentID: 5, InputTokens: 7, OutputTokens: 1, LatencyMs: 1, Status: "error"},
		{TaskID: task, InputTokens: 11, OutputTokens: 2, Status: "ok"}, // no profile, no latency
		{TaskID: other, ProfileName: "pa", InputTokens: 9999, OutputTokens: 9999, Status: "ok"},
	}
	for _, u := range rows {
		if err := d.InsertLLMUsage(u); err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range []*ToolUsage{
		{ToolKey: "zz_seed_tool", TaskID: taskNum},
		{ToolKey: "zz_seed_tool", TaskID: taskNum, IntentID: 5},
		{ToolKey: "zz_seed_tool", TaskID: taskNum, IntentID: 5},
		{ToolKey: "zz_seed_tool", TaskID: taskNum + 1, IntentID: 5},
	} {
		if err := d.InsertToolUsage(u); err != nil {
			t.Fatal(err)
		}
	}

	seed, err := d.TaskBudgetSeed(context.Background(), task)
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(seed.Rows, func(i, j int) bool {
		if seed.Rows[i].IntentID != seed.Rows[j].IntentID {
			return seed.Rows[i].IntentID < seed.Rows[j].IntentID
		}
		return seed.Rows[i].Profile < seed.Rows[j].Profile
	})
	ms := time.Millisecond
	want := []budget.SeedRow{
		{IntentID: 0, Profile: "", Calls: 1, Input: 11, Output: 2, FreshInput: 11},
		{IntentID: 0, Profile: "pa", Calls: 2, Input: 1050, Output: 105, CacheRead: 600, CacheWrite: 130, FreshInput: 500, Latency: 30 * ms},
		{IntentID: 5, Profile: "pa", Calls: 1, Input: 300, Output: 30, FreshInput: 300, Latency: 5 * ms},
		{IntentID: 5, Profile: "pb", Calls: 1, Input: 7, Output: 1, FreshInput: 7, Latency: 1 * ms},
	}
	if !reflect.DeepEqual(seed.Rows, want) {
		t.Fatalf("usage seed rows:\n got %+v\nwant %+v", seed.Rows, want)
	}
	if wantTools := map[int64]int64{0: 1, 5: 2}; !reflect.DeepEqual(seed.ToolCalls, wantTools) {
		t.Fatalf("tool seed = %v, want %v", seed.ToolCalls, wantTools)
	}

	empty, err := d.TaskBudgetSeed(context.Background(), strconv.FormatInt(taskNum+2, 10))
	if err != nil || len(empty.Rows) != 0 || len(empty.ToolCalls) != 0 {
		t.Fatalf("task without rows: %+v, %v", empty, err)
	}
	if _, err := d.TaskBudgetSeed(context.Background(), "not-a-number"); err == nil {
		t.Fatal("a task id that is not a number must be an error, not an empty seed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.TaskBudgetSeed(ctx, task); err == nil {
		t.Fatal("a cancelled context must be an error")
	}
}

// TestProfilePrices checks that the budget ledger reads the same per-profile prices the dashboard
// does: the first row of a name wins, a missing price is zero.
func TestProfilePrices(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	name := fmt.Sprintf("budget-prices-%d", time.Now().UnixNano())
	id, err := d.SaveProfile(&LLMProfile{Name: name, Format: "anthropic", Model: "fixture", PriceInputPerM: 2, PriceOutputPerM: 4, PriceCacheReadPerM: 0.2})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id)
	prices, err := d.ProfilePrices(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := prices[name], (budget.Prices{Input: 2, Output: 4, CacheRead: 0.2}); got != want {
		t.Fatalf("prices[%s] = %+v, want %+v", name, got, want)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.ProfilePrices(ctx); err == nil {
		t.Fatal("a cancelled context must be an error")
	}
}
