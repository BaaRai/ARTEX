package db

import (
	"context"
	"testing"
	"time"
)

// Onda 1.6: refusal corpus over llm_records. Rows mirror the live shapes seen
// on task 9 (plain stop_reason body, structured stop_details, category only in
// the raw SSE stream), plus the negative cases the SQL must survive.
func TestRecentRefusals(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	ctx := context.Background()
	marker := "artex_t7_refusal_" + time.Now().Format("20060102150405.000")
	bodyBasic := `{"stop_reason":"refusal","text":""}` // task 9 live shape; no category anywhere
	bodyDetails := `{"stop_reason":"content_filter","stop_details":{"category":"cyber"},"text":""}`
	rawSSE := `data: {"type":"message_delta","delta":{"stop_reason":"refusal","stop_details":{"category":"reasoning_extraction"}}}`
	bodyEndTurn := `{"stop_reason":"end_turn","text":""}`
	bodyMalformed := `<<<not json>>>` // no stop_reason marker: must be skipped BEFORE the jsonb cast

	_, err = d.ExecContext(ctx, `INSERT INTO llm_records (ts, model, profile_name, task_id, input_tokens, cache_write, status, response_body, raw_response) VALUES
	(now() - interval '3 hours','claude-opus-4-8','opus-main',$1,1000,250,'ok',$2,''),
	(now() - interval '2 hours','claude-sonnet-4-6','workhorse-s46',$1,2000,0,'ok',$3,''),
	(now() - interval '1 hour','claude-sonnet-4-6','workhorse-s46',$1,500,100,'ok',$4,$5),
	(now() - interval '3 hours','claude-opus-4-8','opus-main',$1,9,9,'ok',$6,''),
	(now() - interval '3 hours','x-model','x-profile',$1,1,1,'ok',$7,''),
	(now() - interval '48 hours','claude-opus-4-8','opus-main',$1,7,7,'ok',$8,'')`,
		marker, bodyBasic, bodyDetails, bodyBasic, rawSSE, bodyEndTurn, bodyMalformed, bodyBasic)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM llm_records WHERE task_id=$1`, marker) })

	since := time.Now().Add(-24 * time.Hour)
	got, err := d.RecentRefusals(ctx, since)
	if err != nil {
		t.Fatalf("RecentRefusals: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("selected %d rows, want 3 (basic refusal, content_filter, raw-SSE category; not end_turn/malformed/older-than-since): %+v", len(got), got)
	}
	// ORDER BY ts DESC: 1h (raw) < 2h (details) < 3h (basic)
	want := []struct {
		stop, cat, model string
		burned           int64
	}{
		{"refusal", "reasoning_extraction", "claude-sonnet-4-6", 600},  // category only in raw SSE
		{"content_filter", "cyber", "claude-sonnet-4-6", 2000},          // category in stop_details JSON
		{"refusal", "", "claude-opus-4-8", 1250},                        // live shape: no category resolvable
	}
	for i, w := range want {
		r := got[i]
		if r.TaskID != marker || r.StopReason != w.stop || r.Category != w.cat || r.Model != w.model || r.BurnedTokens != w.burned {
			t.Errorf("row %d = %+v; want task=%s stop=%s cat=%q model=%s burned=%d", i, r, marker, w.stop, w.cat, w.model, w.burned)
		}
	}
}
