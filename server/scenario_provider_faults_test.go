package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/Norma/transcript"
	"github.com/mkilijanek/artex/db"
)

// scnCallRuntime makes one logical call through the task router the way an agent does, on the
// session of an intent, and returns the text the caller received (the partial text when the call
// failed after output) and the error.
func scnCallRuntime(ctx context.Context, rt *taskLLMRuntime, session, marker string, stream bool) (string, error) {
	ctx = transcript.WithSessionID(ctx, session)
	req := llm.CompletionRequest{
		System:   []string{"You answer for a scenario endpoint."},
		Messages: []llm.Message{{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.TextBlock(marker + " answer with one short sentence.")}}},
	}
	if !stream {
		msg, _, _, err := rt.Complete(ctx, req)
		return msg.Text(), err
	}
	var b strings.Builder
	for ev, err := range rt.Stream(ctx, req) {
		if err != nil {
			return b.String(), err
		}
		if ev.Type == llm.SETextDelta {
			b.WriteString(ev.Text)
		}
	}
	return b.String(), nil
}

// scnFaultWant is what one fault must come to on the wire, in the usage ledger and at the caller.
type scnFaultWant struct {
	requests int      // wire requests of the call's session
	statuses []string // status of each usage row, in attempt order (so one row per attempt)
	err      bool     // the call fails
	text     string   // the text the caller received contains this
}

// ---- scenario: provider faults through the task router

// A logical call has three layers that can turn it into several wire requests. This scenario
// covers the two that sit in the server: the retry on the same provider and the failover to the
// next profile of the task's chain, both in taskLLMRuntime (task_llm.go). The retries inside the
// SDK provider are switched off in the profiles (negative connect and empty attempts), so every
// wire request is one attempt of the router and the ledger must hold exactly one row for it,
// numbered by llmrec.WithAttempt.
func TestScnProviderFaults(t *testing.T) {
	scnLeakCheck(t)
	wireA := scnStartWire(t, "provider-faults")
	wireB := scnStartWire(t, "provider-faults")
	m := scnNewManager(t)
	s := scnNewServer(t, m)
	noSDKRetry := func(p *db.LLMProfile) {
		p.Retry = db.RetryOverride{
			Connect: db.RetryRule{Attempts: -1, IntervalMS: 1}, Empty: db.RetryRule{Attempts: -1, IntervalMS: 1},
			Stream: db.RetryRule{IntervalMS: 1}, // the router's own retry: its default two retries, 1 ms apart
		}
	}
	primary := scnProfile(t, m, "primary", wireA.url(), noSDKRetry)
	backup := scnProfile(t, m, "backup", wireB.url(), func(p *db.LLMProfile) {
		noSDKRetry(p)
		p.SessionHeaderKey = "" // the backup endpoint is told no session, so it reaches the lane for no session
		p.Model = scnModel + "-backup"
	})

	// Each case runs through Stream and through Complete. A session id names the call: exp<N>-worker-i<k>.
	next := int64(100)
	cases := []struct {
		name, marker string
		timeout      time.Duration
		stream       scnFaultWant
		complete     scnFaultWant
	}{
		{
			name: "unavailable", marker: "SCN-FAULT-UNAVAILABLE",
			stream:   scnFaultWant{requests: 2, statuses: []string{"error", "ok"}, text: "recovered after the 503"},
			complete: scnFaultWant{requests: 2, statuses: []string{"error", "ok"}, text: "recovered after the 503"},
		},
		{
			name: "rate-limit", marker: "SCN-FAULT-RATELIMIT",
			stream:   scnFaultWant{requests: 2, statuses: []string{"error", "ok"}, text: "recovered after the 429"},
			complete: scnFaultWant{requests: 2, statuses: []string{"error", "ok"}, text: "recovered after the 429"},
		},
		{
			// Cut before any output: nothing reached the caller, so the router replays the call.
			name: "cut-early", marker: "SCN-FAULT-CUTEARLY",
			stream:   scnFaultWant{requests: 2, statuses: []string{"error", "ok"}, text: "recovered after an early cut"},
			complete: scnFaultWant{requests: 2, statuses: []string{"error", "ok"}, text: "recovered after an early cut"},
		},
		{
			// Cut after output: a stream that has delivered text is never replayed, because the
			// caller would see the answer twice or run a tool twice. A non-streaming call delivers
			// nothing until it is complete, so it is replayed.
			name: "cut-late", marker: "SCN-FAULT-CUTLATE",
			stream:   scnFaultWant{requests: 1, statuses: []string{"error"}, err: true, text: "truncated"},
			complete: scnFaultWant{requests: 2, statuses: []string{"error", "ok"}, text: "recovered after a late cut"},
		},
		{
			// A stall ends at the caller's deadline, with the context error, and is not retried.
			name: "stall", marker: "SCN-FAULT-STALL", timeout: 400 * time.Millisecond,
			stream:   scnFaultWant{requests: 1, statuses: []string{"error"}, err: true},
			complete: scnFaultWant{requests: 1, statuses: []string{"error"}, err: true},
		},
	}
	for _, tc := range cases {
		for _, stream := range []bool{true, false} {
			want, mode := tc.complete, "complete"
			if stream {
				want, mode = tc.stream, "stream"
			}
			next++
			intent := next
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				task := scnTask(t, m, s, "fault "+tc.name, "", primary)
				rt := s.agentsForTask(task).workerRuntime
				session := fmt.Sprintf("exp%d-worker-i%d", task.ExpID, intent)
				ctx := t.Context()
				if tc.timeout > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tc.timeout)
					defer cancel()
				}
				start := time.Now()
				text, err := scnCallRuntime(ctx, rt, session, tc.marker, stream)
				took := time.Since(start)

				if (err != nil) != want.err {
					t.Fatalf("call error = %v, want an error: %v", err, want.err)
				}
				if tc.timeout > 0 {
					if !errors.Is(err, context.DeadlineExceeded) {
						t.Errorf("call error = %v, want the deadline", err)
					}
					if took > 3*time.Second {
						t.Errorf("the call took %v: it did not end at its %v deadline", took, tc.timeout)
					}
				}
				if !strings.Contains(text, want.text) {
					t.Errorf("the caller received %q, want it to contain %q", text, want.text)
				}
				if got := len(wireA.bodies(session)); got != want.requests {
					t.Errorf("wire requests = %d, want %d", got, want.requests)
				}
				var statuses, attempts []string
				var wantAttempts []string
				for _, r := range scnUsage(t, m, task.ID) {
					if r.IntentID == intent {
						statuses = append(statuses, r.Status)
						attempts = append(attempts, fmt.Sprint(r.Attempt))
					}
				}
				for i := range want.statuses {
					wantAttempts = append(wantAttempts, fmt.Sprint(i))
				}
				if !slices.Equal(statuses, want.statuses) || !slices.Equal(attempts, wantAttempts) {
					t.Errorf("usage rows: statuses %v attempts %v, want statuses %v attempts %v", statuses, attempts, want.statuses, wantAttempts)
				}
				// None of these faults is a quota exhaustion, so the chain stays where it was.
				if pt := scnTaskRow(t, m, task); pt.ActiveLLMProfileID == nil || *pt.ActiveLLMProfileID != primary {
					t.Errorf("the task's active profile moved to %v, want it to stay %d", pt.ActiveLLMProfileID, primary)
				}
			})
		}
	}

	// Quota exhaustion: the primary endpoint answers 429 with a body that says the quota is
	// used up. The router marks the profile exhausted, moves the task to the backup profile and
	// replays the same call there, with the attempt counter running on.
	for _, stream := range []bool{true, false} {
		mode := "complete"
		if stream {
			mode = "stream"
		}
		next++
		intent := next
		t.Run("quota-failover/"+mode, func(t *testing.T) {
			task := scnTask(t, m, s, "fault quota", "", primary, backup)
			rt := s.agentsForTask(task).workerRuntime
			session := fmt.Sprintf("exp%d-worker-i%d", task.ExpID, intent)
			primaryBefore, backupBefore := len(wireA.requests("quota-primary")), len(wireB.requests("quota-backup"))

			text, err := scnCallRuntime(t.Context(), rt, session, "SCN-FAULT-QUOTA", stream)
			if err != nil {
				t.Fatalf("the call failed although a backup profile was left: %v", err)
			}
			if !strings.Contains(text, "answered by the backup endpoint") {
				t.Errorf("the caller received %q, want the answer of the backup endpoint", text)
			}
			if got := len(wireA.requests("quota-primary")) - primaryBefore; got != 1 {
				t.Errorf("the primary endpoint saw %d requests, want 1", got)
			}
			if got := len(wireB.requests("quota-backup")) - backupBefore; got != 1 {
				t.Errorf("the backup endpoint saw %d requests, want 1", got)
			}
			// The two endpoints are told apart by what each put on the wire: the model the
			// profile sends.
			if got := wireA.requests("quota-primary"); got[len(got)-1].Model != scnModel {
				t.Errorf("the primary request carried model %q, want %q", got[len(got)-1].Model, scnModel)
			}
			if got := wireB.requests("quota-backup"); got[len(got)-1].Model != scnModel+"-backup" {
				t.Errorf("the backup request carried model %q, want %q", got[len(got)-1].Model, scnModel+"-backup")
			}
			var rows []scnUsageRow
			for _, r := range scnUsage(t, m, task.ID) {
				if r.IntentID == intent {
					rows = append(rows, r)
				}
			}
			if len(rows) != 2 || rows[0].Attempt != 0 || rows[1].Attempt != 1 ||
				rows[0].Status != "error" || rows[1].Status != "ok" ||
				rows[0].Profile == rows[1].Profile {
				t.Fatalf("usage rows = %+v, want attempt 0 on the primary profile (error) and attempt 1 on the backup profile (ok)", rows)
			}
			pt := scnTaskRow(t, m, task)
			if pt.ActiveLLMProfileID == nil || *pt.ActiveLLMProfileID != backup {
				t.Errorf("the task's active profile is %v, want the backup profile %d", pt.ActiveLLMProfileID, backup)
			}
			// The switch is recorded on the task's trace for the operator.
			acts, _, err := task.Store.ActivityList(nil, 0, 1000)
			if err != nil {
				t.Fatal(err)
			}
			switched := 0
			for _, a := range acts {
				if a.Kind == "llm_switch" {
					switched++
				}
			}
			if switched != 1 {
				t.Errorf("%d llm_switch activity record(s), want 1", switched)
			}
		})
	}
}

// scnTaskRow reads the stored task, with its failover state.
func scnTaskRow(t *testing.T, m *Manager, task *Task) *db.Task {
	t.Helper()
	id, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := m.pg.GetTask(id)
	if err != nil || pt == nil {
		t.Fatalf("read task %s: %v", task.ID, err)
	}
	return pt
}
