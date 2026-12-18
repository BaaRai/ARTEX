package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

type fakeWireRecorder struct {
	mu        sync.Mutex
	exchanges []traffic.WireExchange
	ids       []string
}

func (f *fakeWireRecorder) RecordWireExchange(e traffic.WireExchange) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := fmt.Sprintf("1700000000-%04d", len(f.ids)+1)
	f.ids = append(f.ids, id)
	f.exchanges = append(f.exchanges, e)
	return id, nil
}

func wireTestContext(taskID string, cidrs []string, rec WireRecorder) context.Context {
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID: taskID, ScopeCIDRs: cidrs,
	})
	ctx = WithRunInfo(ctx, RunInfo{TaskID: 7})
	if rec != nil {
		ctx = WithWireRecorder(ctx, rec)
	}
	return ctx
}

func TestRawHTTPToolRecordsExchangeWithTaskID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("X-Test", "yes")
		_, _ = w.Write([]byte("hello-" + r.URL.Path))
	}))
	defer srv.Close()

	rec := &fakeWireRecorder{}
	ctx := wireTestContext("7", []string{"127.0.0.1/32"}, rec)
	ts := NewToolSet(nil, "worker")
	tool := ts.rawHTTPTool()
	in, _ := json.Marshal(map[string]any{
		"method":  "POST",
		"url":     srv.URL + "/raw",
		"headers": []map[string]string{{"name": "X-Case", "value": "Keep"}, {"name": "Content-Type", "value": "text/plain"}, {"name": "Content-Length", "value": "4"}},
		"body":    "ping",
	})
	res, err := tool.Call(ctx, in, &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("RawHTTP failed: err=%v res=%s", err, res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("tool output is not JSON: %q (%v)", res.Flatten(), err)
	}
	id, _ := out["exchange_id"].(string)
	if id == "" || len(rec.exchanges) != 1 || rec.exchanges[0].TaskID != "7" || rec.exchanges[0].Status != 200 {
		t.Fatalf("recorded = %+v out=%v", rec.exchanges, out)
	}
	if got := string(rec.exchanges[0].ResponseBody); got != "hello-/raw" {
		t.Fatalf("recorded body = %q", got)
	}
	if !strings.Contains(string(rec.exchanges[0].RequestHead), "X-Case: Keep\r\n") {
		t.Fatalf("request head casing lost: %q", rec.exchanges[0].RequestHead)
	}
}

func TestRawHTTPToolRefusesOutOfScopeCIDR(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(200)
	}))
	defer srv.Close()

	rec := &fakeWireRecorder{}
	ctx := wireTestContext("7", []string{"10.0.0.0/8"}, rec)
	tool := NewToolSet(nil, "worker").rawHTTPTool()
	in, _ := json.Marshal(map[string]any{"url": srv.URL + "/blocked"})
	res, err := tool.Call(ctx, in, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("unexpected call error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "sandbox RawHTTP blocked") || !strings.Contains(res.Flatten(), "egress denied") {
		t.Fatalf("out-of-scope result = isError=%v %q", res.IsError, res.Flatten())
	}
	if hits != 0 || len(rec.exchanges) != 0 {
		t.Fatalf("blocked request reached target (%d hits) or recorder (%d)", hits, len(rec.exchanges))
	}
}

func TestRaceHTTPToolMixedRequestsAndSummary(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Test", "yes")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "%s:%s", r.URL.Path, body)
	}))
	defer srv.Close()

	rec := &fakeWireRecorder{}
	ctx := wireTestContext("11", []string{"127.0.0.1/32"}, rec)
	tool := NewToolSet(nil, "worker").raceHTTPTool()
	in, _ := json.Marshal(map[string]any{
		"mode": "last_byte_h1",
		"requests": []map[string]any{
			{"method": "POST", "url": srv.URL + "/post", "headers": []map[string]string{{"name": "Cookie", "value": "sid=1"}, {"name": "Content-Length", "value": "4"}}, "body": "data"},
			{"method": "GET", "url": srv.URL + "/get", "headers": []map[string]string{{"name": "Cookie", "value": "sid=1"}}},
		},
	})
	res, err := tool.Call(ctx, in, &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("RaceHTTP failed: err=%v res=%s", err, res.Flatten())
	}
	var out struct {
		Mode         string         `json:"mode"`
		Count        int            `json:"count"`
		StatusDist   map[string]int `json:"status_distribution"`
		HeaderSigs   []string       `json:"header_signatures"`
		TimeWindowMS int64          `json:"time_window_ms"`
		ExchangeIDs  []string       `json:"exchange_ids"`
		Attempts     []struct {
			Status     int    `json:"status"`
			ExchangeID string `json:"exchange_id"`
		} `json:"attempts"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("output not JSON: %q (%v)", res.Flatten(), err)
	}
	if out.Mode != "last_byte_h1" || out.Count != 2 || out.StatusDist["200"] != 2 || len(out.ExchangeIDs) != 2 || len(rec.exchanges) != 2 {
		t.Fatalf("summary = %+v rec=%d", out, len(rec.exchanges))
	}
	for _, id := range out.ExchangeIDs {
		if id == "" {
			t.Fatal("empty exchange_id in summary")
		}
	}
	for i := range rec.exchanges {
		if rec.exchanges[i].TaskID != "11" || rec.exchanges[i].Status != 200 {
			t.Fatalf("recorded[%d] = %+v", i, rec.exchanges[i])
		}
	}
	if len(out.HeaderSigs) != 1 || !strings.Contains(out.HeaderSigs[0], "200|") {
		t.Fatalf("header signatures = %v", out.HeaderSigs)
	}
}

func TestRaceHTTPToolRefusesMixedOutOfScopeRequest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	rec := &fakeWireRecorder{}
	ctx := wireTestContext("11", []string{"10.0.0.0/8"}, rec)
	tool := NewToolSet(nil, "worker").raceHTTPTool()
	in, _ := json.Marshal(map[string]any{
		"requests": []map[string]any{
			{"url": srv.URL + "/one"},
			{"url": srv.URL + "/two"},
		},
	})
	res, err := tool.Call(ctx, in, &actool.ToolContext{})
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "egress denied") || len(rec.exchanges) != 0 {
		t.Fatalf("race refusal = err=%v isError=%v res=%s rec=%d", err, res.IsError, res.Flatten(), len(rec.exchanges))
	}
}

type failingWireRecorder struct {
	failAt int
	calls  int
	ids    []string
}

func (f *failingWireRecorder) RecordWireExchange(e traffic.WireExchange) (string, error) {
	f.calls++
	if f.calls == f.failAt {
		return "", errors.New("disk full")
	}
	id := fmt.Sprintf("1700000000-%04d", f.calls)
	f.ids = append(f.ids, id)
	return id, nil
}

func TestRawHTTPToolPreservesResponseWhenRecorderFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("response-body"))
	}))
	defer srv.Close()
	rec := &failingWireRecorder{failAt: 1}
	ctx := wireTestContext("7", []string{"127.0.0.1/32"}, rec)
	tool := NewToolSet(nil, "worker").rawHTTPTool()
	in, _ := json.Marshal(map[string]any{"url": srv.URL + "/raw"})
	res, err := tool.Call(ctx, in, &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("RawHTTP call failed: err=%v res=%s", err, res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if out["body"] != "response-body" || out["status"] != float64(200) || out["recording_error"] == nil {
		t.Fatalf("recorder failure lost response: %+v", out)
	}
	if _, has := out["exchange_id"]; has {
		t.Fatalf("failed recording exposed exchange_id: %+v", out)
	}
}

func TestRaceHTTPToolPreservesCommittedAttemptsOnPartialRecorderFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	rec := &failingWireRecorder{failAt: 1}
	ctx := wireTestContext("11", []string{"127.0.0.1/32"}, rec)
	tool := NewToolSet(nil, "worker").raceHTTPTool()
	in, _ := json.Marshal(map[string]any{
		"mode": "last_byte_h1",
		"requests": []map[string]any{
			{"url": srv.URL + "/one"},
			{"url": srv.URL + "/two"},
		},
	})
	res, err := tool.Call(ctx, in, &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("RaceHTTP call failed: err=%v res=%s", err, res.Flatten())
	}
	var out struct {
		Count           int      `json:"count"`
		ExchangeIDs     []string `json:"exchange_ids"`
		RecordingErrors []string `json:"recording_errors"`
		Attempts        []struct {
			Status         int    `json:"status"`
			ExchangeID     string `json:"exchange_id"`
			RecordingError string `json:"recording_error"`
		} `json:"attempts"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if out.Count != 2 || len(out.Attempts) != 2 || len(out.ExchangeIDs) != 1 || len(out.RecordingErrors) != 1 {
		t.Fatalf("partial recorder summary = %+v raw=%s", out, res.Flatten())
	}
	if out.Attempts[0].RecordingError == "" || out.Attempts[0].Status != 200 {
		t.Fatalf("failed attempt lost status/error: %+v", out.Attempts[0])
	}
	if out.Attempts[1].ExchangeID == "" {
		t.Fatalf("committed attempt lost exchange id: %+v", out.Attempts[1])
	}
}
