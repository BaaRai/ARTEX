package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
)

func TestTrafficReplayProductionConversationCleanup(t *testing.T) {
	f := newReplayTestFixture(t)
	srv, requests := observeReplayRequests(t, "ok")
	ctx := replayConversationContext("conv-73")
	out, isErr := f.call(t, ctx, map[string]any{"actor": "alice", "session": "s", "url": srv.URL})
	if isErr {
		t.Fatal(out)
	}
	id := replayResultID(t, out)
	f.server.m.dropReplayConversation(73)
	out, isErr = f.call(t, ctx, map[string]any{"base_exchange_id": id, "actor": "alice", "session": "s"})
	if !isErr || !strings.Contains(out, "not available") || len(requests()) != 1 {
		t.Fatalf("production conversation cleanup left replay state: error=%v out=%q requests=%d", isErr, out, len(requests()))
	}
}

func TestTrafficReplayRefreshesCookiesAfterQueueWait(t *testing.T) {
	f := newReplayTestFixture(t)
	seen := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Get("Cookie")
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	const taskID = 82
	owner := replayOwner{TaskID: taskID}
	registry := f.server.m.replaySessions()
	if err := registry.reserve(owner, "alice", "s"); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	selected := map[string]bool{"session": true}
	registry.storeCookies(owner, "alice", "s", u, selected, []*http.Cookie{{Name: "session", Value: "queued-old", Path: "/"}}, time.Now())

	releases := make([]func(), 0, maxReplayInFlight)
	for len(releases) < maxReplayInFlight {
		release, err := registry.acquire(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}
	releaseAll := func() {
		for i, release := range releases {
			if release != nil {
				release()
				releases[i] = nil
			}
		}
	}
	defer releaseAll()

	type callResult struct {
		out   string
		isErr bool
		err   error
	}
	done := make(chan callResult, 1)
	input := execJSON(t, map[string]any{
		"actor": "alice", "session": "s", "url": srv.URL,
		"cookie_continuity": true, "cookie_names": []string{"session"},
	})
	go func() {
		result, callErr := f.tool.Call(replayTaskContext(taskID), input, nil)
		if callErr != nil {
			done <- callResult{err: callErr}
			return
		}
		done <- callResult{out: result.Flatten(), isErr: result.IsError}
	}()

	// Keep the call queued while the selected value is replaced. Sampling after
	// acquisition must observe the replacement, not the value from call entry.
	time.Sleep(75 * time.Millisecond)
	registry.storeCookies(owner, "alice", "s", u, selected, []*http.Cookie{{Name: "session", Value: "queue-fresh", Path: "/"}}, time.Now())
	releaseAll()

	var result callResult
	select {
	case result = <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("replay did not finish after queue slots were released")
	}
	if result.err != nil || result.isErr {
		t.Fatalf("queued replay: err=%v out=%q", result.err, result.out)
	}
	select {
	case got := <-seen:
		if got != "session=queue-fresh" {
			t.Fatalf("queued replay used stale cookie %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("origin did not receive queued replay")
	}
}

func TestTrafficReplayClosesClonedTransportIdleConnections(t *testing.T) {
	previous := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(previous) })
	egress.SetProfile(egress.Profile{Name: "off"})
	f := newReplayTestFixture(t)

	closed := make(chan struct{}, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed || state == http.StateHijacked {
			select {
			case closed <- struct{}{}:
			default:
			}
		}
	}
	srv.Start()
	defer srv.Close()

	out, isErr := f.call(t, replayTaskContext(83), map[string]any{"actor": "alice", "session": "s", "url": srv.URL})
	if isErr {
		t.Fatal(out)
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("replay response completed with its cloned transport connection still idle")
	}
}

func TestTrafficReplayNeverReusesGovernorResponse(t *testing.T) {
	previous := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(previous) })
	egress.SetProfile(egress.Profile{Name: "replay-cache-check", RPS: 10000, Burst: 100, MaxPerHost: 10, MaxGlobal: 10, CacheTTL: time.Minute})
	f := newReplayTestFixture(t)
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, "origin-%d", hits.Add(1))
	}))
	defer srv.Close()

	ctx := intercept.WithTargetScope(replayTaskContext(84), intercept.TargetScope{TaskID: "84"})
	input := map[string]any{"actor": "alice", "session": "s", "url": srv.URL}
	first, isErr := f.call(t, ctx, input)
	if isErr {
		t.Fatal(first)
	}
	second, isErr := f.call(t, ctx, input)
	if isErr {
		t.Fatal(second)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("two deliberate replays reached origin %d times", got)
	}
	_, response, err := f.store.Get(replayResultID(t, second))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(response, "origin-2") {
		t.Fatalf("second replay recorded a reused response instead of its origin exchange: %q", response)
	}
}

func TestTrafficReplayDoesNotPersistInjectedCookies(t *testing.T) {
	f := newReplayTestFixture(t)
	seen := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Get("Cookie")
		if r.URL.Path == "/login" {
			w.Header().Add("Set-Cookie", "session=path-selected; Path=/private; HttpOnly")
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	ctx := replayTaskContext(85)
	continuity := map[string]any{
		"actor": "alice", "session": "s",
		"cookie_continuity": true, "cookie_names": []string{"session"},
	}
	firstInput := map[string]any{"url": srv.URL + "/login"}
	for key, value := range continuity {
		firstInput[key] = value
	}
	out, isErr := f.call(t, ctx, firstInput)
	if isErr {
		t.Fatal(out)
	}
	secondInput := map[string]any{"base_exchange_id": replayResultID(t, out), "url": srv.URL + "/private/continue"}
	for key, value := range continuity {
		secondInput[key] = value
	}
	out, isErr = f.call(t, ctx, secondInput)
	if isErr {
		t.Fatal(out)
	}
	secondID := replayResultID(t, out)

	calls := []map[string]any{
		{"base_exchange_id": secondID, "url": srv.URL + "/public/no-continuity", "actor": "alice", "session": "s"},
		{"base_exchange_id": secondID, "url": srv.URL + "/public/path", "actor": "alice", "session": "s", "cookie_continuity": true, "cookie_names": []string{"session"}},
	}
	for _, input := range calls {
		if out, isErr = f.call(t, ctx, input); isErr {
			t.Fatal(out)
		}
	}

	want := []string{"", "session=path-selected", "", ""}
	for i, expected := range want {
		select {
		case got := <-seen:
			if got != expected {
				t.Fatalf("request %d Cookie = %q, want %q", i+1, got, expected)
			}
		case <-time.After(time.Second):
			t.Fatalf("origin did not receive request %d", i+1)
		}
	}
}

func TestTrafficReplayEvidenceIncludesEgressUserAgent(t *testing.T) {
	previous := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(previous) })
	const marker = "replay-governor-evidence/1"
	egress.SetProfile(egress.Profile{Name: "replay-evidence-check", RPS: 10000, Burst: 100, MaxPerHost: 10, MaxGlobal: 10, UserAgent: marker})
	f := newReplayTestFixture(t)
	srv, requests := observeReplayRequests(t, "ok")
	out, isErr := f.call(t, replayTaskContext(86), map[string]any{"actor": "alice", "session": "s", "url": srv.URL})
	if isErr {
		t.Fatal(out)
	}
	if got := requests(); len(got) != 1 || got[0].Header.Get("User-Agent") != marker {
		t.Fatalf("origin User-Agent = %+v", got)
	}
	rawRequest, _, err := f.store.Get(replayResultID(t, out))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rawRequest, "User-Agent: "+marker) {
		t.Fatalf("effective governor User-Agent missing from request evidence:\n%s", rawRequest)
	}
}
