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

	"github.com/Autumn-27/artex/agent"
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
	generation, err := registry.reserve(owner, "alice", "s")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	selected := map[string]bool{"session": true}
	if _, _, err := registry.storeCookies(owner, "alice", "s", generation, u, selected, []*http.Cookie{{Name: "session", Value: "queued-old", Path: "/"}}, time.Now()); err != nil {
		t.Fatal(err)
	}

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
	if _, _, err := registry.storeCookies(owner, "alice", "s", generation, u, selected, []*http.Cookie{{Name: "session", Value: "queue-fresh", Path: "/"}}, time.Now()); err != nil {
		t.Fatal(err)
	}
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

func TestTrafficReplayRejectsCookieReadFromReplacedReservation(t *testing.T) {
	f := newReplayTestFixture(t)
	seen := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Get("Cookie")
		_, _ = io.WriteString(w, "must-not-be-sent")
	}))
	defer srv.Close()

	const taskID = 90
	owner := replayOwner{TaskID: taskID}
	registry := f.server.m.replaySessions()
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

	// Owner creation proves this request has reserved its generation and is now
	// blocked behind the full execution slots. Replace that owner before release.
	var stale uint64
	deadline := time.Now().Add(5 * time.Second)
	for stale == 0 {
		registry.mu.Lock()
		if state := registry.owners[owner.key()]; state != nil {
			stale = state.generation
		}
		registry.mu.Unlock()
		if stale == 0 {
			if time.Now().After(deadline) {
				t.Fatal("queued replay did not reserve its owner generation")
			}
			time.Sleep(time.Millisecond)
		}
	}
	registry.dropOwner(owner)
	current, err := registry.reserve(owner, "alice", "s")
	if err != nil {
		t.Fatal(err)
	}
	if current == stale {
		t.Fatal("replacement owner reused the stale generation")
	}
	u, _ := url.Parse(srv.URL)
	if _, _, err := registry.storeCookies(owner, "alice", "s", current, u, map[string]bool{"session": true}, []*http.Cookie{{Name: "session", Value: "replacement-secret", Path: "/"}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	releaseAll()

	var result callResult
	select {
	case result = <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stale queued replay did not finish after queue slots were released")
	}
	if result.err != nil || !result.isErr || !strings.Contains(result.out, "cleaned up or replaced") {
		t.Fatalf("stale replay was not rejected before cookie selection: err=%v isErr=%v out=%q", result.err, result.isErr, result.out)
	}
	select {
	case cookie := <-seen:
		t.Fatalf("stale replay sent replacement-generation cookie %q", cookie)
	default:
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

func TestReplayRegistryRejectsCompletionFromReplacedReservation(t *testing.T) {
	registry := newReplayRegistry()
	owner := replayOwner{TaskID: 87}
	stale, err := registry.reserve(owner, "alice", "s")
	if err != nil {
		t.Fatal(err)
	}
	registry.dropOwner(owner)
	current, err := registry.reserve(owner, "alice", "s")
	if err != nil {
		t.Fatal(err)
	}
	if stale == current {
		t.Fatal("owner cleanup and reservation reused its generation token")
	}
	u, _ := url.Parse("https://example.test/app")
	selected := map[string]bool{"session": true}
	if _, _, err := registry.storeCookies(owner, "alice", "s", current, u, selected, []*http.Cookie{{Name: "session", Value: "fresh", Path: "/"}}, time.Now()); err != nil {
		t.Fatalf("current reservation cookie control failed: %v", err)
	}
	if err := registry.storeTemplate("current", owner, "alice", "s", current, replayRequest{Method: "GET", URL: u.String()}); err != nil {
		t.Fatalf("current reservation template control failed: %v", err)
	}
	if err := registry.storeTemplate("stale", owner, "alice", "s", stale, replayRequest{Method: "POST", URL: u.String()}); err == nil {
		t.Fatal("stale reservation stored a template in the replacement owner")
	}
	if _, _, err := registry.storeCookies(owner, "alice", "s", stale, u, selected, []*http.Cookie{{Name: "session", Value: "stale", Path: "/"}}, time.Now()); err == nil {
		t.Fatal("stale reservation stored a cookie in the replacement owner")
	}
	if cookies, err := registry.cookiesFor(owner, "alice", "s", stale, u, selected, time.Now()); err == nil {
		t.Fatalf("stale reservation read replacement-generation cookies: %+v", cookies)
	}
	if got, err := registry.cookiesFor(owner, "alice", "s", current, u, selected, time.Now()); err != nil || got["session"].Value != "fresh" {
		t.Fatalf("stale completion changed replacement cookie to %q err=%v", got["session"].Value, err)
	}
	if _, ok := registry.template(owner, "alice", "s", "stale"); ok {
		t.Fatal("stale completion left a template in replacement owner")
	}
	if req, ok := registry.template(owner, "alice", "s", "current"); !ok || req.Method != http.MethodGet {
		t.Fatalf("current reservation template was damaged: %+v present=%v", req, ok)
	}
}

func TestTrafficReplayManualStopDropsBusyAndIdleConversationState(t *testing.T) {
	s := &Server{m: &Manager{replays: newReplayRegistry()}, chatCancel: map[string]context.CancelCauseFunc{}}
	registry := s.m.replaySessions()
	owners := map[string]replayOwner{}
	generations := map[string]uint64{}
	conversationIDs := map[string]int64{"busy": 71, "idle": 72, "control": 73}
	for kind, id := range conversationIDs {
		owner := replayOwner{ConversationID: fmt.Sprint(id)}
		owners[kind] = owner
		generation, err := registry.reserve(owner, "alice", "s")
		if err != nil {
			t.Fatal(err)
		}
		generations[kind] = generation
		if err := registry.storeTemplate("stop-"+kind, owner, "alice", "s", generation, replayRequest{Method: "GET", URL: "https://example.test/"}); err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse("https://example.test/")
		if _, _, err := registry.storeCookies(owner, "alice", "s", generation, u, map[string]bool{"session": true}, []*http.Cookie{{Name: "session", Value: kind, Path: "/"}}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}

	cancelled := make(chan error, 1)
	s.chatCancel[s.convBusyKey(conversationIDs["busy"])] = func(err error) { cancelled <- err }
	for _, tc := range []struct {
		kind string
		busy bool
	}{{kind: "busy", busy: true}, {kind: "idle", busy: false}} {
		if got := s.stopConversation(conversationIDs[tc.kind]); got != tc.busy {
			t.Fatalf("%s stop reported running=%v, want %v", tc.kind, got, tc.busy)
		}
		if _, ok := registry.template(owners[tc.kind], "alice", "s", "stop-"+tc.kind); ok {
			t.Fatalf("%s stop retained its replay template", tc.kind)
		}
		registry.mu.Lock()
		_, ownerPresent := registry.owners[owners[tc.kind].key()]
		registry.mu.Unlock()
		if ownerPresent {
			t.Fatalf("%s stop retained its replay owner slot", tc.kind)
		}
	}
	select {
	case cause := <-cancelled:
		if cause != agent.AbortChatStoppedByUser {
			t.Fatalf("busy stop cancellation cause = %v", cause)
		}
	default:
		t.Fatal("busy stop did not cancel its active conversation")
	}
	if _, ok := registry.template(owners["control"], "alice", "s", "stop-control"); !ok {
		t.Fatal("manual stops removed another conversation's replay state")
	}
	u, _ := url.Parse("https://example.test/")
	if got, err := registry.cookiesFor(owners["control"], "alice", "s", generations["control"], u, map[string]bool{"session": true}, time.Now()); err != nil || got["session"].Value != "control" {
		t.Fatalf("manual stops changed control conversation cookie to %q err=%v", got["session"].Value, err)
	}
}

func TestTrafficReplayReturnsOutOfScopeRedirectWithoutFollowing(t *testing.T) {
	sandboxRequired(t)
	target, targetHits := canaryServer(t, "127.0.0.1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://outside.example/final")
		w.Header().Add("Set-Cookie", "session=redirect-selected; Path=/")
		w.WriteHeader(http.StatusFound)
		_, _ = io.WriteString(w, "redirect-proof")
	})
	_, port, err := net.SplitHostPort(target.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	origin := "http://redirect.allowed.example:" + port
	ctx := agent.WithRunInfo(proxyDNSCtx(map[string][]string{"redirect.allowed.example": {"127.0.0.1"}}), agent.RunInfo{TaskID: 88})
	f := newReplayTestFixture(t)
	out, isErr := f.call(t, ctx, map[string]any{
		"actor": "alice", "session": "s", "url": origin + "/login",
		"cookie_continuity": true, "cookie_names": []string{"session"},
	})
	if isErr || !strings.Contains(out, `"status":302`) {
		t.Fatalf("out-of-scope redirect was not returned: error=%v out=%q", isErr, out)
	}
	if got := targetHits.Load(); got != 1 {
		t.Fatalf("redirect handling contacted the approved origin %d times", got)
	}
	_, response, err := f.store.Get(replayResultID(t, out))
	if err != nil || !strings.Contains(response, "redirect-proof") {
		t.Fatalf("original redirect evidence = %q, err=%v", response, err)
	}
	u, _ := url.Parse(origin + "/login")
	registry := f.server.m.replaySessions()
	generation, err := registry.reserve(replayOwner{TaskID: 88}, "alice", "s")
	if err != nil {
		t.Fatal(err)
	}
	cookies, err := registry.cookiesFor(replayOwner{TaskID: 88}, "alice", "s", generation, u, map[string]bool{"session": true}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got := cookies["session"].Value; got != "redirect-selected" {
		t.Fatalf("selected redirect cookie = %q, want redirect-selected", got)
	}
}

func TestTrafficReplayEvidenceMatchesSerializedHeaders(t *testing.T) {
	previous := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(previous) })
	egress.SetProfile(egress.Profile{Name: "off"})
	f := newReplayTestFixture(t)
	srv, requests := observeReplayRequests(t, "ok")
	ctx := replayTaskContext(89)
	out, isErr := f.call(t, ctx, map[string]any{
		"actor": "alice", "session": "s", "url": srv.URL,
		"headers": []map[string]string{
			{"name": "User-Agent", "value": " \tfirst-agent/1 \t"},
			{"name": "User-Agent", "value": "second-agent-must-not-be-recorded"},
			{"name": "X-Dup", "value": "  first  "},
			{"name": "X-Dup", "value": "\tsecond\t"},
		},
	})
	if isErr {
		t.Fatal(out)
	}
	baseID := replayResultID(t, out)
	rawRequest, _, err := f.store.Get(baseID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(rawRequest, "User-Agent:") != 1 || !strings.Contains(rawRequest, "User-Agent: first-agent/1\n") || strings.Contains(rawRequest, "second-agent-must-not-be-recorded") {
		t.Fatalf("User-Agent evidence does not match Request.Write:\n%s", rawRequest)
	}
	if strings.Count(rawRequest, "X-Dup:") != 2 || !strings.Contains(rawRequest, "X-Dup: first\n") || !strings.Contains(rawRequest, "X-Dup: second\n") {
		t.Fatalf("ordinary duplicate or whitespace evidence changed:\n%s", rawRequest)
	}

	out, isErr = f.call(t, ctx, map[string]any{"base_exchange_id": baseID, "actor": "alice", "session": "s", "remove_headers": []string{"User-Agent"}})
	if isErr {
		t.Fatal(out)
	}
	emptyRequest, _, err := f.store.Get(replayResultID(t, out))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(emptyRequest, "User-Agent:") {
		t.Fatalf("explicitly empty User-Agent was invented in evidence:\n%s", emptyRequest)
	}
	got := requests()
	if len(got) != 2 || len(got[0].Header.Values("User-Agent")) != 1 || got[0].Header.Get("User-Agent") != "first-agent/1" || len(got[1].Header.Values("User-Agent")) != 0 {
		t.Fatalf("origin header control = %+v", got)
	}
}
