package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

type replayTestFixture struct {
	server *Server
	tool   actool.CoreTool
	store  *traffic.Traffic
}

func newReplayTestFixture(t *testing.T) *replayTestFixture {
	t.Helper()
	store, err := traffic.Open(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	m := &Manager{traffic: store, replays: newReplayRegistry()}
	s := &Server{m: m}
	return &replayTestFixture{server: s, tool: s.trafficReplayTool(), store: store}
}

func replayTaskContext(taskID int64) context.Context {
	return agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
}

func replayConversationContext(id string) context.Context {
	return agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: id})
}

func (f *replayTestFixture) call(t *testing.T, ctx context.Context, input map[string]any) (string, bool) {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	result, err := f.tool.Call(ctx, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return result.Flatten(), result.IsError
}

func replayResultID(t *testing.T, output string) string {
	t.Helper()
	var result struct {
		ExchangeID string `json:"exchange_id"`
	}
	if err := json.Unmarshal([]byte(output), &result); err != nil || result.ExchangeID == "" {
		t.Fatalf("replay result has no exchange id: %q (decode %v)", output, err)
	}
	return result.ExchangeID
}

type observedReplayRequest struct {
	Method string
	URI    string
	Header http.Header
	Body   string
}

func observeReplayRequests(t *testing.T, response string) (*httptest.Server, func() []observedReplayRequest) {
	t.Helper()
	var mu sync.Mutex
	var requests []observedReplayRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		requests = append(requests, observedReplayRequest{Method: r.Method, URI: r.URL.RequestURI(), Header: r.Header.Clone(), Body: string(body)})
		mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, response)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []observedReplayRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]observedReplayRequest(nil), requests...)
	}
}

func TestTrafficReplayTemplateSubstitutionDuplicatesAndIsolation(t *testing.T) {
	f := newReplayTestFixture(t)
	srv, requests := observeReplayRequests(t, "response-password=target-secret")
	ctx := replayTaskContext(7)
	baseInput := map[string]any{
		"actor": "alice", "session": "browser-1", "method": "POST", "url": srv.URL + "/login?stage=one",
		"headers": []map[string]string{
			{"name": "X-Dup", "value": "one"},
			{"name": "Authorization", "value": "Bearer replay-super-secret"},
			{"name": "X-Dup", "value": "two"},
			{"name": "X-CSRF", "value": "old-token"},
			{"name": "user-agent", "value": "mixed-case-special-header/1"},
		},
		"body": `{"user":"alice","password":"body-secret","token":"old-token"}`,
	}
	out, isErr := f.call(t, ctx, baseInput)
	if isErr {
		t.Fatalf("initial replay: %s", out)
	}
	for _, secret := range []string{"target-secret", "replay-super-secret", "body-secret", "old-token", "alice-cookie"} {
		if strings.Contains(out, secret) {
			t.Fatalf("redacted result %q contains %q", out, secret)
		}
	}
	baseID := replayResultID(t, out)
	rawRequest, _, err := f.store.Get(baseID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(rawRequest, "X-Dup:") != 2 || !strings.Contains(rawRequest, `{"user":"alice","password":"body-secret","token":"old-token"}`) {
		t.Fatalf("recorded request lost duplicates/body:\n%s", rawRequest)
	}

	out, isErr = f.call(t, ctx, map[string]any{
		"base_exchange_id": baseID, "actor": "alice", "session": "browser-1", "method": "PUT", "url": srv.URL + "/submit?stage=two",
		"headers":            []map[string]string{{"name": "Authorization", "value": "Bearer replacement-secret"}, {"name": "X-CSRF", "value": "fresh-token"}},
		"body_substitutions": []map[string]any{{"old": "old-token", "new": "fresh-token"}},
	})
	if isErr {
		t.Fatalf("template replay: %s", out)
	}
	if strings.Contains(out, "replacement-secret") || strings.Contains(out, "fresh-token") || strings.Contains(out, "target-secret") {
		t.Fatalf("template result leaked a secret: %s", out)
	}
	secondID := replayResultID(t, out)
	out, isErr = f.call(t, ctx, map[string]any{"base_exchange_id": secondID, "actor": "alice", "session": "browser-1"})
	if isErr {
		t.Fatalf("unchanged body replay: %s", out)
	}

	got := requests()
	if len(got) != 3 {
		t.Fatalf("received %d requests, want 3", len(got))
	}
	second, third := got[1], got[2]
	for i, request := range got {
		if values := request.Header.Values("User-Agent"); len(values) != 1 || values[0] != "mixed-case-special-header/1" {
			t.Fatalf("request %d special header handling = %q", i, values)
		}
	}
	if second.Method != "PUT" || second.URI != "/submit?stage=two" {
		t.Fatalf("method/URI override = %s %s", second.Method, second.URI)
	}
	if values := second.Header.Values("X-Dup"); len(values) != 2 || values[0] != "one" || values[1] != "two" {
		t.Fatalf("unselected duplicate values = %q", values)
	}
	if second.Header.Get("Authorization") != "Bearer replacement-secret" || second.Header.Get("X-CSRF") != "fresh-token" {
		t.Fatalf("header replacement not applied: %+v", second.Header)
	}
	wantBody := `{"user":"alice","password":"body-secret","token":"fresh-token"}`
	if second.Body != wantBody || third.Body != wantBody {
		t.Fatalf("body substitution/preservation: second=%q third=%q", second.Body, third.Body)
	}
	if values := third.Header.Values("X-Dup"); len(values) != 2 || values[0] != "one" || values[1] != "two" {
		t.Fatalf("unchanged template duplicates = %q", values)
	}

	for name, call := range map[string]map[string]any{
		"wrong task":  {"base_exchange_id": secondID, "actor": "alice", "session": "browser-1"},
		"wrong actor": {"base_exchange_id": secondID, "actor": "bob", "session": "browser-1"},
	} {
		callCtx := ctx
		if name == "wrong task" {
			callCtx = replayTaskContext(8)
		}
		out, isErr := f.call(t, callCtx, call)
		if !isErr || !strings.Contains(out, "not available") {
			t.Fatalf("%s replay: error=%v out=%q", name, isErr, out)
		}
	}
	other, otherRequests := observeReplayRequests(t, "must not receive credentials")
	out, isErr = f.call(t, ctx, map[string]any{"base_exchange_id": secondID, "actor": "alice", "session": "browser-1", "url": other.URL + "/steal"})
	if !isErr || !strings.Contains(out, "retain its scheme") || len(otherRequests()) != 0 {
		t.Fatalf("cross-origin template: error=%v out=%q other requests=%d", isErr, out, len(otherRequests()))
	}
	out, isErr = f.call(t, context.Background(), map[string]any{"actor": "alice", "session": "browser-1", "url": srv.URL})
	if !isErr || !strings.Contains(out, "attribution") {
		t.Fatalf("unattributed replay: error=%v out=%q", isErr, out)
	}
	if len(requests()) != 3 {
		t.Fatalf("a rejected replay reached the origin: %d requests", len(requests()))
	}
}

func TestReplayCookieReplacementPreservesUnselectedBytes(t *testing.T) {
	headers := []replayHeader{
		{Name: "Cookie", Value: "fixed=keep;  spacing  =  kept "},
		{Name: "X-Dup", Value: "same"},
		{Name: "Cookie", Value: "session=old;other=x"},
		{Name: "Cookie", Value: "session=duplicate"},
	}
	got := applyReplayCookies(headers, map[string]replayCookie{"session": {Name: "session", Value: "new"}})
	if len(got) != 3 {
		t.Fatalf("selected duplicate removal changed unrelated headers: %+v", got)
	}
	if got[0] != headers[0] || got[1] != headers[1] || got[2].Value != "session=new;other=x" {
		t.Fatalf("unselected bytes or selected replacement changed: %+v", got)
	}
	got = applyReplayCookies(headers, map[string]replayCookie{"csrf": {Name: "csrf", Value: "new-csrf"}})
	if len(got) != len(headers) || got[0].Value != headers[0].Value+"; csrf=new-csrf" {
		t.Fatalf("selected insertion changed unrelated cookie data: %+v", got)
	}
	for i := 1; i < len(headers); i++ {
		if got[i] != headers[i] {
			t.Fatalf("unselected occurrence %d changed: %+v", i, got[i])
		}
	}
}

func TestTrafficReplaySelectedCookieContinuityAndRedaction(t *testing.T) {
	f := newReplayTestFixture(t)
	var mu sync.Mutex
	var cookies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cookies = append(cookies, r.Header.Get("Cookie"))
		mu.Unlock()
		if r.URL.Path == "/login" {
			w.Header().Add("Set-Cookie", "session=alice-cookie; Path=/; HttpOnly")
			w.Header().Add("Set-Cookie", "wide=must-not-widen; Domain=example.com; Path=/")
			w.Header().Add("Set-Cookie", "other=not-selected; Path=/")
			_, _ = io.WriteString(w, "Set-Cookie secret alice-cookie")
			return
		}
		_, _ = io.WriteString(w, "session=alice-cookie")
	}))
	defer srv.Close()
	ctx := replayTaskContext(11)
	continuity := map[string]any{"actor": "alice", "session": "authenticated", "cookie_continuity": true, "cookie_names": []string{"session", "wide"}}
	initial := map[string]any{"url": srv.URL + "/login", "headers": []map[string]string{{"name": "Cookie", "value": "session=stale; fixed=keep"}}}
	for k, v := range continuity {
		initial[k] = v
	}
	out, isErr := f.call(t, ctx, initial)
	if isErr {
		t.Fatalf("cookie capture: %s", out)
	}
	for _, secret := range []string{"alice-cookie", "must-not-widen", "not-selected", "stale"} {
		if strings.Contains(out, secret) {
			t.Fatalf("cookie capture result leaked %q: %s", secret, out)
		}
	}
	var meta struct {
		Updated []string `json:"cookies_updated"`
		Dropped int      `json:"cookies_dropped"`
	}
	if err := json.Unmarshal([]byte(out), &meta); err != nil || len(meta.Updated) != 1 || meta.Updated[0] != "session" || meta.Dropped != 1 {
		t.Fatalf("selected cookie accounting = %+v, %v; output=%s", meta, err, out)
	}
	baseID := replayResultID(t, out)
	next := map[string]any{"base_exchange_id": baseID, "url": srv.URL + "/next"}
	for k, v := range continuity {
		next[k] = v
	}
	out, isErr = f.call(t, ctx, next)
	if isErr {
		t.Fatalf("cookie replay: %s", out)
	}
	bobInput := map[string]any{"url": srv.URL + "/next", "actor": "bob", "session": "authenticated", "cookie_continuity": true, "cookie_names": []string{"session", "wide"}}
	if out, isErr = f.call(t, ctx, bobInput); isErr {
		t.Fatalf("isolated actor request: %s", out)
	}
	otherTask := map[string]any{"url": srv.URL + "/next", "actor": "alice", "session": "authenticated", "cookie_continuity": true, "cookie_names": []string{"session", "wide"}}
	if out, isErr = f.call(t, replayTaskContext(12), otherTask); isErr {
		t.Fatalf("isolated task request: %s", out)
	}
	mu.Lock()
	got := append([]string(nil), cookies...)
	mu.Unlock()
	if len(got) != 4 {
		t.Fatalf("Cookie observations = %q", got)
	}
	if got[0] != "session=stale; fixed=keep" {
		t.Fatalf("initial selected cookie changed before capture: %q", got[0])
	}
	if !strings.Contains(got[1], "session=alice-cookie") || !strings.Contains(got[1], "fixed=keep") || strings.Contains(got[1], "stale") || strings.Contains(got[1], "wide=") || strings.Contains(got[1], "other=") {
		t.Fatalf("continuity cookie selection/replacement = %q", got[1])
	}
	if got[2] != "" || got[3] != "" {
		t.Fatalf("actor/task cookie state leaked: bob=%q other task=%q", got[2], got[3])
	}
}

func TestTrafficReplayCleanupLifecycle(t *testing.T) {
	f := newReplayTestFixture(t)
	srv, requests := observeReplayRequests(t, "ok")
	ctx := replayTaskContext(21)
	out, isErr := f.call(t, ctx, map[string]any{"actor": "alice", "session": "s", "url": srv.URL})
	if isErr {
		t.Fatal(out)
	}
	id := replayResultID(t, out)
	engine := NewEngine(f.server.m)
	engine.Pause("21", agent.AbortPausedByUser)
	out, isErr = f.call(t, ctx, map[string]any{"base_exchange_id": id, "actor": "alice", "session": "s"})
	if !isErr || !strings.Contains(out, "not available") || len(requests()) != 1 {
		t.Fatalf("pause cleanup: error=%v out=%q requests=%d", isErr, out, len(requests()))
	}

	convCtx := replayConversationContext("99")
	out, isErr = f.call(t, convCtx, map[string]any{"actor": "alice", "session": "s", "url": srv.URL})
	if isErr {
		t.Fatal(out)
	}
	convID := replayResultID(t, out)
	f.server.cancelConversation(99)
	out, isErr = f.call(t, convCtx, map[string]any{"base_exchange_id": convID, "actor": "alice", "session": "s"})
	if !isErr || !strings.Contains(out, "not available") || len(requests()) != 2 {
		t.Fatalf("conversation cleanup: error=%v out=%q requests=%d", isErr, out, len(requests()))
	}
	registry := f.server.m.replaySessions()
	registry.mu.Lock()
	owners, sessions, cookies, templates := len(registry.owners), registry.sessions, registry.cookies, len(registry.templates)
	registry.mu.Unlock()
	if owners != 0 || sessions != 0 || cookies != 0 || templates != 0 {
		t.Fatalf("state remained after cleanup: owners=%d sessions=%d cookies=%d templates=%d", owners, sessions, cookies, templates)
	}
}

func TestReplayRegistryBounds(t *testing.T) {
	registry := newReplayRegistry()
	owner := replayOwner{TaskID: 1}
	generation, err := registry.reserve(owner, "actor", "s")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxReplayTemplatesOwner+3; i++ {
		if err := registry.storeTemplate(fmt.Sprintf("id-%02d", i), owner, "actor", "s", generation, replayRequest{Method: "GET", URL: "http://example.test/"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := registry.template(owner, "actor", "s", "id-00"); ok {
		t.Fatal("oldest bounded template was not evicted")
	}
	if _, ok := registry.template(owner, "actor", "s", fmt.Sprintf("id-%02d", maxReplayTemplatesOwner+2)); !ok {
		t.Fatal("newest bounded template is missing")
	}
	registry.mu.Lock()
	templateCount := len(registry.templates)
	registry.mu.Unlock()
	if templateCount != maxReplayTemplatesOwner {
		t.Fatalf("bounded templates = %d, want %d", templateCount, maxReplayTemplatesOwner)
	}
	for i := 1; i < maxReplaySessionsPerActor; i++ {
		if _, err := registry.reserve(owner, "actor", fmt.Sprintf("s-%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := registry.reserve(owner, "actor", "over-cap"); err == nil {
		t.Fatal("per-actor session cap was not enforced")
	}
	registry.dropOwner(owner)
	registry.mu.Lock()
	remainingTemplates, remainingSessions := len(registry.templates), registry.sessions
	registry.mu.Unlock()
	if remainingTemplates != 0 || remainingSessions != 0 {
		t.Fatalf("drop did not release bounded state: templates=%d sessions=%d", remainingTemplates, remainingSessions)
	}
}

func TestTrafficReplaySubstitutionBodyCap(t *testing.T) {
	f := newReplayTestFixture(t)
	owner := replayOwner{TaskID: 51}
	generation, err := f.server.m.replaySessions().reserve(owner, "alice", "s")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.server.m.replaySessions().storeTemplate("body-cap", owner, "alice", "s", generation, replayRequest{
		Method: "POST", URL: "http://example.test/", Body: bytes.Repeat([]byte("a"), maxReplayBodyBytes/2+1),
	}); err != nil {
		t.Fatal(err)
	}
	_, _, err = f.server.replayRequest(owner, replayInput{
		BaseExchangeID: "body-cap", Actor: "alice", Session: "s",
		BodySubstitutions: []replaySubstitution{{Old: "a", New: "bb", ReplaceAll: true}},
	})
	if err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Fatalf("oversized substitution error = %v", err)
	}
}

func TestReplayRegistryCookieScope(t *testing.T) {
	registry := newReplayRegistry()
	owner := replayOwner{TaskID: 1}
	actor, session := "alice", "s"
	generation, err := registry.reserve(owner, actor, session)
	if err != nil {
		t.Fatal(err)
	}
	login, _ := url.Parse("https://example.test/app/login")
	now := time.Now()
	stored, dropped, err := registry.storeCookies(owner, actor, session, generation, login, map[string]bool{"session": true, "secure": true, "short": true}, []*http.Cookie{
		{Name: "session", Value: "root", Path: "/"},
		{Name: "session", Value: "specific", Path: "/app"},
		{Name: "session", Value: "default", Raw: "default-path"},
		{Name: "secure", Value: "tls-only", Path: "/", Secure: true},
		{Name: "short", Value: "brief", Path: "/", MaxAge: 1},
	}, now)
	if err != nil || dropped != 0 || len(stored) != 3 {
		t.Fatalf("cookie store accounting: stored=%q dropped=%d err=%v", stored, dropped, err)
	}
	selected := map[string]bool{"session": true, "secure": true, "short": true}
	app, _ := url.Parse("https://example.test/app/next")
	cookies, err := registry.cookiesFor(owner, actor, session, generation, app, selected, now)
	if err != nil || cookies["session"].Value != "default" || cookies["secure"].Value != "tls-only" || cookies["short"].Value != "brief" {
		t.Fatalf("default path/specific cookie selection = %+v err=%v", cookies, err)
	}
	// Replace the exact default-path cookie, leaving the unrelated root cookie alone.
	if _, _, err := registry.storeCookies(owner, actor, session, generation, login, selected, []*http.Cookie{{Name: "session", Value: "specific"}}, now); err != nil {
		t.Fatal(err)
	}
	cookies, err = registry.cookiesFor(owner, actor, session, generation, app, selected, now)
	if err != nil || cookies["session"].Value != "specific" {
		t.Fatalf("most specific path value = %q err=%v", cookies["session"].Value, err)
	}
	root, _ := url.Parse("https://example.test/other")
	if got, err := registry.cookiesFor(owner, actor, session, generation, root, selected, now); err != nil || got["session"].Value != "root" {
		t.Fatalf("root path value = %q err=%v", got["session"].Value, err)
	}
	insecure, _ := url.Parse("http://example.test/app/next")
	cookies, err = registry.cookiesFor(owner, actor, session, generation, insecure, selected, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cookies["secure"]; ok {
		t.Fatal("secure cookie was sent over HTTP")
	}
	otherHost, _ := url.Parse("https://other.test/app/next")
	if got, err := registry.cookiesFor(owner, actor, session, generation, otherHost, selected, now); err != nil || len(got) != 0 {
		t.Fatalf("host scope widened: %+v err=%v", got, err)
	}
	expired, err := registry.cookiesFor(owner, actor, session, generation, app, selected, now.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := expired["short"]; ok {
		t.Fatal("expired cookie remained eligible")
	}
}

func TestTrafficReplayConcurrentSendCap(t *testing.T) {
	f := newReplayTestFixture(t)
	var active, maximum atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current := active.Add(1)
		for {
			old := maximum.Load()
			if current <= old || maximum.CompareAndSwap(old, current) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		active.Add(-1)
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	const total = maxReplayInFlight + 8
	start := make(chan struct{})
	results := make(chan bool, total)
	var wg sync.WaitGroup
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			res, err := f.tool.Call(replayTaskContext(31), json.RawMessage(fmt.Sprintf(`{"actor":"alice","session":"s","url":%q}`, srv.URL)), nil)
			if err != nil || res.IsError {
				results <- false
				return
			}
			results <- true
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	for ok := range results {
		if !ok {
			t.Fatal("one concurrent replay failed")
		}
	}
	if got := maximum.Load(); got > maxReplayInFlight || got == 0 {
		t.Fatalf("in-flight replay peak = %d, cap = %d", got, maxReplayInFlight)
	}
}

func TestTrafficReplayUsesEgressProfile(t *testing.T) {
	previous := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(previous) })
	egress.SetProfile(egress.Profile{Name: "replay-test", RPS: 10000, Burst: 100, MaxPerHost: 1, MaxGlobal: 2, UserAgent: "replay-egress-marker/1"})
	f := newReplayTestFixture(t)
	var userAgent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userAgent = r.Header.Get("User-Agent")
		_, _ = io.WriteString(w, "secret-response-body")
	}))
	defer srv.Close()
	out, isErr := f.call(t, replayTaskContext(41), map[string]any{"actor": "alice", "session": "s", "url": srv.URL})
	if isErr || strings.Contains(out, "secret-response-body") {
		t.Fatalf("egress replay: error=%v out=%q", isErr, out)
	}
	if userAgent != "replay-egress-marker/1" {
		t.Fatalf("egress profile was bypassed: User-Agent=%q", userAgent)
	}
}

func TestTrafficReplaySandboxScopeAndGlobalProxy(t *testing.T) {
	sandboxRequired(t)
	f := newReplayTestFixture(t)
	target, targetHits := canaryServer(t, "127.0.0.1", nil)
	outOfScope := agent.WithRunInfo(sandboxCtx([]string{"allowed.example"}, nil), agent.RunInfo{TaskID: 40})
	out, isErr := f.call(t, outOfScope, map[string]any{"actor": "alice", "session": "s", "url": target.URL})
	if !isErr || !strings.Contains(out, "sandbox traffic replay blocked") || targetHits.Load() != 0 {
		t.Fatalf("out-of-scope replay: error=%v out=%q hits=%d", isErr, out, targetHits.Load())
	}

	proxy, proxyHits := canaryServer(t, "127.0.0.1", nil)
	f.server.m.globalProxy = proxy.URL
	ctx := agent.WithRunInfo(proxyDNSCtx(map[string][]string{"ok.allowed.example": {"203.0.113.10"}}), agent.RunInfo{TaskID: 40})
	out, isErr = f.call(t, ctx, map[string]any{"actor": "alice", "session": "s", "url": "http://ok.allowed.example/replay"})
	if isErr || !strings.Contains(out, `"exchange_id"`) || proxyHits.Load() != 1 || targetHits.Load() != 0 {
		t.Fatalf("global-proxy sandbox replay: error=%v out=%q proxy=%d target=%d", isErr, out, proxyHits.Load(), targetHits.Load())
	}
}

func TestTrafficReplayAssessmentIdentityAndEvidence(t *testing.T) {
	previous := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(previous) })
	egress.SetProfile(egress.Profile{Name: "off"})
	f := newReplayTestFixture(t)
	srv, requests := observeReplayRequests(t, "ok")
	ctx := agent.WithRunInfo(assessmentTaskContext(t, "42", "FS-17", srv.URL), agent.RunInfo{TaskID: 42})
	out, isErr := f.call(t, ctx, map[string]any{"actor": "alice", "session": "s", "url": srv.URL})
	if isErr {
		t.Fatalf("assessment replay: %s", out)
	}
	got := requests()
	if len(got) != 1 || got[0].Header.Get("User-Agent") != assessmentTestUA {
		t.Fatalf("assessment identity missing from replay: %+v", got)
	}
	rawRequest, _, err := f.store.Get(replayResultID(t, out))
	if err != nil || !strings.Contains(rawRequest, "User-Agent: "+assessmentTestUA) {
		t.Fatalf("assessment identity missing from evidence: %v\n%s", err, rawRequest)
	}
}

func TestTrafficReplayMetadataSeeded(t *testing.T) {
	tool := trafficReplayToolMeta()
	if tool.Name() != replayToolName || tool.InputSchema()["properties"] == nil {
		t.Fatalf("replay seed metadata is incomplete: %q %+v", tool.Name(), tool.InputSchema())
	}
}
