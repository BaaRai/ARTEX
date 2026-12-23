package chatbridge

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/notify"
	"github.com/gorilla/websocket"
)

const testDiscordToken = "MTIzNDU2Nzg5MDEy.Gabcde.abcdefghijklmnopqrstuvwxyz0123456789"

// fakeDiscord serves the REST API and the gateway of one bot.
type fakeDiscord struct {
	t       *testing.T
	token   string
	gateway *fakeDiscordGateway

	mu     sync.Mutex
	calls  []string
	bodies map[string]map[string]any
	auth   []string
	agents []string
}

func newFakeDiscord(t *testing.T) (*fakeDiscord, map[string]any) {
	t.Helper()
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	stopDiscordSessions(t)
	f := &fakeDiscord{
		t:       t,
		token:   testDiscordToken,
		bodies:  map[string]map[string]any{},
		gateway: newFakeDiscordGateway(t),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v10/users/@me", func(w http.ResponseWriter, r *http.Request) {
		f.record(r, "identity", nil)
		writeJSONTest(w, map[string]any{"id": "42", "username": "artex-bot", "global_name": "ARTEX Bot"})
	})
	mux.HandleFunc("/api/v10/gateway/bot", func(w http.ResponseWriter, r *http.Request) {
		f.record(r, "gateway", nil)
		writeJSONTest(w, map[string]any{"url": f.gateway.wsURL()})
	})
	mux.HandleFunc("/api/v10/channels/", func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v10/channels/"), "/")
		if len(parts) == 2 && parts[1] == "messages" && r.Method == http.MethodPost {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.record(r, "send:"+parts[0], body)
			writeJSONTest(w, map[string]any{"id": "9001"})
			return
		}
		if len(parts) == 3 && parts[1] == "messages" && r.Method == http.MethodPatch {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.record(r, "edit:"+parts[0]+":"+parts[2], body)
			writeJSONTest(w, map[string]any{"id": parts[2]})
			return
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("/api/v10/interactions/", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.record(r, "interaction:"+r.URL.Path, body)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/api/v10/webhooks/", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.record(r, "interaction:"+r.URL.Path, body)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/gateway", f.gateway.serveHTTP)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	f.gateway.attach(srv)
	return f, map[string]any{"bot_token": f.token, "base_url": srv.URL + "/api/v10"}
}

func (f *fakeDiscord) record(r *http.Request, call string, body map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	f.agents = append(f.agents, r.Header.Get("User-Agent"))
	if body != nil {
		f.bodies[call] = body
	}
}

func (f *fakeDiscord) body(t *testing.T, call string) map[string]any {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	body, ok := f.bodies[call]
	if !ok {
		t.Fatalf("no %s call recorded, saw %v", call, f.calls)
	}
	return body
}

func (f *fakeDiscord) authOK() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range f.auth {
		if a != "Bot "+f.token {
			return false
		}
	}
	return len(f.auth) > 0
}

func (f *fakeDiscord) userAgentOK() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ua := range f.agents {
		if !strings.HasPrefix(ua, "DiscordBot (http") {
			return false
		}
	}
	return len(f.agents) > 0
}

func (f *fakeDiscord) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeDiscord) lastAuth() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.auth) == 0 {
		return ""
	}
	return f.auth[len(f.auth)-1]
}

func writeJSONTest(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// fakeDiscordGateway accepts one gateway connection, answers identify and
// heartbeats, and lets a test push dispatch events.
type fakeDiscordGateway struct {
	t          *testing.T
	upgrader   websocket.Upgrader
	identified chan struct{}
	identify   chan map[string]any
	once       sync.Once

	mu   sync.Mutex
	conn *websocket.Conn
	base string
}

func newFakeDiscordGateway(t *testing.T) *fakeDiscordGateway {
	return &fakeDiscordGateway{
		t:          t,
		upgrader:   websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }},
		identified: make(chan struct{}),
		identify:   make(chan map[string]any, 4),
	}
}

func (g *fakeDiscordGateway) attach(srv *httptest.Server) {
	g.mu.Lock()
	g.base = "ws" + strings.TrimPrefix(srv.URL, "http")
	g.mu.Unlock()
}

func (g *fakeDiscordGateway) wsURL() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.base + "/gateway"
}

func (g *fakeDiscordGateway) writeJSON(v any) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.conn == nil {
		return context.Canceled
	}
	return g.conn.WriteJSON(v)
}

func (g *fakeDiscordGateway) serveHTTP(w http.ResponseWriter, r *http.Request) {
	ws, err := g.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	g.mu.Lock()
	g.conn = ws
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.conn = nil
		g.mu.Unlock()
		_ = ws.Close()
	}()
	if err := g.writeJSON(map[string]any{"op": 10, "d": map[string]any{"heartbeat_interval": 60000}}); err != nil {
		return
	}
	for {
		var pkt map[string]any
		if err := ws.ReadJSON(&pkt); err != nil {
			return
		}
		op, _ := pkt["op"].(float64)
		switch int(op) {
		case 2: // identify
			if d, ok := pkt["d"].(map[string]any); ok {
				select {
				case g.identify <- d:
				default:
				}
			}
			_ = g.writeJSON(map[string]any{
				"op": 0, "s": 1, "t": "READY",
				"d": map[string]any{"session_id": "session-1", "user": map[string]any{"id": "42", "username": "artex-bot"}},
			})
			g.once.Do(func() { close(g.identified) })
		case 6: // resume
			_ = g.writeJSON(map[string]any{"op": 0, "s": 2, "t": "RESUMED", "d": map[string]any{}})
		case 1: // heartbeat
			_ = g.writeJSON(map[string]any{"op": 11})
		}
	}
}

func (g *fakeDiscordGateway) send(t *testing.T, v any) {
	t.Helper()
	if err := g.writeJSON(v); err != nil {
		t.Fatalf("send gateway event: %v", err)
	}
}

func stopDiscordSessions(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		discordSessions.mu.Lock()
		sessions := make([]*discordSession, 0, len(discordSessions.sessions))
		for k, s := range discordSessions.sessions {
			sessions = append(sessions, s)
			delete(discordSessions.sessions, k)
		}
		discordSessions.blocked = false
		discordSessions.activeKey = ""
		discordSessions.activeVersion = 0
		discordSessions.access = Access{}
		discordSessions.accessSet = false
		discordSessions.accessVersion = 0
		discordSessions.mu.Unlock()
		for _, s := range sessions {
			s.cancel()
			select {
			case <-s.done:
			case <-time.After(3 * time.Second):
				t.Errorf("discord session did not stop")
			}
		}
	})
}

func TestDiscordValidate(t *testing.T) {
	tr := discordTransport{}
	cases := map[string]map[string]any{
		"missing token":    {},
		"malformed token":  {"bot_token": "not-a-token"},
		"header injection": {"bot_token": "abc.def.ghi\r\nX-Evil: 1"},
		"bad base url":     {"bot_token": testDiscordToken, "base_url": "ftp://example.com"},
	}
	for name, cfg := range cases {
		if err := tr.Validate(cfg); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if err := tr.Validate(map[string]any{"bot_token": testDiscordToken}); err != nil {
		t.Fatalf("valid config refused: %v", err)
	}
	// The token shape from Discord's authentication documentation, assembled
	// at runtime so secret scanners do not mistake the example for a credential.
	docToken := "MTk4NjIyNDgzNDcxOTI1MjQ4" + "." + "Cl2FMQ" + "." + "ZnCjm1XVW7vRze4b7Cq" + "4se7kKWs"
	if err := tr.Validate(map[string]any{"bot_token": docToken}); err != nil {
		t.Fatalf("documented token shape refused: %v", err)
	}
	if err := tr.Validate(map[string]any{"bot_token": testDiscordToken, "base_url": "https://discord.example.com/api/v10"}); err != nil {
		t.Fatalf("https base_url refused: %v", err)
	}
}

func TestDiscordValidateRequiresHTTPS(t *testing.T) {
	tr := discordTransport{}
	cfg := map[string]any{"bot_token": testDiscordToken, "base_url": "http://discord.example.com"}
	t.Setenv(notify.AllowLocalTargetsEnv, "")
	if err := tr.Validate(cfg); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("plain http base_url: err = %v, want an https error", err)
	}
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	if err := tr.Validate(cfg); err == nil {
		t.Fatal("remote plain http base_url accepted with the local opt-in")
	}
	cfg["base_url"] = "http://127.0.0.1:8080"
	if err := tr.Validate(cfg); err != nil {
		t.Fatalf("loopback http with the local opt-in: %v", err)
	}
}

func TestDiscordIdentity(t *testing.T) {
	_, cfg := newFakeDiscord(t)
	tr := discordTransport{}
	me, err := tr.Identity(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if me.ID != "42" || me.UserName != "artex-bot" || me.Name != "ARTEX Bot" {
		t.Fatalf("identity = %+v", me)
	}
}

func TestDiscordIdentityRedactsToken(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSONTest(w, map[string]any{
			"id":          "42",
			"username":    "bot-" + testDiscordToken,
			"global_name": "name-" + testDiscordToken,
		})
	}))
	t.Cleanup(srv.Close)
	tr := discordTransport{}
	me, err := tr.Identity(context.Background(), map[string]any{"bot_token": testDiscordToken, "base_url": srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	for field, value := range map[string]string{"id": me.ID, "username": me.UserName, "name": me.Name} {
		if strings.Contains(value, testDiscordToken) {
			t.Fatalf("identity %s echoed the token: %q", field, value)
		}
	}
	if !strings.Contains(me.UserName, "[redacted]") || !strings.Contains(me.Name, "[redacted]") {
		t.Fatalf("identity did not redact the token: %+v", me)
	}
}

func TestDiscordSend(t *testing.T) {
	f, cfg := newFakeDiscord(t)
	tr := discordTransport{}
	long := strings.Repeat("é", discordTextLimit+50)
	if err := tr.Send(context.Background(), cfg, "123456789012345678", long); err != nil {
		t.Fatal(err)
	}
	body := f.body(t, "send:123456789012345678")
	content, _ := body["content"].(string)
	if n := len([]rune(content)); n != discordTextLimit {
		t.Fatalf("content is %d runes, want %d", n, discordTextLimit)
	}
	if !strings.HasSuffix(content, "…") {
		t.Fatalf("truncated content does not end in an ellipsis")
	}
	mentions, _ := body["allowed_mentions"].(map[string]any)
	if parse, _ := mentions["parse"].([]any); len(parse) != 0 {
		t.Fatalf("allowed_mentions = %#v, want no parsed mentions", body["allowed_mentions"])
	}
	if !f.authOK() {
		t.Fatalf("requests did not carry the bot token: %v", f.auth)
	}
	if !f.userAgentOK() {
		t.Fatalf("requests did not carry a DiscordBot User-Agent: %v", f.agents)
	}
	if err := tr.Send(context.Background(), cfg, "not-a-snowflake", "x"); err == nil {
		t.Fatal("invalid channel id accepted")
	}
}

func TestDiscordSendButtonsAndEdit(t *testing.T) {
	f, cfg := newFakeDiscord(t)
	tr := discordTransport{}
	id, err := tr.SendButtons(context.Background(), cfg, "123", "Approve?", [][]Button{{{Text: "Allow", Data: "ap:1:a"}, {Text: "Block", Data: "ap:1:d"}}})
	if err != nil {
		t.Fatal(err)
	}
	if id != "9001" {
		t.Fatalf("message id = %q", id)
	}
	body := f.body(t, "send:123")
	rows, _ := body["components"].([]any)
	if len(rows) != 1 {
		t.Fatalf("components = %#v", body["components"])
	}
	row, _ := rows[0].(map[string]any)
	buttons, _ := row["components"].([]any)
	first, _ := buttons[0].(map[string]any)
	if first["custom_id"] != "ap:1:a" || first["label"] != "Allow" {
		t.Fatalf("button = %#v", first)
	}
	if err := tr.EditText(context.Background(), cfg, "123", "9001", "done"); err != nil {
		t.Fatal(err)
	}
	edit := f.body(t, "edit:123:9001")
	if edit["content"] != "done" {
		t.Fatalf("edit content = %#v", edit["content"])
	}
	if components, ok := edit["components"].([]any); !ok || len(components) != 0 {
		t.Fatalf("edit did not remove components: %#v", edit["components"])
	}
	if _, err := tr.SendButtons(context.Background(), cfg, "123", "x", [][]Button{{{Text: "x", Data: strings.Repeat("d", 101)}}}); err == nil {
		t.Fatal("oversized custom_id accepted")
	}
}

func TestDiscordSendButtonDeliveryClassification(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	tr := discordTransport{}
	rows := [][]Button{{{Text: "Allow", Data: "ap:n:a"}}}
	cfgFor := func(base string) map[string]any {
		return map[string]any{"bot_token": testDiscordToken, "base_url": base + "/api/v10"}
	}

	t.Run("HTTP error responses are ambiguous", func(t *testing.T) {
		for _, status := range []int{400, 401, 403, 429, 500, 502} {
			t.Run(http.StatusText(status), func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(status)
					_, _ = w.Write([]byte(`{"message":"no"}`))
				}))
				defer srv.Close()
				_, err := tr.SendButtons(context.Background(), cfgFor(srv.URL), "123", "Approve?", rows)
				if err == nil || DeliveryRetryable(err) {
					t.Fatalf("SendButtons error = %v, want an ambiguous outcome", err)
				}
			})
		}
	})

	t.Run("lost response is ambiguous", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Errorf("hijack: %v", err)
				return
			}
			defer conn.Close()
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{"))
		}))
		defer srv.Close()
		_, err := tr.SendButtons(context.Background(), cfgFor(srv.URL), "123", "Approve?", rows)
		if err == nil || DeliveryRetryable(err) {
			t.Fatalf("SendButtons error = %v, want an ambiguous outcome", err)
		}
	})

	t.Run("dropped connection is ambiguous", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Errorf("hijack: %v", err)
				return
			}
			_ = conn.Close()
		}))
		defer srv.Close()
		_, err := tr.SendButtons(context.Background(), cfgFor(srv.URL), "123", "Approve?", rows)
		if err == nil || DeliveryRetryable(err) {
			t.Fatalf("SendButtons error = %v, want an ambiguous outcome", err)
		}
	})

	t.Run("missing message id is ambiguous", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSONTest(w, map[string]any{})
		}))
		defer srv.Close()
		_, err := tr.SendButtons(context.Background(), cfgFor(srv.URL), "123", "Approve?", rows)
		if err == nil || DeliveryRetryable(err) {
			t.Fatalf("SendButtons error = %v, want an ambiguous outcome", err)
		}
	})

	t.Run("request never sent is definite", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		base := srv.URL
		srv.Close()
		_, err := tr.SendButtons(context.Background(), cfgFor(base), "123", "Approve?", rows)
		if err == nil || !DeliveryRetryable(err) {
			t.Fatalf("SendButtons error = %v, want a definite failure", err)
		}
	})
}

func TestDiscordAnswerCallback(t *testing.T) {
	f, cfg := newFakeDiscord(t)
	tr := discordTransport{}
	if err := tr.AnswerCallback(context.Background(), cfg, "77|interaction-token", "Allowed"); err != nil {
		t.Fatal(err)
	}
	body := f.body(t, "interaction:/api/v10/interactions/77/interaction-token/callback")
	if int(body["type"].(float64)) != discordInteractionReply {
		t.Fatalf("type = %#v", body["type"])
	}
	data, _ := body["data"].(map[string]any)
	if data["content"] != "Allowed" || int(data["flags"].(float64)) != discordEphemeralFlag {
		t.Fatalf("callback data = %#v", data)
	}
	if err := tr.AnswerCallback(context.Background(), cfg, "77|interaction-token", ""); err != nil {
		t.Fatal(err)
	}
	if body = f.body(t, "interaction:/api/v10/interactions/77/interaction-token/callback"); int(body["type"].(float64)) != discordInteractionUpdate {
		t.Fatalf("ack type = %#v", body["type"])
	}
	if err := tr.AnswerCallback(context.Background(), cfg, "bad", ""); err == nil {
		t.Fatal("malformed callback id accepted")
	}
}

func TestDiscordDeferredAnswerCallback(t *testing.T) {
	f, cfg := newFakeDiscord(t)
	tr := discordTransport{}
	// A follow-up is authorized by the interaction token in the path, so it
	// still works when the poll's bot token has since been replaced.
	cfg["bot_token"] = "rotated-token"
	deferred := "77|interaction-token|42|" + discordDeferredMarker
	before := f.callCount()
	if err := tr.AnswerCallback(context.Background(), cfg, deferred, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.callCount(); got != before {
		t.Fatalf("empty deferred answer made %d API calls, want 0", got-before)
	}
	if err := tr.AnswerCallback(context.Background(), cfg, deferred, "Not allowed"); err != nil {
		t.Fatal(err)
	}
	body := f.body(t, "interaction:/api/v10/webhooks/42/interaction-token")
	if body["content"] != "Not allowed" || int(body["flags"].(float64)) != discordEphemeralFlag {
		t.Fatalf("follow-up body = %#v", body)
	}
	if auth := f.lastAuth(); auth != "" {
		t.Fatalf("follow-up sent Authorization %q, want interaction-token auth only", auth)
	}
}

func TestDiscordErrorRedactsToken(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": "echo " + testDiscordToken})
	}))
	t.Cleanup(srv.Close)
	err := discordAPICall(context.Background(), srv.URL, testDiscordToken, "test", http.MethodGet, "/echo", nil, nil)
	if err == nil {
		t.Fatal("expected an API error")
	}
	if strings.Contains(err.Error(), testDiscordToken) || !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("error did not redact the token: %v", err)
	}
}

func TestDiscordErrorRedactsTokenBeforeTruncating(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	// The token begins inside OneLine's 200-rune window but ends outside it.
	// Redacting after truncation would leave the visible token prefix behind.
	prefix := "echo " + strings.Repeat("x", 180) + " "
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": prefix + testDiscordToken})
	}))
	t.Cleanup(srv.Close)
	err := discordAPICall(context.Background(), srv.URL, testDiscordToken, "test", http.MethodGet, "/echo", nil, nil)
	if err == nil {
		t.Fatal("expected an API error")
	}
	if strings.Contains(err.Error(), testDiscordToken[:16]) || !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("error retained a truncated token fragment: %v", err)
	}

	// The raw-body fallback must redact before truncating as well.
	raw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(prefix + testDiscordToken))
	}))
	t.Cleanup(raw.Close)
	err = discordAPICall(context.Background(), raw.URL, testDiscordToken, "test", http.MethodGet, "/echo", nil, nil)
	if err == nil {
		t.Fatal("expected a raw-body API error")
	}
	if strings.Contains(err.Error(), testDiscordToken[:16]) || !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("raw-body error retained a truncated token fragment: %v", err)
	}
}

func TestRedactDiscordSecretsEscapedForms(t *testing.T) {
	secret := "token/with space"
	for _, echoed := range []string{secret, "token%2Fwith%20space", "token%2Fwith+space"} {
		if got := redactDiscordSecrets("echo "+echoed, secret); strings.Contains(got, echoed) || !strings.Contains(got, "[redacted]") {
			t.Fatalf("redactDiscordSecrets(%q) = %q", echoed, got)
		}
	}
}

func TestDiscordPollRetainsPendingUntilAcknowledged(t *testing.T) {
	s := newDiscordSession("token", "base")
	s.ready = true
	s.events = []Update{{ChatID: "one"}, {ChatID: "two"}}
	first, err := s.poll(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 2 || first[0].ID == 0 || first[1].ID <= first[0].ID {
		t.Fatalf("first batch = %+v", first)
	}
	second, err := s.poll(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != 2 || second[0].ID != first[0].ID || second[1].ID != first[1].ID {
		t.Fatalf("unacknowledged batch changed: first=%+v second=%+v", first, second)
	}
	s.enqueue(Update{ChatID: "three"})
	third, err := s.poll(context.Background(), first[1].ID+1)
	if err != nil {
		t.Fatal(err)
	}
	if len(third) != 1 || third[0].ChatID != "three" || third[0].ID <= first[1].ID {
		t.Fatalf("batch after acknowledgement = %+v", third)
	}
}

func TestDiscordQueueProtectsAcknowledgedPresses(t *testing.T) {
	s := newDiscordSession("token", "base")
	for i := 0; i < discordEventBuffer; i++ {
		s.enqueue(Update{ChatID: "spam"})
	}
	s.enqueue(Update{ChatID: "approval", CallbackID: "press"})
	if len(s.events) != discordEventBuffer {
		t.Fatalf("queue length = %d, want %d", len(s.events), discordEventBuffer)
	}
	if last := s.events[len(s.events)-1]; last.ChatID != "approval" || last.CallbackID == "" {
		t.Fatalf("press was not queued: %+v", last)
	}
	// A later message flood must not evict the acknowledged press.
	for i := 0; i < discordEventBuffer; i++ {
		s.enqueue(Update{ChatID: "more-spam"})
	}
	found := false
	for _, u := range s.events {
		found = found || u.CallbackID == "press"
	}
	if !found {
		t.Fatal("ordinary messages evicted an acknowledged press")
	}

	onlyPresses := newDiscordSession("token", "base")
	for i := 0; i < discordEventBuffer; i++ {
		onlyPresses.enqueue(Update{ChatID: "approval", CallbackID: "press"})
	}
	onlyPresses.enqueue(Update{ChatID: "spam"})
	for _, u := range onlyPresses.events {
		if u.CallbackID == "" {
			t.Fatal("an ordinary message displaced a press in a full press queue")
		}
	}
	if onlyPresses.tryReserveCallback(Update{}) {
		t.Fatal("a full press queue admitted another acknowledged press")
	}
	if len(onlyPresses.events) != discordEventBuffer {
		t.Fatalf("full press queue length changed to %d", len(onlyPresses.events))
	}

	// A reservation makes room by dropping ordinary traffic, then keeps the
	// slot until the acknowledged press is enqueued.
	reserved := newDiscordSession("token", "base")
	for i := 0; i < discordEventBuffer-1; i++ {
		reserved.enqueue(Update{ChatID: "approval", CallbackID: "press"})
	}
	reserved.enqueue(Update{ChatID: "spam"})
	if !reserved.tryReserveCallback(Update{}) {
		t.Fatal("could not reserve a slot by dropping ordinary traffic")
	}
	reserved.enqueue(Update{ChatID: "other"})
	if len(reserved.events) != discordEventBuffer-1 {
		t.Fatalf("ordinary traffic consumed a reserved slot: %d events", len(reserved.events))
	}
	reserved.enqueueReserved(Update{ChatID: "approval", CallbackID: "new-press"})
	if len(reserved.events) != discordEventBuffer {
		t.Fatalf("reserved press was not enqueued: %d events", len(reserved.events))
	}
	if last := reserved.events[len(reserved.events)-1]; last.CallbackID != "new-press" {
		t.Fatalf("last event = %+v, want the reserved press", last)
	}
}

func TestDiscordQueueAdmissionProtectsAllowedChats(t *testing.T) {
	s := newDiscordSession("token", "base")
	s.access = Access{Chats: []string{"allowed"}, Users: []string{"u"}}
	s.accessSet = true
	for i := 0; i < discordEventBuffer; i++ {
		s.enqueue(Update{ChatID: "allowed", ChatType: ChatTypePrivate, Text: "/tasks"})
	}
	// Traffic from a channel the bot can read but ARTEX does not serve must
	// not displace an allowlisted command.
	s.enqueue(Update{ChatID: "random", ChatType: ChatTypePrivate, Text: "spam"})
	if len(s.events) != discordEventBuffer {
		t.Fatalf("queue length = %d, want %d", len(s.events), discordEventBuffer)
	}
	for _, u := range s.events {
		if u.ChatID != "allowed" {
			t.Fatalf("unallowlisted traffic displaced allowlisted work: %+v", u)
		}
	}
	// Allowlisted work may reclaim a slot held by unallowlisted traffic.
	s.events[0] = Update{ChatID: "random", ChatType: ChatTypePrivate, Text: "spam"}
	s.enqueue(Update{ChatID: "allowed", ChatType: ChatTypePrivate, Text: "/new"})
	if last := s.events[len(s.events)-1]; last.ChatID != "allowed" || last.Text != "/new" {
		t.Fatalf("allowlisted command did not reclaim a slot: %+v", last)
	}
	for _, u := range s.events {
		if u.ChatID == "random" {
			t.Fatal("allowlisted command left unallowlisted traffic in the full queue")
		}
	}
	// An unallowlisted press cannot reserve a slot by evicting allowed work.
	if s.tryReserveCallback(Update{ChatID: "random", ChatType: ChatTypePrivate}) {
		t.Fatal("unallowlisted press reserved a slot in a full allowlisted queue")
	}
}

func TestDiscordPressAccessCheckedBeforeReservation(t *testing.T) {
	f, cfg := newFakeDiscord(t)
	s := newDiscordSession(f.token, discordBaseURL(cfg))
	s.access = Access{Chats: []string{"allowed"}, Users: []string{"u"}}
	s.accessSet = true

	// The queue is below capacity. A press from a chat the allowlist does not
	// serve must be refused without taking a reservation or an event slot.
	s.acknowledgeAndEnqueue(Update{
		ChatID: "random", ChatType: ChatTypePrivate, UserID: "u", CallbackID: "press",
	}, "88", "interaction-token", "42")
	if s.reserved != 0 || len(s.events) != 0 {
		t.Fatalf("refused press consumed queue capacity: reserved=%d events=%d", s.reserved, len(s.events))
	}
	body := f.body(t, "interaction:/api/v10/interactions/88/interaction-token/callback")
	if int(body["type"].(float64)) != discordInteractionReply {
		t.Fatalf("refusal response type = %#v, want an ephemeral reply", body["type"])
	}
	data, _ := body["data"].(map[string]any)
	if data["content"] != "This chat is not allowed to use this ARTEX bot." || int(data["flags"].(float64)) != discordEphemeralFlag {
		t.Fatalf("refusal response = %#v", body)
	}

	// A member who is not on the user allowlist gets the same refusal text as
	// Router.RouteCallback, and also consumes no capacity.
	s.acknowledgeAndEnqueue(Update{
		ChatID: "allowed", ChatType: "guild", UserID: "intruder", CallbackID: "press",
	}, "89", "interaction-token-2", "42")
	if s.reserved != 0 || len(s.events) != 0 {
		t.Fatalf("group refusal consumed queue capacity: reserved=%d events=%d", s.reserved, len(s.events))
	}
	body = f.body(t, "interaction:/api/v10/interactions/89/interaction-token-2/callback")
	data, _ = body["data"].(map[string]any)
	if data["content"] != "You are not allowed to use this ARTEX bot in this group. Your user ID is intruder." {
		t.Fatalf("group refusal response = %#v", body)
	}

	// An authorized press still reserves, acknowledges and enters the queue.
	s.acknowledgeAndEnqueue(Update{
		ChatID: "allowed", ChatType: "guild", UserID: "u", CallbackID: "press",
	}, "90", "interaction-token-3", "42")
	if s.reserved != 0 || len(s.events) != 1 {
		t.Fatalf("allowed press: reserved=%d events=%d, want 0 and 1", s.reserved, len(s.events))
	}
	if got := s.events[0].CallbackID; got != "90|interaction-token-3|42|"+discordDeferredMarker {
		t.Fatalf("allowed press callback id = %q", got)
	}
	body = f.body(t, "interaction:/api/v10/interactions/90/interaction-token-3/callback")
	if int(body["type"].(float64)) != discordInteractionUpdate {
		t.Fatalf("allowed press response type = %#v, want a deferred update", body["type"])
	}
}

func TestDiscordRefusedPressDoesNotEvictAllowedWork(t *testing.T) {
	s := newDiscordSession("token", "base")
	s.access = Access{Chats: []string{"allowed"}, Users: []string{"u"}}
	s.accessSet = true
	for i := 0; i < discordEventBuffer-1; i++ {
		text := "/tasks"
		if i == 0 {
			text = "/first"
		}
		s.enqueue(Update{ChatID: "allowed", ChatType: ChatTypePrivate, UserID: "u", Text: text})
	}

	// Below capacity, the old code reserved a slot for this press. The next
	// allowed command then found the buffer full and evicted an allowed command
	// instead of the press, which reservations protect from eviction.
	if text, ok := s.reserveCallback(Update{ChatID: "random", ChatType: ChatTypePrivate, UserID: "u"}); ok || text == "" {
		t.Fatalf("unallowlisted press reservation = %q, %v; want refusal", text, ok)
	}
	if s.reserved != 0 || len(s.events) != discordEventBuffer-1 {
		t.Fatalf("refused press changed the queue: reserved=%d events=%d", s.reserved, len(s.events))
	}
	s.enqueue(Update{ChatID: "allowed", ChatType: ChatTypePrivate, UserID: "u", Text: "/new"})
	if s.reserved != 0 || len(s.events) != discordEventBuffer {
		t.Fatalf("allowed command did not use the free slot: reserved=%d events=%d", s.reserved, len(s.events))
	}
	if s.events[0].Text != "/first" {
		t.Fatalf("allowed command was evicted: first event = %+v", s.events[0])
	}
}

func TestDiscordAccessSnapshotVersion(t *testing.T) {
	s := newDiscordSession("token", "base")
	s.setAccess(Access{Chats: []string{"new"}}, 2)

	// A poll that read the row before the save must not restore the old
	// allowlist over the save's immediate update.
	s.applyAccess(WithAccessVersion(context.Background(), Access{Chats: []string{"old"}}, 1))
	s.mu.Lock()
	got := append([]string(nil), s.access.Chats...)
	s.mu.Unlock()
	if len(got) != 1 || got[0] != "new" {
		t.Fatalf("stale poll replaced the saved allowlist: %v", got)
	}

	// A poll from the newer row refreshes the snapshot normally.
	s.applyAccess(WithAccessVersion(context.Background(), Access{Chats: []string{"newer"}}, 3))
	s.mu.Lock()
	got = append([]string(nil), s.access.Chats...)
	s.mu.Unlock()
	if len(got) != 1 || got[0] != "newer" {
		t.Fatalf("new poll did not refresh the allowlist: %v", got)
	}

	// Unversioned contexts keep their historical apply-always behavior.
	s.applyAccess(WithAccess(context.Background(), Access{Chats: []string{"unversioned"}}))
	s.mu.Lock()
	got = append([]string(nil), s.access.Chats...)
	s.mu.Unlock()
	if len(got) != 1 || got[0] != "unversioned" {
		t.Fatalf("unversioned context did not apply: %v", got)
	}
}

func TestDiscordManagerSetAccessUpdatesRunningSessions(t *testing.T) {
	m := &discordSessionManager{sessions: map[string]*discordSession{}}
	s := newDiscordSession("token", "base")
	m.sessions["x"] = s

	m.setAccess([]string{"new"}, []string{"u"}, 2)
	s.mu.Lock()
	access, set, version := s.access, s.accessSet, s.accessVersion
	s.mu.Unlock()
	if !set || version != 2 || len(access.Chats) != 1 || access.Chats[0] != "new" || len(access.Users) != 1 || access.Users[0] != "u" {
		t.Fatalf("running session access = %+v, set=%v version=%d", access, set, version)
	}

	m.setAccess([]string{"stale"}, nil, 1)
	s.mu.Lock()
	got := append([]string(nil), s.access.Chats...)
	s.mu.Unlock()
	if len(got) != 1 || got[0] != "new" {
		t.Fatalf("stale save replaced newer access: %v", got)
	}
}

func TestDiscordResumeFallbackAfterBoundedFailures(t *testing.T) {
	s := newDiscordSession("token", "base")
	s.session, s.resume, s.sequence = "session-1", "wss://gateway.discord.gg/resume", 7
	s.events = []Update{{ChatID: "queued"}}
	s.pending = []Update{{ID: 1}}
	for i := 0; i < discordResumeAttempts; i++ {
		s.beginConnect()
		s.mu.Lock()
		s.resumeAttempt = true // gatewayURL selected the resume URL
		s.mu.Unlock()
		s.finishConnect()
	}
	if s.session != "" || s.resume != "" || s.sequence != 0 {
		t.Fatalf("resume state survived %d failed attempts: session=%q resume=%q sequence=%d", discordResumeAttempts, s.session, s.resume, s.sequence)
	}
	if len(s.events) != 1 || len(s.pending) != 1 {
		t.Fatalf("fallback dropped queued work: events=%d pending=%d", len(s.events), len(s.pending))
	}

	s.session, s.resume, s.sequence = "session-2", "wss://gateway.discord.gg/resume", 9
	s.resumeFailures = discordResumeAttempts - 1
	s.beginConnect()
	s.mu.Lock()
	s.resumeAttempt, s.resumeOK = true, true
	s.mu.Unlock()
	s.finishConnect()
	if s.session != "session-2" || s.resumeFailures != 0 {
		t.Fatalf("successful resume did not reset fallback: session=%q failures=%d", s.session, s.resumeFailures)
	}
}

func TestDiscordPrepareSessionKeepsConnection(t *testing.T) {
	m := &discordSessionManager{sessions: map[string]*discordSession{}}
	cfg := map[string]any{"bot_token": "token", "base_url": "https://discord.example/api/v10"}
	key := discordSessionKey(cfg)
	s := newDiscordSession("token", discordBaseURL(cfg))
	s.events = []Update{{ChatID: "queued"}}
	m.sessions[key] = s

	m.prepare(map[string]any{"bot_token": "token", "base_url": "https://discord.example/api/v10", "allowed_chats": []string{}}, 1)
	if m.sessions[key] != s {
		t.Fatal("an unchanged connection replaced its gateway session")
	}
	select {
	case <-s.ctx.Done():
		t.Fatal("an unchanged connection stopped its gateway session")
	default:
	}
	if len(s.events) != 1 {
		t.Fatal("an unchanged connection lost queued events")
	}

	m.prepare(map[string]any{"bot_token": "new-token", "base_url": "https://discord.example/api/v10"}, 2)
	if len(m.sessions) != 0 {
		t.Fatalf("a replaced connection left %d session(s) running", len(m.sessions))
	}
	select {
	case <-s.ctx.Done():
	default:
		t.Fatal("a replaced connection did not stop the old gateway")
	}
}

func TestDiscordSessionStopAll(t *testing.T) {
	m := &discordSessionManager{sessions: map[string]*discordSession{}}
	s := newDiscordSession("token", "base")
	s.events = []Update{{ChatID: "queued"}}
	s.pending = []Update{{ID: 1}}
	m.sessions["x"] = s
	m.stopAll()
	if len(m.sessions) != 0 {
		t.Fatalf("sessions left after stop: %d", len(m.sessions))
	}
	select {
	case <-s.ctx.Done():
	default:
		t.Fatal("session context was not cancelled")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.events) != 0 || len(s.pending) != 0 {
		t.Fatalf("stopped session retained work: events=%d pending=%d", len(s.events), len(s.pending))
	}
}

func TestDiscordSessionStopBlocksUntilEnable(t *testing.T) {
	_, cfg := newFakeDiscord(t)
	m := &discordSessionManager{sessions: map[string]*discordSession{}}
	m.stopAll()
	if s := m.get(cfg); s != nil {
		t.Fatal("a stale poll created a gateway session while the bridge was off")
	}
	// A runner may have read the enabled row before the disable save. Its
	// ordinary reconciliation must not undo the save's block.
	m.prepare(cfg, 1)
	if s := m.get(cfg); s != nil {
		t.Fatal("a stale runner prepare reopened the disabled gateway")
	}
	m.enable(cfg, 1)
	s := m.get(cfg)
	if s == nil {
		t.Fatal("the enable save did not allow a gateway session")
	}
	// A runner that read the old disabled row can observe it after the
	// enable save. Its cleanup must not block the next enabled poll.
	m.haltAll()
	if m.blocked {
		t.Fatal("a stale runner observation re-blocked the enabled gateway")
	}
	select {
	case <-s.done:
	case <-time.After(3 * time.Second):
		t.Fatal("halted gateway session did not stop")
	}
	s = m.get(cfg)
	if s == nil {
		t.Fatal("the enabled gateway did not recover from a stale runner observation")
	}
	m.stopAll()
	select {
	case <-s.done:
	case <-time.After(3 * time.Second):
		t.Fatal("gateway session did not stop")
	}
}

func TestDiscordSessionRejectsSupersededConnection(t *testing.T) {
	_, cfgA := newFakeDiscord(t)
	cfgB := map[string]any{
		"bot_token": "MTIzNDU2Nzg5MDEy.Gabcde.abcdefghijklmnopqrstuvwxyz012345",
		"base_url":  cfgA["base_url"],
	}
	m := &discordSessionManager{sessions: map[string]*discordSession{}}
	m.enable(cfgA, 1)
	m.enable(cfgB, 2)

	// A runner that read A before save B must not reopen A or disturb the
	// activated B session.
	m.prepare(cfgA, 1)
	if m.activeKey != discordSessionKey(cfgB) {
		t.Fatalf("stale prepare changed the active connection to %q", m.activeKey)
	}
	if s := m.get(cfgA); s != nil {
		t.Fatal("a superseded connection was admitted after the replacement save")
	}
	s := m.get(cfgB)
	if s == nil {
		t.Fatal("the activated connection was not admitted")
	}
	m.prepare(cfgA, 1)
	select {
	case <-s.ctx.Done():
		t.Fatal("a stale prepare stopped the activated connection")
	default:
	}
	m.stopAll()
	select {
	case <-s.done:
	case <-time.After(3 * time.Second):
		t.Fatal("gateway session did not stop")
	}
}

func TestDiscordDisableRejectsOlderPrepare(t *testing.T) {
	_, cfg := newFakeDiscord(t)
	m := &discordSessionManager{sessions: map[string]*discordSession{}}
	m.enable(cfg, 1)
	m.disable(cfg, 2)
	m.prepare(cfg, 1)
	if s := m.get(cfg); s != nil {
		t.Fatal("a runner holding the pre-disable configuration reopened the gateway")
	}
	m.enable(cfg, 3)
	s := m.get(cfg)
	if s == nil {
		t.Fatal("the enabled save did not reopen the gateway")
	}
	m.stopAll()
	select {
	case <-s.done:
	case <-time.After(3 * time.Second):
		t.Fatal("gateway session did not stop")
	}
}

func TestDiscordDiscardPending(t *testing.T) {
	s := newDiscordSession("token", "base")
	s.events = []Update{{ChatID: "new"}}
	s.pending = []Update{{ID: 1}}
	m := &discordSessionManager{sessions: map[string]*discordSession{"x": s}}
	m.discardPending()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pending) != 0 || len(s.events) != 1 {
		t.Fatalf("pending=%d events=%d, want 0 and 1", len(s.pending), len(s.events))
	}
}

func TestDiscordPollMessageAndInteraction(t *testing.T) {
	f, cfg := newFakeDiscord(t)
	tr := discordTransport{}
	type result struct {
		updates []Update
		err     error
	}
	poll := func(offset int64) <-chan result {
		ch := make(chan result, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			updates, err := tr.Poll(ctx, cfg, offset)
			ch <- result{updates: updates, err: err}
		}()
		return ch
	}

	first := poll(0)
	select {
	case <-f.gateway.identified:
	case <-time.After(4 * time.Second):
		t.Fatal("gateway did not identify")
	}
	f.gateway.send(t, map[string]any{
		"op": 0, "s": 2, "t": "MESSAGE_CREATE",
		"d": map[string]any{
			"channel_id": "555",
			"guild_id":   "666",
			"author":     map[string]any{"id": "77", "username": "alice"},
			"content":    "/tasks",
			"timestamp":  time.Now().UTC().Format(time.RFC3339),
		},
	})
	var r result
	select {
	case r = <-first:
	case <-time.After(4 * time.Second):
		t.Fatal("poll did not return the message")
	}
	if r.err != nil {
		t.Fatal(r.err)
	}
	if len(r.updates) != 1 {
		t.Fatalf("updates = %+v", r.updates)
	}
	u := r.updates[0]
	if u.ChatID != "555" || u.ChatType != "guild" || u.UserID != "77" || u.UserName != "alice" || u.Text != "/tasks" || u.ID <= 0 {
		t.Fatalf("update = %+v", u)
	}
	if u.Date.IsZero() {
		t.Fatal("message date was not parsed")
	}
	select {
	case identify := <-f.gateway.identify:
		if int(identify["intents"].(float64)) != discordGatewayIntents {
			t.Fatalf("intents = %#v", identify["intents"])
		}
		props, _ := identify["properties"].(map[string]any)
		if props["os"] == nil || props["browser"] == nil || props["device"] == nil {
			t.Fatalf("identify properties = %#v", props)
		}
		if _, deprecated := props["$os"]; deprecated {
			t.Fatalf("identify uses deprecated $-prefixed properties: %#v", props)
		}
	default:
		t.Fatal("no identify payload captured")
	}
	firstID := u.ID

	second := poll(u.ID + 1)
	f.gateway.send(t, map[string]any{
		"op": 0, "s": 3, "t": "INTERACTION_CREATE",
		"d": map[string]any{
			"id":             "88",
			"token":          "interaction-token",
			"application_id": "42",
			"type":           3,
			"guild_id":       "666",
			"channel_id":     "555",
			"data":           map[string]any{"custom_id": "ap:nonce:a"},
			"message":        map[string]any{"id": "99"},
			"member":         map[string]any{"user": map[string]any{"id": "77", "username": "alice"}},
		},
	})
	select {
	case r = <-second:
	case <-time.After(4 * time.Second):
		t.Fatal("poll did not return the interaction")
	}
	if r.err != nil {
		t.Fatal(r.err)
	}
	if len(r.updates) != 1 {
		t.Fatalf("updates = %+v", r.updates)
	}
	u = r.updates[0]
	if u.CallbackID != "88|interaction-token|42|deferred" || u.CallbackData != "ap:nonce:a" || u.MessageID != "99" || u.ChatID != "555" || u.ChatType != "guild" {
		t.Fatalf("interaction update = %+v", u)
	}
	if u.ID <= firstID {
		t.Fatalf("interaction id = %d, want above the previous cursor %d", u.ID, firstID)
	}
	ack := f.body(t, "interaction:/api/v10/interactions/88/interaction-token/callback")
	if int(ack["type"].(float64)) != discordInteractionUpdate {
		t.Fatalf("ack type = %#v, want deferred update", ack["type"])
	}
}

func TestDiscordPollDirectMessage(t *testing.T) {
	f, cfg := newFakeDiscord(t)
	tr := discordTransport{}
	ch := make(chan []Update, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		updates, err := tr.Poll(ctx, cfg, 0)
		if err != nil {
			ch <- nil
			return
		}
		ch <- updates
	}()
	select {
	case <-f.gateway.identified:
	case <-time.After(4 * time.Second):
		t.Fatal("gateway did not identify")
	}
	f.gateway.send(t, map[string]any{
		"op": 0, "s": 2, "t": "MESSAGE_CREATE",
		"d": map[string]any{
			"channel_id": "555",
			"author":     map[string]any{"id": "77", "username": "alice"},
			"content":    "hello",
			"timestamp":  time.Now().UTC().Format(time.RFC3339),
		},
	})
	select {
	case updates := <-ch:
		if len(updates) != 1 || updates[0].ChatType != ChatTypePrivate {
			t.Fatalf("updates = %+v", updates)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("poll did not return the DM")
	}
}

func TestDiscordRateLimit(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"message":"slow down","retry_after":0.25}`))
	}))
	t.Cleanup(srv.Close)
	tr := discordTransport{}
	cfg := map[string]any{"bot_token": testDiscordToken, "base_url": srv.URL}
	_, err := tr.Identity(context.Background(), cfg)
	var retry *RetryAfterError
	if !errors.As(err, &retry) || retry.After != 250*time.Millisecond {
		t.Fatalf("retry error = %#v", err)
	}
	if !strings.Contains(retry.Error(), "rate limited") {
		t.Fatalf("retry message = %q", retry.Error())
	}
}

func TestDiscordRegistered(t *testing.T) {
	tr, ok := Get(KindDiscord)
	if !ok {
		t.Fatal("discord transport is not registered")
	}
	if tr.Kind() != KindDiscord {
		t.Fatalf("kind = %q", tr.Kind())
	}
	found := false
	for _, kind := range Kinds() {
		found = found || kind == KindDiscord
	}
	if !found {
		t.Fatalf("Kinds() = %v, missing discord", Kinds())
	}
}

func TestNormalizeDiscordGatewayURL(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "")
	got, err := normalizeDiscordGatewayURL("wss://gateway.discord.gg")
	if err != nil {
		t.Fatal(err)
	}
	if got != "wss://gateway.discord.gg/?encoding=json&v=10" {
		t.Fatalf("gateway URL = %q", got)
	}
	if _, err := normalizeDiscordGatewayURL("ws://gateway.discord.gg"); err == nil {
		t.Fatal("plain ws gateway accepted without the local opt-in")
	}
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	if _, err := normalizeDiscordGatewayURL("ws://127.0.0.1:8080/gateway"); err != nil {
		t.Fatalf("local gateway with the opt-in: %v", err)
	}
	if _, err := normalizeDiscordGatewayURL("ws://gateway.example.com/gateway"); err == nil {
		t.Fatal("remote plaintext gateway accepted with the local opt-in")
	}
}

func TestDiscordGatewayDestinationBinding(t *testing.T) {
	for _, tc := range []struct {
		base, gateway string
		allowed       bool
	}{
		{"https://discord.com/api/v10", "wss://gateway.discord.gg/?v=10", true},
		{"https://discord.com/api/v10", "wss://gateway-us-east.discord.gg/?v=10", true},
		{"https://discord.com/api/v10", "wss://gateway.discord.gg:8443/?v=10", false},
		{"https://discord.com/api/v10", "wss://evil.example/?v=10", false},
		{"https://relay.example/api", "wss://relay.example/gateway?v=10", true},
		{"https://relay.example/api", "wss://relay.example:8443/gateway?v=10", false},
		{"https://relay.example/api", "wss://gateway.discord.gg/?v=10", false},
		{"https://relay.example/api", "wss://relay.example.evil.test/gateway?v=10", false},
		{"http://127.0.0.1:8080/api", "ws://127.0.0.1:8080/gateway?v=10", true},
		{"http://127.0.0.1:8080/api", "ws://127.0.0.1:9090/gateway?v=10", false},
	} {
		if got := discordGatewayDestinationAllowed(tc.base, tc.gateway); got != tc.allowed {
			t.Errorf("base=%q gateway=%q allowed=%v, want %v", tc.base, tc.gateway, got, tc.allowed)
		}
	}
}

func TestDiscordDisallowedResumeCountsAsFailedAttempt(t *testing.T) {
	s := newDiscordSession("token", "https://relay.example/api")
	s.session, s.resume = "session-1", "wss://evil.example/gateway"
	if _, err := s.gatewayURL(); err == nil {
		t.Fatal("a resume URL outside the configured API destination was accepted")
	}
	s.mu.Lock()
	attempted := s.resumeAttempt
	s.mu.Unlock()
	if !attempted {
		t.Fatal("a rejected resume URL did not count toward the bounded fallback")
	}
}

func TestDiscordRateLimitHeaderFallback(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "0.5")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	tr := discordTransport{}
	cfg := map[string]any{"bot_token": testDiscordToken, "base_url": srv.URL}
	_, err := tr.Identity(context.Background(), cfg)
	var retry *RetryAfterError
	if !errors.As(err, &retry) || retry.After != 500*time.Millisecond {
		t.Fatalf("retry error = %#v", err)
	}
}
