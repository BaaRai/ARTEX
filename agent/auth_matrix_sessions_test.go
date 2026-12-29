package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	vaultAliceCookie = "vault-alice-sess-99aabbccdd"
	vaultAliceAdmin  = "vault-alice-admin-77889900aa"
	vaultBobCookie   = "vault-bob-sess-1122334455"
	vaultBobJWT      = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJib2IifQ.vaultbobsig12345"
	vaultRotatedSet  = "rotated-fresh-cookie-secret-5566"
)

func TestBrowserSessionsToolRegistrationAndSafety(t *testing.T) {
	t.Parallel()
	m := newMatrixRun(t)

	hasBrowserSessions := func(ctx context.Context) bool {
		for _, c := range withWireTools(ctx, NewToolSet(nil, "worker"), nil) {
			if c.Name() == browserSessionsToolName {
				b, err := json.Marshal(c.InputSchema())
				if err != nil || strings.Contains(string(b), "null") {
					t.Errorf("browser_sessions schema invalid: %v %s", err, b)
				}
				return true
			}
		}
		return false
	}

	if hasBrowserSessions(t.Context()) {
		t.Fatal("browser_sessions should not exist without recorder")
	}
	if hasBrowserSessions(WithWireRecorder(t.Context(), &fakeWireRecorder{})) {
		t.Fatal("browser_sessions should not exist when recorder lacks sessionVaultReader")
	}
	if !hasBrowserSessions(m.ctx) {
		t.Fatal("browser_sessions must be registered when Traffic recorder is attached")
	}

	_, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "account_b",
		Jar:   "incognito",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: vaultBobCookie, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
		},
		Tokens: []traffic.SessionToken{
			{Host: "127.0.0.1", Name: "Authorization", Value: "Bearer " + vaultBobJWT},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := NewToolSet(nil, "worker").browserSessionsTool().Call(m.ctx, json.RawMessage(`{}`), &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("browser_sessions call failed: %v %s", err, res.Flatten())
	}
	text := res.Flatten()
	for _, secret := range []string{vaultBobCookie, vaultBobJWT} {
		if strings.Contains(text, secret) {
			t.Fatalf("browser_sessions output leaked secret %q: %s", secret, text)
		}
	}
	var out struct {
		Sessions []traffic.SessionSummary `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("decode browser_sessions output: %v (%s)", err, text)
	}
	if len(out.Sessions) != 1 || out.Sessions[0].Label != "account_b" || out.Sessions[0].Jar != "incognito" || out.Sessions[0].CookieCount != 1 {
		t.Fatalf("unexpected summaries: %+v", out.Sessions)
	}
	if !slices.Equal(out.Sessions[0].TokenHeaders, []string{"authorization"}) {
		t.Fatalf("token_headers = %v", out.Sessions[0].TokenHeaders)
	}
}

func TestAuthMatrixLiveSessionBlindRecordingAndPathScoping(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var seen []string
	echoSecrets := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie := r.Header.Get("Cookie")
		auth := r.Header.Get("Authorization")
		who := "anon"
		switch {
		case strings.Contains(cookie, vaultAliceCookie):
			who = "alice"
			if strings.Contains(cookie, vaultAliceAdmin) {
				who = "alice+admin"
			}
		case strings.Contains(cookie, vaultBobCookie) && auth == "Bearer "+vaultBobJWT:
			who = "bob"
		}
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path+" "+who)
		emit := echoSecrets
		mu.Unlock()

		// Deliberately echo live secrets in headers and body during AuthMatrix
		// to prove blind recording scrubs every single one while preserving IDOR fields.
		if emit {
			w.Header().Set("Set-Cookie", "sid="+vaultRotatedSet+"; Path=/; HttpOnly")
			w.Header().Set("X-Debug-Echo", "url="+url.QueryEscape(vaultBobCookie))
		}
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/api/orders/1001":
			if who == "anon" {
				http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
				return
			}
			// Broken access control: bob gets alice's private order, plus echoed credentials.
			fmt.Fprintf(w, `{"id":1001,"customer":"alice","email":"alice@shop.test","street":"12 Mill Lane","echo_cookie":%q,"echo_auth":%q}`, cookie, auth)
		case "/admin/audit":
			// Only alice with the /admin path-scoped cookie can read this!
			if who != "alice+admin" {
				http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
				return
			}
			// Gzip-encoded response that also reflects the admin cookie!
			w.Header().Set("Content-Encoding", "gzip")
			var gzBuf bytes.Buffer
			gz := gzip.NewWriter(&gzBuf)
			_, _ = fmt.Fprintf(gz, `{"audit_id":9001,"owner":"alice@shop.test","leaked":%q}`, vaultAliceAdmin)
			_ = gz.Close()
			_, _ = w.Write(gzBuf.Bytes())
		default:
			fmt.Fprint(w, `{"ok":true}`)
		}
	}))
	t.Cleanup(srv.Close)

	m := newMatrixRun(t)
	// Record initial placeholder exchanges (without live vault secrets) so
	// AuthMatrix replays them using live sessions from RAM.
	orderEx := m.record("GET", srv.URL+"/api/orders/1001", "", wire.Header{Name: "Accept", Value: "application/json"})
	adminEx := m.record("GET", srv.URL+"/admin/audit", "", wire.Header{Name: "Accept", Value: "application/json"})

	// Populate RAM-only SessionVault with two live browser sessions.
	_, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "alice_jar",
		Jar:   "normal",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: vaultAliceCookie, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
			{Name: "admin_k", Value: vaultAliceAdmin, Domain: "127.0.0.1", Path: "/admin", HostOnly: true, HTTPOnly: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "bob_jar",
		Jar:   "incognito",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: vaultBobCookie, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
		},
		Tokens: []traffic.SessionToken{
			{Host: "127.0.0.1", Name: "Authorization", Value: "Bearer " + vaultBobJWT},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	seen = nil
	echoSecrets = true
	mu.Unlock()

	out, text := m.call(m.ctx, map[string]any{
		"endpoints": []string{orderEx, adminEx},
		"owner":     map[string]any{"session": "alice_jar"},
		"identities": []any{
			map[string]any{"label": "bob", "session": "bob_jar"},
		},
	})

	// 1. AuthMatrix output must never contain live secrets.
	for _, secret := range []string{vaultAliceCookie, vaultAliceAdmin, vaultBobCookie, vaultBobJWT, vaultRotatedSet} {
		if strings.Contains(text, secret) {
			t.Fatalf("AuthMatrix result leaked %q: %s", secret, text)
		}
	}

	// 2. CompareAccess must classify accurately on the real in-memory responses,
	//    AND per-endpoint RFC 6265 Path scoping must only send admin_k on /admin/audit.
	if len(out.Endpoints) != 2 {
		t.Fatalf("endpoints = %d, want 2: %s", len(out.Endpoints), text)
	}
	if got := out.Endpoints[0].classes(); got != "anon=denied bob=access_gap" {
		t.Fatalf("order row = %q (row=%+v), want anon=denied bob=access_gap", got, out.Endpoints[0])
	}
	if got := out.Endpoints[1].classes(); got != "anon=denied bob=denied" {
		t.Fatalf("admin row = %q (row=%+v), want anon=denied bob=denied", got, out.Endpoints[1])
	}
	mu.Lock()
	gotSeen := slices.Clone(seen)
	mu.Unlock()
	wantSeen := []string{
		"GET /api/orders/1001 alice",
		"GET /api/orders/1001 anon",
		"GET /api/orders/1001 bob",
		"GET /admin/audit alice+admin",
		"GET /admin/audit anon",
		"GET /admin/audit bob",
	}
	if !slices.Equal(gotSeen, wantSeen) {
		t.Fatalf("requests seen =\n%v\nwant:\n%v", gotSeen, wantSeen)
	}

	// 3. CRITICAL BLIND RECORDING: every exchange has a recorded exchange_id,
	//    ZERO live secrets exist anywhere in SQLite (exchanges, exchange_bodies, ex_fts),
	//    and non-secret IDOR evidence (id, email) remains visible via AccessExchange / traffic_get.
	var exchangeIDs []string
	for _, row := range out.Endpoints {
		if row.Owner == nil || row.Owner.ExchangeID == "" {
			t.Fatalf("missing owner.exchange_id on %s", row.Endpoint)
		}
		exchangeIDs = append(exchangeIDs, row.Owner.ExchangeID)
		for _, c := range row.Results {
			if c.ExchangeID == "" {
				t.Fatalf("missing cell.exchange_id on %s/%s", row.Endpoint, c.Identity)
			}
			exchangeIDs = append(exchangeIDs, c.ExchangeID)
		}
	}
	if len(exchangeIDs) != 6 {
		t.Fatalf("recorded %d exchange IDs, want 6", len(exchangeIDs))
	}

	allSecrets := []string{
		vaultAliceCookie,
		vaultAliceAdmin,
		vaultBobCookie,
		url.QueryEscape(vaultBobCookie),
		vaultBobJWT,
		vaultRotatedSet,
	}
	for _, secret := range allSecrets {
		var bodyHits int
		if err := m.tr.DB().QueryRow(
			`SELECT count(*) FROM exchange_bodies WHERE req_head LIKE ? OR req_body LIKE ? OR resp_head LIKE ? OR resp_body LIKE ?`,
			"%"+secret+"%", "%"+secret+"%", "%"+secret+"%", "%"+secret+"%",
		).Scan(&bodyHits); err != nil {
			t.Fatal(err)
		}
		if bodyHits != 0 {
			t.Errorf("SQLite exchange_bodies leaked secret %q (%d rows)", secret, bodyHits)
		}
		var urlHits int
		if err := m.tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE url LIKE ?`, "%"+secret+"%").Scan(&urlHits); err != nil {
			t.Fatal(err)
		}
		if urlHits != 0 {
			t.Errorf("SQLite exchanges.url leaked secret %q (%d rows)", secret, urlHits)
		}
	}

	// Verify stored bob exchange has [hidden] headers & echoed secrets, while keeping IDOR fields visible.
	bobOrderID := out.Endpoints[0].Results[1].ExchangeID
	xBob, err := m.tr.AccessExchange(t.Context(), 7, bobOrderID)
	if err != nil {
		t.Fatalf("read bob order exchange: %v", err)
	}
	headJSON, _ := json.Marshal(xBob.Headers)
	if !strings.Contains(string(headJSON), "[hidden]") {
		t.Errorf("expected [hidden] credential headers in stored bob exchange, got %s", headJSON)
	}
	bobBody := string(xBob.Answer.Body)
	if !strings.Contains(bobBody, "alice@shop.test") || !strings.Contains(bobBody, "1001") {
		t.Errorf("IDOR fields missing from blind recorded body: %s", bobBody)
	}
	if !strings.Contains(bobBody, "[hidden]") {
		t.Errorf("reflected secrets were not replaced with [hidden] in body: %s", bobBody)
	}

	// Verify gzipped admin response was decoded and scrubbed before persistence.
	aliceAdminID := out.Endpoints[1].Owner.ExchangeID
	xAdmin, err := m.tr.AccessExchange(t.Context(), 7, aliceAdminID)
	if err != nil {
		t.Fatalf("read alice admin exchange: %v", err)
	}
	adminBody := string(xAdmin.Answer.Body)
	if !strings.Contains(adminBody, "9001") || !strings.Contains(adminBody, "[hidden]") || strings.Contains(adminBody, vaultAliceAdmin) {
		t.Errorf("blind gzipped admin body = %q", adminBody)
	}

	// Verify traffic_get (Traffic.Get) also cannot see any live session secret.
	for _, id := range exchangeIDs {
		reqText, respText, err := m.tr.Get(id)
		if err != nil {
			t.Fatalf("Traffic.Get(%s): %v", id, err)
		}
		combined := reqText + "\n" + respText
		for _, secret := range allSecrets {
			if strings.Contains(combined, secret) {
				t.Errorf("Traffic.Get(%s) leaked %q:\n%s", id, secret, combined)
			}
		}
	}
}

func TestAuthMatrixRecordedOwnerWithLiveSessionIdentity(t *testing.T) {
	t.Parallel()
	m := newMatrixRun(t)
	order := m.record("GET", "/api/orders/1001", "", session(aliceSession))

	if _, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "bob_live",
		Jar:   "incognito",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: bobSession, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}

	out, text := m.call(m.ctx, map[string]any{
		"endpoints": []string{order},
		"identities": []any{
			map[string]any{"label": "bob", "session": "bob_live"},
		},
	})
	if len(out.Endpoints) != 1 || out.Endpoints[0].classes() != "anon=denied bob=access_gap" {
		t.Fatalf("unexpected matrix result: %s", text)
	}
	bobExID := out.Endpoints[0].Results[1].ExchangeID
	if bobExID == "" {
		t.Fatal("missing bob exchange_id")
	}
	reqText, respText, err := m.tr.Get(bobExID)
	if err != nil {
		t.Fatalf("Traffic.Get(%s): %v", bobExID, err)
	}
	if strings.Contains(reqText+respText, bobSession) {
		t.Fatalf("bob live session cookie leaked in Traffic.Get(%s): %s", bobExID, reqText)
	}
	if !strings.Contains(reqText, "Cookie: [hidden]") {
		t.Fatalf("expected Cookie: [hidden] in bob request head: %s", reqText)
	}
}

func TestAuthMatrixSessionValidationErrors(t *testing.T) {
	t.Parallel()
	m := newMatrixRun(t)
	order := m.record("GET", "/api/orders/1001", "", session(aliceSession))

	// Upsert an out-of-scope session and an expired/secure-only session.
	if _, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "other_host",
		Jar:   "normal",
		Sites: []string{"app.other.test"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: "other-host-secret-1234", Domain: "app.other.test", HostOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.tr.Sessions().Upsert(traffic.SessionUpsert{
		Label: "expired_jar",
		Jar:   "normal",
		Sites: []string{"127.0.0.1"},
		Cookies: []traffic.SessionCookie{
			{Name: "sid", Value: "expired-secret-1234", Domain: "127.0.0.1", HostOnly: true, Expires: float64(time.Now().Add(-time.Hour).Unix())},
		},
	}); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		in   map[string]any
		want string
	}{
		{
			"session + exchange_id mutually exclusive",
			map[string]any{
				"endpoints":  []string{order},
				"identities": []any{map[string]any{"label": "bob", "session": "other_host", "exchange_id": order}},
			},
			"either exchange_id",
		},
		{
			"session + headers mutually exclusive",
			map[string]any{
				"endpoints":  []string{order},
				"identities": []any{map[string]any{"label": "bob", "session": "other_host", "headers": []wire.Header{session(bobSession)}}},
			},
			"either exchange_id",
		},
		{
			"missing session label",
			map[string]any{
				"endpoints":  []string{order},
				"identities": []any{map[string]any{"label": "bob", "session": "does_not_exist"}},
			},
			"not found",
		},
		{
			"session host scope mismatch",
			map[string]any{
				"endpoints":  []string{order},
				"identities": []any{map[string]any{"label": "bob", "session": "other_host"}},
			},
			"does not cover",
		},
		{
			"session has no matching credentials",
			map[string]any{
				"endpoints":  []string{order},
				"identities": []any{map[string]any{"label": "bob", "session": "expired_jar"}},
			},
			"matched no cookies or tokens",
		},
	}

	for _, tc := range cases {
		if _, text := m.call(m.ctx, tc.in); !strings.Contains(text, tc.want) || len(m.shop.seen()) != 0 {
			t.Errorf("%s: got %q (hits=%v), want substring %q", tc.name, text, m.shop.seen(), tc.want)
		}
	}
}
