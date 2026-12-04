package detectvalidate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var testCreds = Credentials{TenantID: "11111111-1111-1111-1111-111111111111", ClientID: "22222222-2222-2222-2222-222222222222", ClientSecret: "s3cr3t-value", WorkspaceID: "33333333-3333-3333-3333-333333333333"}

type fakeAzure struct {
	tokens, queries int32
	lastQuery       map[string]string
	lastAuth, path  string
	status          int
	body            string
	login, api      *httptest.Server
}

func newFakeAzure(t *testing.T) *fakeAzure {
	f := &fakeAzure{status: 200, body: `{"tables":[{"name":"PrimaryResult","columns":[{"name":"Count","type":"long"}],"rows":[[3]]}]}`}
	f.login = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&f.tokens, 1)
		b, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(b), "grant_type=client_credentials") || !strings.Contains(r.URL.Path, "/11111111-1111-1111-1111-111111111111/oauth2/v2.0/token") {
			http.Error(w, "bad", 400)
			return
		}
		fmt.Fprint(w, `{"access_token":"tok-abc","expires_in":3600}`)
	}))
	f.api = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&f.queries, 1)
		f.lastAuth, f.path = r.Header.Get("Authorization"), r.URL.Path
		f.lastQuery = map[string]string{}
		_ = json.NewDecoder(r.Body).Decode(&f.lastQuery)
		w.WriteHeader(f.status)
		fmt.Fprint(w, f.body)
	}))
	t.Cleanup(func() { f.login.Close(); f.api.Close() })
	return f
}

func (f *fakeAzure) client(t *testing.T) *LogAnalytics {
	c, err := newLogAnalytics(testCreds, "", f.login.URL, f.api.URL)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLogAnalyticsQueryUsesWorkspaceTimespanAndCachesToken(t *testing.T) {
	f := newFakeAzure(t)
	c := f.client(t)
	w := Window{Start: time.Date(2026, 11, 20, 11, 0, 0, 0, time.UTC), End: time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)}
	for i := 0; i < 2; i++ {
		r, err := c.Query(context.Background(), "W3CIISLog | count", w)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := countFrom(r); err != nil || n != 3 {
			t.Fatalf("count = %d, %v", n, err)
		}
	}
	if f.tokens != 1 {
		t.Errorf("token fetched %d times, want 1 (cached in memory)", f.tokens)
	}
	if f.path != "/v1/workspaces/33333333-3333-3333-3333-333333333333/query" || f.lastAuth != "Bearer tok-abc" {
		t.Errorf("path=%s auth=%s", f.path, f.lastAuth)
	}
	if f.lastQuery["timespan"] != "2026-11-20T11:00:00Z/2026-11-20T12:00:00Z" || f.lastQuery["query"] != "W3CIISLog | count" {
		t.Errorf("payload = %v", f.lastQuery)
	}
}

func TestLogAnalyticsRefusesForbiddenQueryBeforeAnyRequest(t *testing.T) {
	f := newFakeAzure(t)
	c := f.client(t)
	w := Window{Start: time.Now().Add(-time.Hour), End: time.Now()}
	if _, err := c.Query(context.Background(), `workspace("other").T`, w); err == nil {
		t.Fatal("forbidden query was sent")
	}
	if f.tokens != 0 || f.queries != 0 {
		t.Errorf("network used: tokens=%d queries=%d", f.tokens, f.queries)
	}
	if _, err := c.Query(context.Background(), "T", Window{}); err == nil {
		t.Error("empty window accepted")
	}
}

func TestLogAnalyticsErrorsCarryNoSecrets(t *testing.T) {
	f := newFakeAzure(t)
	c := f.client(t)
	w := Window{Start: time.Now().Add(-time.Hour), End: time.Now()}
	f.status, f.body = 400, `{"error":{"code":"BadArgumentError","message":"Failed to resolve table 'Nope'"}}`
	_, err := c.Query(context.Background(), "Nope | count", w)
	api, ok := err.(*QueryAPIError)
	if !ok || !api.IsSyntax() || !strings.Contains(err.Error(), "BadArgumentError") {
		t.Fatalf("err = %v", err)
	}
	f.status, f.body = 401, `{}`
	if _, err = c.Query(context.Background(), "T", w); err == nil {
		t.Fatal("401 accepted")
	}
	if c.token != "" {
		t.Error("token kept after 401")
	}
	for _, s := range []string{testCreds.ClientSecret, "tok-abc"} {
		if strings.Contains(err.Error(), s) {
			t.Errorf("error leaks %q", s)
		}
	}
}

func TestLogAnalyticsServerDownAndOversize(t *testing.T) {
	f := newFakeAzure(t)
	c := f.client(t)
	w := Window{Start: time.Now().Add(-time.Hour), End: time.Now()}
	f.body = `{"tables":[{"columns":[{"name":"a"}],"rows":[` + strings.TrimSuffix(strings.Repeat("[1],", 300), ",") + `]}]}`
	r, err := c.Query(context.Background(), "T", w)
	if err != nil || len(r.Rows) != MaxQueryRows {
		t.Fatalf("rows = %d err=%v, want cap %d", len(r.Rows), err, MaxQueryRows)
	}
	f.api.Close()
	_, err = c.Query(context.Background(), "T", w)
	if err == nil || strings.Contains(err.Error(), f.api.URL) {
		t.Errorf("err = %v", err)
	}
}

func TestLogAnalyticsHonoursContextTimeout(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer slow.Close()
	c, _ := newLogAnalytics(testCreds, "", slow.URL, slow.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.Query(ctx, "T", Window{Start: time.Now().Add(-time.Hour), End: time.Now()}); err == nil || time.Since(start) > 3*time.Second {
		t.Errorf("err=%v after %s", err, time.Since(start))
	}
}

func TestNewLogAnalyticsValidatesConfig(t *testing.T) {
	if _, err := NewLogAnalytics(Credentials{}, ""); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("empty creds: %v", err)
	}
	bad := testCreds
	bad.WorkspaceID = "ws/../other"
	if _, err := NewLogAnalytics(bad, ""); err == nil {
		t.Error("non-GUID workspace id accepted")
	}
	bad = testCreds
	bad.TenantID = "not-a-guid"
	if _, err := NewLogAnalytics(bad, ""); err == nil {
		t.Error("non-GUID tenant id accepted")
	}
	if _, err := NewLogAnalytics(testCreds, "ftp://p"); err == nil {
		t.Error("bad proxy scheme accepted")
	}
	c, err := NewLogAnalytics(testCreds, "http://proxy.internal:3128")
	if err != nil || c.loginBase != "https://login.microsoftonline.com" || c.apiBase != "https://api.loganalytics.io" {
		t.Errorf("fixed hosts: %v %+v", err, c)
	}
}

func TestCredentialsNeverPrint(t *testing.T) {
	out := fmt.Sprintf("%v %+v %#v %s", testCreds, testCreds, testCreds, testCreds)
	b, _ := json.Marshal(map[string]any{"c": testCreds, "cfg": Config{Creds: testCreds}.String()})
	if strings.Contains(out+string(b), "s3cr3t-value") || strings.Contains(out+string(b), "33333333-3333") {
		t.Errorf("credentials printed: %s %s", out, b)
	}
}
