package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
)

const (
	oasmTestKey      = "oasm_AAAABBBBCCCC_testsecret"
	oasmTestProject  = "11111111-1111-4111-8111-111111111111"
	oasmTwinProject  = "44444444-4444-4444-8444-444444444444" // has the name of oasmTestProject
	oasmBadProject   = "55555555-5555-4555-8555-555555555555" // has no valid target
	oasmTestTarget   = "22222222-2222-4222-8222-222222222222"
	oasmOtherTarget  = "33333333-3333-4333-8333-333333333333"
	oasmTestRootHost = "oasm-sync-test.example"
)

type oasmCallFunc func(ctx context.Context, tool string, args any) (string, error)

func (f oasmCallFunc) Call(ctx context.Context, tool string, args any) (string, error) {
	return f(ctx, tool, args)
}

// oasmQueryArg returns the single named query of a query_attack_surface call.
func oasmQueryArg(t *testing.T, args any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Queries map[string]map[string]any `json:"queries"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	if len(in.Queries) != 1 {
		t.Fatalf("want one query per call, got %d", len(in.Queries))
	}
	return in.Queries[oasmQueryName]
}

func oasmPage(rows string, next string, truncated bool) string {
	cursor := "null"
	if next != "" {
		cursor = fmt.Sprintf("%q", next)
	}
	return fmt.Sprintf(`{"data":{%q:{"rows":%s,"nextCursor":%s,"truncated":%t}},"meta":{}}`, oasmQueryName, rows, cursor, truncated)
}

func noOASMRetryDelay(t *testing.T) {
	t.Helper()
	old := oasmRetryDelay
	oasmRetryDelay = time.Millisecond
	t.Cleanup(func() { oasmRetryDelay = old })
}

func TestOASMQueryAllFollowsCursorPastShortPages(t *testing.T) {
	var cursors []any
	c := oasmCallFunc(func(_ context.Context, _ string, args any) (string, error) {
		cur := oasmQueryArg(t, args)["cursor"]
		cursors = append(cursors, cur)
		switch cur {
		case nil:
			return oasmPage(`[{"id":"1"}]`, "c1", true), nil // cut by the response budget
		case "c1":
			return oasmPage(`[{"id":"2"},{"id":"3"}]`, "c2", false), nil
		default:
			return oasmPage(`[{"id":"4"}]`, "", false), nil
		}
	})
	rows, truncated, err := oasmQueryAll(context.Background(), c, "", map[string]any{"from": "hosts"}, 100)
	if err != nil || truncated || len(rows) != 4 {
		t.Fatalf("rows=%d truncated=%v err=%v", len(rows), truncated, err)
	}
	if len(cursors) != 3 {
		t.Fatalf("calls = %v", cursors)
	}
}

func TestOASMQueryAllStopsAtCap(t *testing.T) {
	n := 0
	c := oasmCallFunc(func(context.Context, string, any) (string, error) {
		n++
		return oasmPage(`[{"id":"a"},{"id":"b"}]`, fmt.Sprintf("c%d", n), false), nil
	})
	rows, truncated, err := oasmQueryAll(context.Background(), c, "", map[string]any{"from": "hosts"}, 3)
	if err != nil || !truncated || len(rows) != 3 || n != 2 {
		t.Fatalf("rows=%d truncated=%v calls=%d err=%v", len(rows), truncated, n, err)
	}
}

func TestOASMQueryAllRefusesBrokenPaging(t *testing.T) {
	repeat := oasmCallFunc(func(context.Context, string, any) (string, error) {
		return oasmPage(`[{"id":"a"}]`, "same", false), nil
	})
	if _, _, err := oasmQueryAll(context.Background(), repeat, "", map[string]any{"from": "hosts"}, 100); err == nil {
		t.Fatal("a repeated cursor must be an error, not a silent stop")
	}
	oversized := oasmCallFunc(func(context.Context, string, any) (string, error) {
		return oasmPage(`[]`, "", true), nil
	})
	if _, _, err := oasmQueryAll(context.Background(), oversized, "", map[string]any{"from": "hosts"}, 100); err == nil {
		t.Fatal("an empty truncated page must be an error")
	}
	n := 0
	empty := oasmCallFunc(func(context.Context, string, any) (string, error) {
		n++
		if n > 5 {
			t.Fatal("empty pages are followed without end")
		}
		return oasmPage(`[]`, fmt.Sprintf("c%d", n), false), nil
	})
	if _, _, err := oasmQueryAll(context.Background(), empty, "", map[string]any{"from": "hosts"}, 100); err == nil {
		t.Fatal("an empty page with a cursor must be an error")
	}
}

func TestOASMQueryAllBoundsItsMemory(t *testing.T) {
	old := oasmMaxBytes
	oasmMaxBytes = 100
	t.Cleanup(func() { oasmMaxBytes = old })
	n := 0
	c := oasmCallFunc(func(context.Context, string, any) (string, error) {
		n++
		return oasmPage(`[{"value":"`+strings.Repeat("a", 60)+`"}]`, fmt.Sprintf("c%d", n), false), nil
	})
	if _, _, err := oasmQueryAll(context.Background(), c, "", map[string]any{"from": "hosts"}, 100); err == nil || n != 2 {
		t.Fatalf("calls = %d err = %v, want an error on the second page", n, err)
	}
}

func TestOASMToolErrorsAreNotEmptyResults(t *testing.T) {
	noOASMRetryDelay(t)
	for name, tc := range map[string]struct{ body, want string }{
		"permission string": {`{"error":"Not executed: the API key lacks the \"asset.read\" workspace permission for this."}`, "asset.read"},
		"whole batch":       {`{"error":{"code":"INVALID_QUERY","message":"1 issue(s) in the query","issues":[{"path":"q.where","message":"unknown field nope"}]}}`, "unknown field nope"},
		"single query":      {`{"data":{"` + oasmQueryName + `":{"error":{"code":"QUERY_FAILED","message":"boom"}}},"meta":{}}`, "boom"},
		"plain text":        {`"Not executed: no project given."`, "no project given"},
		"missing result":    {`{"data":{},"meta":{}}`, "no result"},
	} {
		t.Run(name, func(t *testing.T) {
			c := oasmCallFunc(func(context.Context, string, any) (string, error) { return tc.body, nil })
			_, _, err := oasmQueryAll(context.Background(), c, "", map[string]any{"from": "hosts"}, 10)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestOASMQueryRetriesOnlyTransientErrors(t *testing.T) {
	noOASMRetryDelay(t)
	busy := `{"data":{"` + oasmQueryName + `":{"error":{"code":"BUSY","message":"busy"}}},"meta":{}}`
	calls := 0
	c := oasmCallFunc(func(context.Context, string, any) (string, error) {
		calls++
		if calls < 3 {
			return busy, nil
		}
		return oasmPage(`[{"id":"1"}]`, "", false), nil
	})
	if rows, _, err := oasmQueryAll(context.Background(), c, "", map[string]any{"from": "hosts"}, 10); err != nil || len(rows) != 1 || calls != 3 {
		t.Fatalf("rows=%d calls=%d err=%v", len(rows), calls, err)
	}

	calls = 0
	always := oasmCallFunc(func(context.Context, string, any) (string, error) { calls++; return busy, nil })
	if _, _, err := oasmQueryAll(context.Background(), always, "", map[string]any{"from": "hosts"}, 10); err == nil || calls != 3 {
		t.Fatalf("calls=%d err=%v, want 3 calls and an error", calls, err)
	}

	calls = 0
	denied := oasmCallFunc(func(context.Context, string, any) (string, error) {
		calls++
		return `{"error":{"code":"PERMISSION_DENIED","message":"no"}}`, nil
	})
	if _, _, err := oasmQueryAll(context.Background(), denied, "", map[string]any{"from": "hosts"}, 10); err == nil || calls != 1 {
		t.Fatalf("calls=%d err=%v, want one call", calls, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := oasmQueryAll(ctx, always, "", map[string]any{"from": "hosts"}, 10); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestOASMAssetQueriesCarryTheirFilter(t *testing.T) {
	where := func(q map[string]any) string { b, _ := json.Marshal(q["where"]); return string(b) }
	byTarget := oasmAssetQueries("target", oasmTestTarget)
	for kind, field := range map[string]string{
		"hosts": "target.id", "ips": "host.target.id", "services": "target.id", "technologies": "service.target.id",
	} {
		got := where(byTarget[kind])
		if !strings.Contains(got, `"field":"`+field+`"`) || !strings.Contains(got, oasmTestTarget) {
			t.Errorf("%s: where = %s", kind, got)
		}
	}
	for kind, prefix := range map[string]string{"hosts": "", "ips": "host.", "services": "host."} {
		got := where(byTarget[kind])
		if !strings.Contains(got, prefix+"kind") || !strings.Contains(got, prefix+"isEnabled") {
			t.Errorf("%s must leave out repositories and disabled hosts: %s", kind, got)
		}
	}
	if got := where(oasmAssetQueries("project", oasmTestProject)["hosts"]); strings.Contains(got, oasmTestProject) {
		t.Errorf("a project is passed as projectId, not in where: %s", got)
	}
}

func TestOASMDatasourceURL(t *testing.T) {
	for _, bad := range []string{
		"", "host:6276/api/mcp", "ftp://host/api/mcp", "http://", "http://user:pw@host/api/mcp",
		"http://host/api/mcp?api_key=pw", "http://host/api/mcp?x=pw", "http://host/api/mcp?", "http://host/api/mcp#pw",
		"http://host/api/mcp?key=pw%zz", "http://host:pw/api/mcp?key=pw",
	} {
		if _, err := parseOASMURL(bad); err == nil {
			t.Errorf("parseOASMURL(%q) must fail", bad)
		} else if strings.Contains(err.Error(), "pw") {
			t.Errorf("parseOASMURL(%q) repeats the secret: %v", bad, err)
		}
	}
}

func TestOASMOriginTellsServersApart(t *testing.T) {
	origin := func(raw string) string {
		t.Helper()
		u, err := parseOASMURL(raw)
		if err != nil {
			t.Fatal(err)
		}
		return oasmOrigin(u, oasmTestProject)
	}
	base := origin("https://oasm.example/api/mcp")
	for _, same := range []string{"https://oasm.example:443/api/mcp", "HTTPS://OASM.example/api/mcp/"} {
		if got := origin(same); got != base {
			t.Errorf("%s: origin = %q, want %q", same, got, base)
		}
	}
	seen := map[string]string{base: "https://oasm.example/api/mcp"}
	for _, other := range []string{
		"http://oasm.example/api/mcp", "http://oasm.example:443/api/mcp", "https://oasm.example:80/api/mcp",
		"https://oasm.example:8443/api/mcp", "https://oasm.example/other/api/mcp", "https://[::1]/api/mcp",
		"https://oasm.example/tenant/one/api/mcp", "https://oasm.example/tenant%2Fone/api/mcp",
	} {
		got := origin(other)
		if prev, dup := seen[got]; dup {
			t.Errorf("%s and %s have one origin: %q", other, prev, got)
		}
		seen[got] = other
	}
}

func TestOASMRequestValidation(t *testing.T) {
	ok := oasmSyncReq{Dimension: "project", Targets: []string{oasmTestProject}}
	if err := ok.normalize(); err != nil {
		t.Fatal(err)
	}
	if len(ok.AssetTypes) != 2 {
		t.Fatalf("default asset types = %v", ok.AssetTypes)
	}
	dup := oasmSyncReq{Dimension: "target", Targets: []string{oasmTestTarget, strings.ToUpper(oasmTestTarget)}}
	if err := dup.normalize(); err != nil || len(dup.Targets) != 1 {
		t.Fatalf("targets = %v err = %v, want one deduplicated id", dup.Targets, err)
	}
	many := make([]string, oasmMaxTargets+1)
	for i := range many {
		many[i] = fmt.Sprintf("11111111-1111-4111-8111-%012d", i)
	}
	for name, req := range map[string]oasmSyncReq{
		"dimension":  {Dimension: "task", Targets: []string{oasmTestProject}},
		"no targets": {Dimension: "project"},
		"not a uuid": {Dimension: "project", Targets: []string{"x' OR 1=1"}},
		"too many":   {Dimension: "target", Targets: many},
		"asset type": {Dimension: "project", Targets: []string{oasmTestProject}, AssetTypes: []string{"app"}},
	} {
		if err := req.normalize(); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

// ---- end to end against a fake OASM MCP server and a real PostgreSQL ----

type fakeOASM struct {
	*httptest.Server
	mu       sync.Mutex
	deny     bool
	down     bool   // the probes of the web services fail
	stuck    bool   // every page names itself as the next one
	name     string // of the projects
	fail     string // the way every call fails, with the API key in the message
	closed   int
	sessions int
	tools    []string
}

func (f *fakeOASM) setDeny(v bool) { f.mu.Lock(); f.deny = v; f.mu.Unlock() }

func (f *fakeOASM) setFail(v string) { f.mu.Lock(); f.fail = v; f.mu.Unlock() }

// oasmDiagnostic is an upstream message that repeats the API key.
const oasmDiagnostic = "upstream diagnostic for " + oasmTestKey

func newFakeOASM(t *testing.T) *fakeOASM {
	t.Helper()
	t.Setenv("ARTEX_MCP_ALLOW_LOCAL", "1") // the fake listens on loopback
	f := &fakeOASM{name: "OASM Sync Test Co"}
	data := map[string][]string{
		"targets": {
			`{"id":"` + oasmTestTarget + `","value":"` + oasmTestRootHost + `","type":"DOMAIN"}`,
			`{"id":"` + oasmOtherTarget + `","value":"198.51.100.0/24","type":"CIDR"}`,
		},
		"hosts": {
			`{"id":"h1","value":"` + oasmTestRootHost + `","kind":"domain"}`,
			`{"id":"h2","value":"www.` + oasmTestRootHost + `","kind":"domain"}`,
			`{"id":"h3","value":"198.51.100.7","kind":"ip"}`,
		},
		"ips": {
			`{"id":"i1","ip":"198.51.100.8","host":{"id":"h2"}}`,
			`{"id":"i2","ip":"2001:db8::8","host":{"id":"h2"}}`,
		},
		"services": {
			`{"id":"s1","port":443,"host":{"value":"www.` + oasmTestRootHost + `","kind":"domain"},"http":{"url":"https://www.` + oasmTestRootHost + `","title":"Home","statusCode":200,"contentLength":12,"failed":false}}`,
			`{"id":"s2","port":22,"host":{"value":"198.51.100.7","kind":"ip"},"http":null}`,
			`{"id":"s3","port":8443,"host":{"value":"www.` + oasmTestRootHost + `","kind":"domain"},"http":{"url":"https://www.` + oasmTestRootHost + `:8443","title":null,"statusCode":null,"contentLength":null,"failed":true}}`,
			// Answers filed under a port or a host they do not come from.
			`{"id":"s4","port":80,"host":{"value":"www.` + oasmTestRootHost + `","kind":"domain"},"http":{"url":"https://www.` + oasmTestRootHost + `:443","title":"Home","statusCode":200,"contentLength":12,"failed":false}}`,
			`{"id":"s5","port":8080,"host":{"value":"www.` + oasmTestRootHost + `","kind":"domain"},"http":{"url":"http://other.` + oasmTestRootHost + `:8080","title":"Other","statusCode":200,"contentLength":12,"failed":false}}`,
		},
		"technologies": {
			`{"id":"t1","name":"nginx","version":"1.27","service":{"id":"s1"}}`,
			`{"id":"t2","name":"React","version":null,"service":{"id":"s1"}}`,
		},
	}
	tool := func(name string, args map[string]any) string {
		f.mu.Lock()
		deny, down, stuck, projectName, fail := f.deny, f.down, f.stuck, f.name, f.fail
		f.tools = append(f.tools, name)
		f.mu.Unlock()
		switch fail {
		case "refusal":
			return `{"error":"` + oasmDiagnostic + `"}`
		case "text":
			return `"` + oasmDiagnostic + `"`
		case "permission":
			return `{"error":"Not executed: the API key ` + oasmTestKey + ` lacks the \"target.read\" workspace permission for this."}`
		case "invalid query":
			return `{"error":{"code":"INVALID_QUERY","message":"` + oasmDiagnostic + `","issues":[{"path":"` + oasmTestKey + `","message":"` + oasmDiagnostic + `"}]}}`
		case "unknown code":
			return `{"error":{"code":"` + oasmTestKey + `"}}`
		case "not json", "tool error":
			return oasmDiagnostic
		}
		switch name {
		case "list_projects":
			return `{"data":[{"id":"` + oasmTestProject + `","name":"OASM Sync Test Co","totalAssets":3}],"total":1,"hasNextPage":false}`
		case "inspect_project":
			if args["projectId"] == oasmBadProject {
				projectName = "OASM Bad Targets Co"
			}
			return fmt.Sprintf(`{"id":%q,"name":%q}`, args["projectId"], projectName)
		case "query_attack_surface":
			if deny {
				return `{"error":"Not executed: the API key lacks the \"asset.read\" workspace permission for this."}`
			}
			q := args["queries"].(map[string]any)[oasmQueryName].(map[string]any)
			rows := data[q["from"].(string)]
			if q["from"] == "targets" {
				switch args["projectId"] {
				case oasmTwinProject:
					rows = []string{`{"id":"t9","value":"twin.example","type":"DOMAIN"}`}
				case oasmBadProject:
					rows = []string{`{"id":"t8","value":"1.2.3.4/99","type":"CIDR"}`}
				}
			}
			start := 0
			if c, _ := q["cursor"].(string); c != "" {
				_, _ = fmt.Sscanf(c, "at-%d", &start)
			}
			end := min(start+2, len(rows)) // pages are always shorter than the limit
			next := ""
			if end < len(rows) {
				next = fmt.Sprintf("at-%d", end)
			}
			if stuck {
				next, _ = q["cursor"].(string)
			}
			body := strings.Join(rows[start:end], ",")
			if down {
				body = strings.ReplaceAll(body, `"failed":false`, `"failed":true`)
			}
			return oasmPage("["+body+"]", next, false)
		}
		return `{"error":"unknown tool"}`
	}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-oasm-api-key") != oasmTestKey || r.Header.Get("Authorization") != "" {
			http.Error(w, `{"message":"Invalid API key"}`, http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodDelete {
			f.mu.Lock()
			f.closed++
			f.mu.Unlock()
			return
		}
		f.mu.Lock()
		fail := f.fail
		f.mu.Unlock()
		switch fail {
		case "http 401":
			http.Error(w, oasmDiagnostic, http.StatusUnauthorized)
			return
		case "http 500":
			http.Error(w, oasmDiagnostic, http.StatusInternalServerError)
			return
		case "redirect":
			http.Redirect(w, r, "http://other.example/?key="+oasmTestKey, http.StatusTemporaryRedirect)
			return
		}
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		var result any
		switch req.Method {
		case "initialize":
			f.mu.Lock()
			f.sessions++
			f.mu.Unlock()
			w.Header().Set("Mcp-Session-Id", "test-session")
			result = map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}}
		case "tools/list":
			result = map[string]any{"tools": []any{map[string]any{"name": "query_attack_surface"}, map[string]any{"name": "list_projects"}}}
		case "tools/call":
			if fail == "rpc error" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32000, "message": oasmDiagnostic}})
				return
			}
			result = map[string]any{
				"content": []any{map[string]any{"type": "text", "text": tool(req.Params.Name, req.Params.Arguments)}},
				"isError": fail == "tool error",
			}
		default:
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	t.Cleanup(f.Close)
	return f
}

func newOASMSyncServer(t *testing.T) (*Server, *db.DB) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	clean := func() {
		_, _ = pg.Exec(`DELETE FROM mcp_servers WHERE lower(name)='oasm'`)
		_, _ = pg.Exec(`DELETE FROM companies WHERE name IN ('OASM Sync Test Co','OASM Bad Targets Co')`)
		_, _ = pg.Exec(`DELETE FROM assets WHERE domain LIKE '%' || $1 OR root_domain=$1 OR ip IN ('198.51.100.7','198.51.100.8','2001:db8::8') OR domain LIKE '2001:%db8:%'`, oasmTestRootHost)
	}
	clean()
	t.Cleanup(func() { clean(); pg.Close() })
	return &Server{ctx: context.Background(), m: &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}}}, pg
}

func oasmRequest(t *testing.T, h http.HandlerFunc, method, target string, body any) (int, map[string]any, string) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(method, target, strings.NewReader(string(raw))))
	text := rec.Body.String()
	if strings.Contains(text, oasmTestKey) {
		t.Fatalf("the response leaks the API key: %s", text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("bad JSON %q: %v", text, err)
	}
	return rec.Code, out, text
}

func countRows(t *testing.T, pg *db.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := pg.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestOASMDatasourceAndStatus(t *testing.T) {
	s, pg := newOASMSyncServer(t)
	fake := newFakeOASM(t)

	if _, out, _ := oasmRequest(t, s.syncOASMStatus, "GET", "/", nil); out["exists"] != false {
		t.Fatalf("status before setup = %v", out)
	}
	if code, _, _ := oasmRequest(t, s.syncOASMDatasource, "POST", "/", map[string]string{"url": fake.URL}); code != 400 {
		t.Fatalf("a new source without a key: code = %d, want 400", code)
	}
	if code, out, _ := oasmRequest(t, s.syncOASMDatasource, "POST", "/", map[string]string{"url": fake.URL, "api_key": oasmTestKey}); code != 200 {
		t.Fatalf("save: %d %v", code, out)
	}
	if _, out, _ := oasmRequest(t, s.syncOASMStatus, "GET", "/", nil); out["reachable"] != true || out["error"] != "" {
		t.Fatalf("status = %v", out)
	}
	if n := countRows(t, pg, `SELECT count(*) FROM agent_visibility v JOIN mcp_servers m ON m.id=v.resource_id WHERE v.resource_kind='mcp' AND m.name='OASM'`); n != 0 {
		t.Fatalf("the OASM source is visible to %d agents, want none", n)
	}

	// The same URL keeps the stored key; another one must not receive it.
	if code, _, _ := oasmRequest(t, s.syncOASMDatasource, "POST", "/", map[string]string{"url": fake.URL}); code != 200 {
		t.Fatalf("same URL without a key: code = %d", code)
	}
	for _, other := range []string{"http://evil.example/api/mcp", fake.URL + "/other-app"} {
		if code, _, _ := oasmRequest(t, s.syncOASMDatasource, "POST", "/", map[string]string{"url": other}); code != 400 {
			t.Fatalf("%s without a key: code = %d, want 400", other, code)
		}
	}

	// Switched off on the MCP page: no route may use the key.
	m, err := s.findMCPByName(oasmMCPName)
	if err != nil {
		t.Fatal(err)
	}
	m.Enabled = false
	if _, err := pg.SaveMCP(m); err != nil {
		t.Fatal(err)
	}
	if code, _, text := oasmRequest(t, s.syncOASMTargets, "GET", "/", nil); code != 502 || !strings.Contains(text, "disabled") {
		t.Fatalf("a disabled source: %d %s", code, text)
	}
	m.Enabled = true
	if _, err := pg.SaveMCP(m); err != nil {
		t.Fatal(err)
	}

	fake.setDeny(true)
	_, out, _ := oasmRequest(t, s.syncOASMStatus, "GET", "/", nil)
	if msg, _ := out["error"].(string); out["reachable"] != false || !strings.Contains(msg, "asset.read") {
		t.Fatalf("status of a key without permission = %v", out)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.sessions != fake.closed {
		t.Fatalf("%d MCP sessions opened, %d closed", fake.sessions, fake.closed)
	}
}

func TestOASMLists(t *testing.T) {
	s, _ := newOASMSyncServer(t)
	fake := newFakeOASM(t)
	oasmRequest(t, s.syncOASMDatasource, "POST", "/", map[string]string{"url": fake.URL, "api_key": oasmTestKey})

	if code, out, text := oasmRequest(t, s.syncOASMProjects, "GET", "/?page=1&size=50", nil); code != 200 || out["has_next"] != false || !strings.Contains(text, `"asset_count":3`) {
		t.Fatalf("projects: %d %s", code, text)
	}
	if code, out, text := oasmRequest(t, s.syncOASMTargets, "GET", "/?search=example", nil); code != 200 || out["next_cursor"] != "" || !strings.Contains(text, oasmTestTarget) {
		t.Fatalf("targets: %d %s", code, text)
	}
	fake.mu.Lock()
	fake.stuck = true
	fake.mu.Unlock()
	if code, _, text := oasmRequest(t, s.syncOASMTargets, "GET", "/?cursor=at-1", nil); code != 502 || !strings.Contains(text, "does not advance") {
		t.Fatalf("targets with a repeated cursor: %d %s", code, text)
	}
	fake.setDeny(true)
	if code, _, text := oasmRequest(t, s.syncOASMTargets, "GET", "/", nil); code != 502 || !strings.Contains(text, "asset.read") {
		t.Fatalf("targets without permission: %d %s", code, text)
	}
}

func TestOASMSyncIngestsAssets(t *testing.T) {
	s, pg := newOASMSyncServer(t)
	fake := newFakeOASM(t)
	oasmRequest(t, s.syncOASMDatasource, "POST", "/", map[string]string{"url": fake.URL, "api_key": oasmTestKey})

	if code, _, _ := oasmRequest(t, s.syncOASMRun, "POST", "/", map[string]any{"dimension": "nope", "targets": []string{oasmTestProject}}); code != 400 {
		t.Fatalf("bad dimension: code = %d, want 400", code)
	}

	run := func() {
		t.Helper()
		code, out, text := oasmRequest(t, s.syncOASMRun, "POST", "/", map[string]any{
			"dimension": "project", "targets": []string{oasmTestProject}, "create_company": true,
		})
		if code != 200 || out["errors"] != nil || out["warnings"] != nil {
			t.Fatalf("sync: %d %s", code, text)
		}
		synced := out["synced"].(map[string]any)
		if synced["subdomain"] != 2.0 || synced["service"] != 5.0 || synced["ip"] != 3.0 {
			t.Fatalf("synced = %v", synced)
		}
	}
	const all = `SELECT count(*) FROM assets WHERE root_domain=$1 OR ip IN ('198.51.100.7','198.51.100.8','2001:db8::8')`
	run()
	first := countRows(t, pg, all, oasmTestRootHost)
	run()
	if second := countRows(t, pg, all, oasmTestRootHost); second != first {
		t.Fatalf("a second sync grew the store from %d to %d rows", first, second)
	}
	fake.mu.Lock()
	fake.down = true
	fake.mu.Unlock()
	run()
	if third := countRows(t, pg, all, oasmTestRootHost); third != first {
		t.Fatalf("failed probes grew the store from %d to %d rows", first, third)
	}

	for name, q := range map[string]string{
		"http service":           `SELECT count(*) FROM assets WHERE type='service' AND url LIKE 'https://www.' || $1 || '%' AND page_title='Home' AND status_code=200 AND technologies @> ARRAY['nginx:1.27','React']`,
		"port of another answer": `SELECT count(*) FROM assets WHERE type='service' AND domain='www.' || $1 AND port=80 AND service_name='unknown'`,
		"port of another host":   `SELECT count(*) FROM assets WHERE type='service' AND domain='www.' || $1 AND port=8080 AND service_name='unknown'`,
		"failed probe is a port": `SELECT count(*) FROM assets WHERE type='service' AND domain='www.' || $1 AND port=8443 AND service_name='unknown'`,
	} {
		if n := countRows(t, pg, q, oasmTestRootHost); n != 1 {
			t.Errorf("%s: %d rows, want 1", name, n)
		}
	}
	if n := countRows(t, pg, `SELECT count(*) FROM assets WHERE type='service' AND ip='198.51.100.7' AND port=22 AND service_name='unknown'`); n != 1 {
		t.Errorf("ip service: %d rows, want 1", n)
	}
	if n := countRows(t, pg, `SELECT count(*) FROM assets WHERE type='subdomain' AND domain='198.51.100.7'`); n != 0 {
		t.Error("an IP host was stored as a subdomain")
	}

	if n := countRows(t, pg, `SELECT count(*) FROM assets WHERE domain='other.' || $1`, oasmTestRootHost); n != 0 {
		t.Error("an answer from another host was stored as an asset")
	}

	const scope = `SELECT count(*) FROM company_scope sc JOIN companies c ON c.id=sc.company_id WHERE c.name='OASM Sync Test Co'`
	if n := countRows(t, pg, scope); n != 2 {
		t.Errorf("company scope rules = %d, want 2", n)
	}
	if n := countRows(t, pg, scope+` AND sc.approved_by_operator`); n != 0 {
		t.Errorf("%d imported scope rules are operator-approved; a sync must not open egress", n)
	}
}

func TestOASMSyncLeavesACompanyOfAnOperatorAlone(t *testing.T) {
	s, _ := newOASMSyncServer(t)
	fake := newFakeOASM(t)
	oasmRequest(t, s.syncOASMDatasource, "POST", "/", map[string]string{"url": fake.URL, "api_key": oasmTestKey})
	cs := s.companyStore()
	id, err := cs.UpsertByName("OASM Sync Test Co") // the name of the project in OASM
	if err != nil {
		t.Fatal(err)
	}
	sync := func(want int) {
		t.Helper()
		code, out, text := oasmRequest(t, s.syncOASMRun, "POST", "/", map[string]any{
			"dimension": "project", "targets": []string{oasmTestProject}, "create_company": true,
		})
		if code != 200 || out["companies"] != nil || !strings.Contains(text, "it was not changed") {
			t.Fatalf("sync: %d %s", code, text)
		}
		if scope, err := cs.GetScope(id); err != nil || len(scope) != want {
			t.Fatalf("scope = %v err = %v, want %d rules", scope, err, want)
		}
	}
	sync(0)
	if added, _, _, problems := cs.AddScope(id, []string{"operator.example"}, "mine", true); added != 1 {
		t.Fatalf("added = %d problems = %v", added, problems)
	}
	sync(1)
}

// OASM allows projects whose names differ only in case, or that are in different workspaces,
// so the name does not say where the rules of a company come from.
func TestOASMKeepsSecretsOutOfTheURL(t *testing.T) {
	s, pg := newOASMSyncServer(t)
	fake := newFakeOASM(t)
	const secret = "url-secret"
	save := func(url string) (int, string) {
		t.Helper()
		code, _, text := oasmRequest(t, s.syncOASMDatasource, "POST", "/", map[string]string{"url": url, "api_key": oasmTestKey})
		return code, text
	}
	if code, text := save(fake.URL + "?api_key=" + secret); code != 400 || strings.Contains(text, secret) {
		t.Fatalf("save a URL with a key: %d %s", code, text)
	}
	if n := countRows(t, pg, `SELECT count(*) FROM mcp_servers WHERE name='OASM'`); n != 0 {
		t.Fatalf("the refused URL left %d rows", n)
	}
	if code, text := save(fake.URL); code != 200 {
		t.Fatalf("save: %d %s", code, text)
	}

	// The MCP page stores any URL: no route may return its secret, in an error neither.
	m, err := s.findMCPByName(oasmMCPName)
	if err != nil {
		t.Fatal(err)
	}
	host := strings.TrimPrefix(fake.URL, "http://")
	for stored, shown := range map[string]string{
		fake.URL + "?api_key=" + secret:               fake.URL,
		fake.URL + "#" + secret:                       fake.URL,
		"http://user:" + secret + "@" + host:          fake.URL,
		"http://127.0.0.1:1/api/mcp?token=" + secret:  "http://127.0.0.1:1/api/mcp",
		"http://127.0.0.1:" + secret + "/api/mcp?a=b": "",
	} {
		m.URL = stored
		if _, err := pg.SaveMCP(m); err != nil {
			t.Fatal(err)
		}
		_, out, text := oasmRequest(t, s.syncOASMStatus, "GET", "/", nil)
		if out["url"] != shown || out["reachable"] != false || out["error"] == "" || strings.Contains(text, secret) {
			t.Errorf("status of %s = %s", stored, text)
		}
		for name, h := range map[string]http.HandlerFunc{"projects": s.syncOASMProjects, "targets": s.syncOASMTargets} {
			if code, _, text := oasmRequest(t, h, "GET", "/", nil); code != 502 || strings.Contains(text, secret) {
				t.Errorf("%s of %s: %d %s", name, stored, code, text)
			}
		}
	}
}

func TestOASMSyncTellsProjectsWithOneNameApart(t *testing.T) {
	s, _ := newOASMSyncServer(t)
	fake := newFakeOASM(t)
	connect := func(f *fakeOASM) {
		t.Helper()
		if code, _, text := oasmRequest(t, s.syncOASMDatasource, "POST", "/", map[string]string{"url": f.URL, "api_key": oasmTestKey}); code != 200 {
			t.Fatalf("datasource: %d %s", code, text)
		}
	}
	// sync imports the projects and checks that the company keeps the rules of the first one.
	sync := func(when string, imported, refused bool, projects ...string) {
		t.Helper()
		code, out, text := oasmRequest(t, s.syncOASMRun, "POST", "/", map[string]any{
			"dimension": "project", "targets": projects, "create_company": true,
		})
		if code != 200 || (out["companies"] != nil) != imported || strings.Contains(text, "it was not changed") != refused {
			t.Fatalf("%s: %d %s", when, code, text)
		}
		c, err := s.companyStore().GetCompanyByName("OASM Sync Test Co")
		if err != nil || c == nil {
			t.Fatalf("%s: company = %v err = %v", when, c, err)
		}
		scope, err := s.companyStore().GetScope(c.ID)
		if err != nil || len(scope) != 2 {
			t.Fatalf("%s: scope = %v err = %v, want 2 rules", when, scope, err)
		}
		for _, rule := range scope {
			if rule.Raw == "twin.example" {
				t.Fatalf("%s: the company got a target of the other project", when)
			}
		}
	}
	connect(fake)
	sync("two projects in one sync", true, true, oasmTestProject, oasmTwinProject)
	sync("the other project alone", false, true, oasmTwinProject)
	sync("the same project again", true, false, oasmTestProject)
	fake.mu.Lock()
	fake.name = "oasm  sync TEST co"
	fake.mu.Unlock()
	sync("the name spelled differently", true, false, oasmTestProject)

	connect(newFakeOASM(t))
	sync("the same id on another server", false, true, oasmTestProject)
}

func TestOASMSyncCreatesNoCompanyWithoutValidTargets(t *testing.T) {
	s, _ := newOASMSyncServer(t)
	fake := newFakeOASM(t)
	oasmRequest(t, s.syncOASMDatasource, "POST", "/", map[string]string{"url": fake.URL, "api_key": oasmTestKey})
	code, out, text := oasmRequest(t, s.syncOASMRun, "POST", "/", map[string]any{
		"dimension": "project", "targets": []string{oasmBadProject}, "create_company": true,
	})
	if code != 200 || out["companies"] != nil || !strings.Contains(text, "no valid target") || !strings.Contains(text, "1.2.3.4/99") {
		t.Fatalf("sync: %d %s", code, text)
	}
	if c, err := s.companyStore().GetCompanyByName("OASM Bad Targets Co"); err != nil || c != nil {
		t.Fatalf("company = %v err = %v, want none", c, err)
	}
}

func TestOASMDatasourceResetsInsecureForAnotherURL(t *testing.T) {
	s, pg := newOASMSyncServer(t)
	fake := newFakeOASM(t)
	save := func(url string) bool {
		t.Helper()
		if code, out, _ := oasmRequest(t, s.syncOASMDatasource, "POST", "/", map[string]string{"url": url, "api_key": oasmTestKey}); code != 200 {
			t.Fatalf("save: %d %v", code, out)
		}
		m, err := s.findMCPByName(oasmMCPName)
		if err != nil {
			t.Fatal(err)
		}
		return m.Insecure
	}
	save(fake.URL)
	m, err := s.findMCPByName(oasmMCPName)
	if err != nil {
		t.Fatal(err)
	}
	m.Insecure = true
	if _, err := pg.SaveMCP(m); err != nil {
		t.Fatal(err)
	}
	if !save(fake.URL) {
		t.Error("a new key for the same URL must keep the TLS setting")
	}
	if save(fake.URL + "/other") {
		t.Error("another URL must not inherit the disabled TLS verification")
	}
}

func TestOASMSyncByTarget(t *testing.T) {
	s, _ := newOASMSyncServer(t)
	fake := newFakeOASM(t)
	oasmRequest(t, s.syncOASMDatasource, "POST", "/", map[string]string{"url": fake.URL, "api_key": oasmTestKey})
	code, out, text := oasmRequest(t, s.syncOASMRun, "POST", "/", map[string]any{
		"dimension": "target", "targets": []string{oasmTestTarget}, "asset_types": []string{"service"}, "create_company": true,
	})
	synced, _ := out["synced"].(map[string]any)
	if code != 200 || out["errors"] != nil || synced["service"] != 5.0 || synced["subdomain"] != 0.0 {
		t.Fatalf("sync: %d %s", code, text)
	}
	if out["companies"] != nil {
		t.Fatalf("a target has no company, got %v", out["companies"])
	}
}

func TestOASMHasHTTPServiceMatchesAnySpelling(t *testing.T) {
	s, _ := newOASMSyncServer(t)
	as := s.assetStore()
	if _, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "http://[2001:db8::8]:8080", IP: "2001:db8::8"}); err != nil {
		t.Fatal(err)
	}
	// Without an address the store keeps the literal as the URL spells it.
	if _, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "http://[2001:0db8::7]:8080"}); err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{"2001:db8::7": true, "2001:0db8::7": true, "2001:DB8:0:0:0:0:0:8": true, "2001:db8::8": true, "2001:db8::9": false} {
		if got, err := as.HasHTTPService(host, 8080); err != nil || got != want {
			t.Errorf("HasHTTPService(%s) = %v, %v; want %v", host, got, err, want)
		}
	}
}

func TestOASMSyncStopsStoringWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	c := oasmCallFunc(func(context.Context, string, any) (string, error) {
		cancel() // the client goes away while OASM answers
		return oasmPage(`[{"id":"1","value":"a.example","kind":"domain"}]`, "", false), nil
	})
	run := &oasmSync{c: c, hosts: map[string]bool{}, ips: map[string]bool{}} // no store: a write would panic
	run.syncHosts(ctx, "x", "", oasmAssetQueries("project", "x"))
	if run.subdomains != 0 || !strings.Contains(strings.Join(run.errs, " "), "sync stopped") {
		t.Fatalf("subdomains = %d errs = %v", run.subdomains, run.errs)
	}
}

// OASM or a proxy before it can repeat the key in a diagnostic: no response may pass it on.
func TestOASMErrorsNeverRepeatTheAPIKey(t *testing.T) {
	s, pg := newOASMSyncServer(t)
	fake := newFakeOASM(t)
	source := map[string]string{"url": fake.URL, "api_key": oasmTestKey}
	for fail, want := range map[string]string{
		"http 401":      "refused the API key",
		"http 500":      "HTTP 500",
		"redirect":      "could not connect",
		"rpc error":     "reported an error",
		"tool error":    "reported an error",
		"refusal":       "reported an error",
		"text":          "reported an error",
		"unknown code":  "reported an error",
		"permission":    "target.read",
		"invalid query": "query",
		"not json":      "not valid",
	} {
		t.Run(fail, func(t *testing.T) {
			fake.setFail("")
			if code, _, text := oasmRequest(t, s.syncOASMDatasource, "POST", "/", source); code != 200 {
				t.Fatalf("save: %d %s", code, text)
			}
			fake.setFail(fail)
			check := func(route, text string) {
				t.Helper()
				if strings.Contains(text, oasmTestKey) || strings.Contains(text, "upstream diagnostic") {
					t.Errorf("%s repeats the diagnostic: %s", route, text)
				}
				if !strings.Contains(text, want) {
					t.Errorf("%s = %s, want it to mention %q", route, text, want)
				}
			}
			for route, c := range map[string]struct {
				h    http.HandlerFunc
				body any
			}{
				"status":   {s.syncOASMStatus, nil},
				"projects": {s.syncOASMProjects, nil},
				"targets":  {s.syncOASMTargets, nil},
				"sync": {s.syncOASMRun, map[string]any{
					"dimension": "project", "targets": []string{oasmTestProject}, "create_company": true,
				}},
			} {
				raw, _ := json.Marshal(c.body)
				rec := httptest.NewRecorder()
				c.h(rec, httptest.NewRequest("POST", "/", strings.NewReader(string(raw))))
				check(route, rec.Body.String())
			}
			if !strings.HasPrefix(fail, "http ") && fail != "redirect" {
				return // the connection works, so saving records no error
			}
			if code, _, text := oasmRequest(t, s.syncOASMDatasource, "POST", "/", source); code != 200 {
				t.Fatalf("save: %d %s", code, text)
			}
			var stored string
			if err := pg.QueryRow(`SELECT COALESCE(last_connect_err,'') FROM mcp_servers WHERE name='OASM'`).Scan(&stored); err != nil {
				t.Fatal(err)
			}
			check("the stored connection error", stored)
		})
	}
}

func TestOASMErrorTextNamesTheKind(t *testing.T) {
	dial := func(err error) error { return &url.Error{Op: "Post", URL: "http://oasm.example", Err: err} }
	for want, err := range map[string]error{
		"could not connect":     dial(errors.New("connect: permission denied")),
		"certificate":           dial(&tls.CertificateVerificationError{Err: errors.New("unknown authority")}),
		"in time":               dial(context.DeadlineExceeded),
		"cancelled":             dial(context.Canceled),
		"HTTP 404":              fmt.Errorf("renewal failed: %w", &mcphttp.HTTPError{StatusCode: 404}),
		"busy":                  &oasmError{Code: "BUSY"},
		"refused the API key":   &oasmError{Message: "Not executed: the API key is no longer valid for this workspace."},
		"lacks a permission":    &oasmError{Message: "Not executed: the API key lacks the \"new.read\" workspace permission for this."},
		"larger than the limit": fmt.Errorf("list: %w", oasmLocalError("larger than the limit")),
	} {
		if got := oasmErrorText(err); !strings.Contains(got, want) {
			t.Errorf("oasmErrorText(%v) = %q, want it to mention %q", err, got, want)
		}
	}
}

func TestOASMSyncReportsPermissionErrors(t *testing.T) {
	s, _ := newOASMSyncServer(t)
	fake := newFakeOASM(t)
	oasmRequest(t, s.syncOASMDatasource, "POST", "/", map[string]string{"url": fake.URL, "api_key": oasmTestKey})
	fake.setDeny(true)
	code, out, text := oasmRequest(t, s.syncOASMRun, "POST", "/", map[string]any{"dimension": "target", "targets": []string{oasmTestTarget}})
	if code != 200 || out["errors"] == nil || !strings.Contains(text, "asset.read") {
		t.Fatalf("sync without permission: %d %s", code, text)
	}
}
