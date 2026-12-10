package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

// The routes requireAuth serves without a session. They must be exactly the
// routes tagged perm.Public.
var wantPublicRoutes = []string{
	"GET /api/auth/status",
	"POST /api/auth/init",
	"POST /api/auth/login",
	"GET /api/health",
	"GET /api/ready",
}

// Every API route is registered with a permission, and the public ones are
// exactly the routes requireAuth exempts.
func TestEveryRouteHasPermission(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	mux := s.apiRoutes()
	if len(mux.perms) < 250 {
		t.Fatalf("only %d routes recorded; the route table looks incomplete", len(mux.perms))
	}
	var public []string
	var nPublic, nAuth, nReadOnly, nAdmin int
	for pattern, p := range mux.perms {
		switch p {
		case perm.Public:
			public = append(public, pattern)
			nPublic++
		case perm.Authenticated:
			nAuth++
		case perm.ReadOnly:
			if !strings.HasPrefix(pattern, "GET ") {
				t.Errorf("%s: non-GET route registered as perm.ReadOnly", pattern)
			}
			nReadOnly++
		case perm.Admin:
			nAdmin++
		default:
			t.Errorf("%s: unknown permission %v", pattern, p)
		}
	}
	if nPublic != 5 || nAuth != 2 || nReadOnly != 47 || nAdmin != 269 || len(mux.perms) != 323 {
		t.Errorf("route counts = total:%d (public=%d auth=%d readonly=%d admin=%d), want 323 (5/2/47/269)",
			len(mux.perms), nPublic, nAuth, nReadOnly, nAdmin)
	}
	slices.Sort(public)
	want := slices.Clone(wantPublicRoutes)
	slices.Sort(want)
	if !slices.Equal(public, want) {
		t.Errorf("public routes = %v, want %v", public, want)
	}

	// requireAuth without a token: a route is served only if it is public.
	wildcard := regexp.MustCompile(`\{[^}]*\}`)
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	for pattern, p := range mux.perms {
		method, path, ok := strings.Cut(pattern, " ")
		if !ok {
			t.Errorf("%s: pattern has no method", pattern)
			continue
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, wildcard.ReplaceAllString(path, "x"), nil))
		if exempt := rec.Code == 204; exempt != (p == perm.Public) {
			t.Errorf("%s: requireAuth exempt=%v, but permission is %v", pattern, exempt, p)
		}
	}
}

// No file in the package registers an API route without Server.handle. The
// only allowed direct calls are the one inside handle and the two root mux
// routes that split /api/ from the web UI: root.Handle("/api/", ...) and
// root.HandleFunc("/", ...). Any other root route, such as
// root.HandleFunc("GET /api/leak", ...), would skip requireAuth.
func TestNoRawRouteRegistration(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") {
				return true
			}
			recv, _ := sel.X.(*ast.Ident)
			switch {
			case name == "routes.go" && recv != nil && recv.Name == "mux":
			case name == "server.go" && recv != nil && recv.Name == "root" && rootRouteAllowed(sel.Sel.Name, call):
			default:
				t.Errorf("%s: raw %s call; register API routes with s.handle", fset.Position(call.Pos()), sel.Sel.Name)
			}
			return true
		})
	}
}

// rootRouteAllowed reports whether a root mux call registers one of the two
// allowed patterns.
func rootRouteAllowed(method string, call *ast.CallExpr) bool {
	if len(call.Args) == 0 {
		return false
	}
	lit, ok := call.Args[0].(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	pattern, err := strconv.Unquote(lit.Value)
	if err != nil {
		return false
	}
	return (method == "Handle" && pattern == "/api/") || (method == "HandleFunc" && pattern == "/")
}

// The real handler answers 401 without a session for every authenticated
// route, so the permission check is part of the production chain.
func TestHandlerDeniesAuthenticatedRoutesWithoutSession(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	h := s.Handler()
	wildcard := regexp.MustCompile(`\{[^}]*\}`)
	for pattern, p := range s.apiRoutes().perms {
		if p != perm.Authenticated && p != perm.ReadOnly && p != perm.Admin {
			continue
		}
		method, path, _ := strings.Cut(pattern, " ")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, wildcard.ReplaceAllString(path, "x"), nil))
		if rec.Code != 401 {
			t.Errorf("%s without a session: status %d, want 401", pattern, rec.Code)
		}
	}
}

// A route added to the mux without a permission is denied with 403, even
// with a valid session, and an authenticated route needs a session even when
// its path falls under the /api/auth/ prefix that requireAuth exempts.
// Unknown paths and methods behave as before. The routes go through
// handlerFor, the same chain Handler builds.
func TestUntaggedRouteIsForbidden(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	mux := newAPIMux()
	s.handle(mux, "GET /api/tagged", perm.Authenticated, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	s.handle(mux, "GET /api/auth/open", perm.Public, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	reached := false
	mux.HandleFunc("GET /api/untagged/{id}", func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(204)
	})
	mux.HandleFunc("GET /api/auth/untagged", func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(204)
	})
	wildcardReached := false
	s.handle(mux, "GET /api/{kind}/items/list", perm.Authenticated, func(w http.ResponseWriter, _ *http.Request) {
		wildcardReached = true
		w.WriteHeader(204)
	})
	h := s.handlerFor(mux)
	for _, tc := range []struct {
		method, path string
		bearer       bool
		want         int
	}{
		{"GET", "/api/tagged", true, 204},
		{"GET", "/api/tagged", false, 401},
		{"GET", "/api/auth/open", false, 204},
		{"GET", "/api/untagged/1", true, 403},
		{"GET", "/api/untagged/1", false, 401},
		{"GET", "/api/auth/untagged", false, 403},
		{"GET", "/api/missing", true, 404},
		{"POST", "/api/tagged", true, 405},
		{"GET", "/api//tagged", true, 307}, // the mux's own path clean-up redirect, as before
	} {
		reached = false
		r := httptest.NewRequest(tc.method, tc.path, nil)
		if tc.bearer {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != tc.want || reached {
			t.Errorf("%s %s bearer=%v: status=%d reached=%v, want %d", tc.method, tc.path, tc.bearer, rec.Code, reached, tc.want)
		}
	}

	// "GET /api/{kind}/items/list" matches /api/auth/items/list, which requireAuth
	// exempts by prefix. The recorded permission still requires a session.
	for _, tc := range []struct {
		bearer bool
		want   int
	}{{false, 401}, {true, 204}} {
		wildcardReached = false
		r := httptest.NewRequest("GET", "/api/auth/items/list", nil)
		if tc.bearer {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != tc.want || wildcardReached != tc.bearer {
			t.Errorf("GET /api/auth/items/list bearer=%v: status=%d reached=%v, want %d", tc.bearer, rec.Code, wildcardReached, tc.want)
		}
	}
}

func TestHandleWithoutPermissionPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("handle with a zero permission did not panic")
		}
	}()
	(&Server{}).handle(newAPIMux(), "GET /api/x", 0, func(http.ResponseWriter, *http.Request) {})
}

func TestAdminPermEnforcesRole(t *testing.T) {
	store := newMemSessions()
	store.users["viewer"] = &db.User{ID: 2, Username: "viewer", Source: db.UserSourceLocal, Role: db.RoleReadOnly}
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}

	adminTok, err := s.issueSessionForUser(httptest.NewRequest("POST", "/api/auth/login", nil), &db.User{ID: 1, Username: artexUsername, Source: db.UserSourceLocal, Role: db.RoleAdmin}, 0)
	if err != nil {
		t.Fatal(err)
	}
	roTok, err := s.issueSessionForUser(httptest.NewRequest("POST", "/api/auth/login", nil), store.users["viewer"], 0)
	if err != nil {
		t.Fatal(err)
	}

	mux := newAPIMux()
	s.handle(mux, "GET /api/admin-only", perm.Admin, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	h := s.handlerFor(mux)

	for _, tc := range []struct {
		name string
		tok  string
		want int
	}{
		{"unauthenticated", "", 401},
		{"readonly", roTok, 403},
		{"admin", adminTok, 204},
	} {
		r := httptest.NewRequest("GET", "/api/admin-only", nil)
		if tc.tok != "" {
			r.Header.Set("Authorization", "Bearer "+tc.tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != tc.want {
			t.Errorf("%s: status=%d want %d (body=%s)", tc.name, rec.Code, tc.want, rec.Body.String())
		}
		if tc.want == http.StatusForbidden && !strings.Contains(rec.Body.String(), "admin role required") {
			t.Errorf("%s: 403 body=%q, want admin role required", tc.name, rec.Body.String())
		}
	}
}

func TestHandleReadOnlyNonGETPanics(t *testing.T) {
	noop := func(http.ResponseWriter, *http.Request) {}
	for _, pattern := range []string{
		"POST /api/tasks",
		"PUT /api/settings",
		"PATCH /api/tasks/{id}",
		"DELETE /api/tasks/{id}",
		"/api/tasks",
	} {
		t.Run(pattern, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("handle(%q, perm.ReadOnly) did not panic", pattern)
				}
			}()
			(&Server{}).handle(newAPIMux(), pattern, perm.ReadOnly, noop)
		})
	}
}

var routePatternParamRe = regexp.MustCompile(`\{[^}]+\}`)

func materializeRoutePattern(pattern string) (method, path string) {
	parts := strings.SplitN(pattern, " ", 2)
	method, raw := parts[0], parts[1]
	path = routePatternParamRe.ReplaceAllStringFunc(raw, func(tok string) string {
		if strings.HasSuffix(tok, "...}") {
			return "scripts/sample.py"
		}
		switch tok {
		case "{key}", "{name}", "{kind}", "{requestID}":
			return "sample"
		default:
			return "1"
		}
	})
	return method, path
}

func newBareRoleServer(t *testing.T) (*Server, http.Handler, string, string) {
	t.Helper()
	store := newMemSessions()
	store.users["viewer"] = &db.User{
		ID:       2,
		Username: "viewer",
		Source:   db.UserSourceLocal,
		Role:     db.RoleReadOnly,
	}
	s := &Server{
		jwtKey:     []byte("0123456789abcdef0123456789abcdef"),
		sessions:   store,
		loginLimit: newLoginLimiter(time.Now),
		pwdLimit:   newLoginLimiter(time.Now),
	}
	adminTok, err := s.issueSessionForUser(httptest.NewRequest("POST", "/api/auth/login", nil), store.users[strings.ToLower(artexUsername)], 0)
	if err != nil {
		t.Fatal(err)
	}
	roTok, err := s.issueSessionForUser(httptest.NewRequest("POST", "/api/auth/login", nil), store.users["viewer"], 0)
	if err != nil {
		t.Fatal(err)
	}
	return s, s.Handler(), adminTok, roTok
}

func assertAdminForbidden(t *testing.T, label string, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusForbidden {
		t.Errorf("%s: status=%d want 403; body=%s", label, w.Code, w.Body.String())
		return
	}
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Error != "admin role required" {
		t.Errorf("%s: 403 body=%q, want {\"error\":\"admin role required\"}", label, w.Body.String())
	}
}

func TestReadOnlyDeniedOnAllMutatingFamilies(t *testing.T) {
	s, h, _, roTok := newBareRoleServer(t)

	cases := []struct {
		family string
		method string
		path   string
	}{
		// Users
		{"users create", "POST", "/api/users"},
		{"users patch", "PATCH", "/api/users/1"},
		{"users reset-password", "POST", "/api/users/1/reset-password"},
		{"users delete", "DELETE", "/api/users/1"},
		// Tasks create/control/delete/scope/active/metadata/credentials/intents
		{"tasks create", "POST", "/api/tasks"},
		{"tasks control", "POST", "/api/tasks/1/control"},
		{"tasks control batch", "POST", "/api/tasks/control/batch"},
		{"tasks retarget", "POST", "/api/tasks/1/retarget"},
		{"tasks extend", "POST", "/api/tasks/1/extend"},
		{"tasks delete", "DELETE", "/api/tasks/1"},
		{"tasks patch", "PATCH", "/api/tasks/1"},
		{"tasks scope add", "POST", "/api/tasks/1/scope"},
		{"tasks scope delete", "DELETE", "/api/tasks/1/scope/1"},
		{"tasks active", "POST", "/api/active"},
		{"tasks credentials add", "POST", "/api/tasks/1/credentials"},
		{"tasks credentials delete", "DELETE", "/api/tasks/1/credentials/1"},
		{"tasks intercept rule create", "POST", "/api/tasks/1/intercept-rules"},
		{"tasks target-pin revoke", "POST", "/api/tasks/1/target-pins/1/revoke"},
		{"tasks goals add", "POST", "/api/tasks/1/goals"},
		{"tasks constraints add", "POST", "/api/tasks/1/constraints"},
		{"tasks llm chain", "PUT", "/api/tasks/1/llm"},
		{"tasks intent control", "POST", "/api/tasks/1/intents/1/control"},
		{"tasks intent messages", "POST", "/api/tasks/1/intents/1/messages"},
		{"tasks intent rerun", "POST", "/api/tasks/1/intents/1/rerun"},
		{"tasks intents rerun-blocked", "POST", "/api/tasks/1/intents/rerun-blocked"},
		{"task categories create", "POST", "/api/task-categories"},
		{"task templates create", "POST", "/api/task-templates"},
		// Task archives
		{"archives queue", "POST", "/api/tasks/1/archive"},
		{"archives batch", "POST", "/api/tasks/archive/batch"},
		{"archives restore", "POST", "/api/task-archives/1/restore"},
		{"archives delete", "DELETE", "/api/task-archives/1"},
		// Workspace
		{"workspace write", "POST", "/api/workspace/write"},
		{"workspace mkdir", "POST", "/api/workspace/mkdir"},
		{"workspace upload", "POST", "/api/workspace/upload"},
		{"workspace delete", "DELETE", "/api/workspace/delete"},
		// Assets & companies
		{"assets insert", "POST", "/api/assets"},
		{"assets delete", "DELETE", "/api/assets"},
		{"companies create", "POST", "/api/companies"},
		{"companies delete", "DELETE", "/api/companies/1"},
		{"companies scope", "POST", "/api/companies/1/scope"},
		{"companies reattribute", "POST", "/api/companies/reattribute"},
		// Findings & exploration mutations
		{"findings deepen", "POST", "/api/exploration/findings/1/deepen"},
		{"findings retest", "POST", "/api/exploration/findings/1/retests"},
		{"findings patch", "PATCH", "/api/exploration/findings/1"},
		{"findings delete", "DELETE", "/api/exploration/findings/1"},
		{"findings bulk-status", "POST", "/api/exploration/findings/bulk-status"},
		{"findings bulk-report-state", "POST", "/api/exploration/findings/bulk-report-state"},
		{"findings traffic bind", "POST", "/api/exploration/findings/1/traffic"},
		{"findings traffic edit", "PATCH", "/api/exploration/findings/1/traffic/1"},
		{"findings traffic delete", "DELETE", "/api/exploration/findings/1/traffic/1"},
		{"findings traffic order", "PUT", "/api/exploration/findings/1/traffic/order"},
		{"main-session new", "POST", "/api/exploration/main-session/new"},
		{"gc", "POST", "/api/gc"},
		// Traffic ingest/replay/delete/rewrite/hooks + proxy pool
		{"traffic ingest", "POST", "/api/traffic/ingest"},
		{"traffic replay", "POST", "/api/traffic/replay"},
		{"traffic import har", "POST", "/api/traffic/import/har"},
		{"traffic delete", "DELETE", "/api/traffic"},
		{"traffic delete all", "DELETE", "/api/traffic/all"},
		{"traffic rewrite create", "POST", "/api/traffic/rewrite-rules"},
		{"proxy-pool create", "POST", "/api/proxy-pool"},
		{"proxy-pool patch", "PATCH", "/api/proxy-pool/1"},
		{"proxy-pool delete", "DELETE", "/api/proxy-pool/1"},
		{"proxy-pool activate", "POST", "/api/proxy-pool/1/activate"},
		{"traffic hooks create", "POST", "/api/traffic/hooks"},
		{"traffic hooks dry-run", "POST", "/api/traffic/hooks/dry-run"},
		{"traffic hooks rollback", "POST", "/api/traffic/hooks/1/rollback"},
		// LLM records delete
		{"llm records delete", "DELETE", "/api/llm/records"},
		// Settings, notify, chat-bridges, and */test routes
		{"settings put", "PUT", "/api/settings"},
		{"settings web-search test", "POST", "/api/settings/web-search/test"},
		{"settings global-proxy test", "POST", "/api/settings/global-proxy/test"},
		{"settings python detect", "POST", "/api/settings/python/detect"},
		{"notify channel create", "POST", "/api/notify/channels"},
		{"notify channel test", "POST", "/api/notify/channels/1/test"},
		{"notify delivery retry", "POST", "/api/notify/deliveries/1/retry"},
		{"chat-bridges put", "PUT", "/api/chat-bridges/telegram"},
		{"chat-bridges test", "POST", "/api/chat-bridges/telegram/test"},
		// Chat, conversations, side-questions
		{"chat post", "POST", "/api/chat"},
		{"chat upload", "POST", "/api/chat/upload"},
		{"chat stop", "POST", "/api/tasks/1/chat/stop"},
		{"conversations create", "POST", "/api/conversations"},
		{"conversations messages", "POST", "/api/conversations/1/messages"},
		{"conversations target-pin revoke", "POST", "/api/conversations/1/target-pins/1/revoke"},
		{"side-questions conv post", "POST", "/api/conversations/1/side-questions"},
		{"side-questions conv delete", "DELETE", "/api/conversations/1/side-questions"},
		{"side-questions task post", "POST", "/api/tasks/1/chat/side-questions"},
		{"side-questions intent post", "POST", "/api/tasks/1/intents/1/side-questions"},
		{"side-questions cancel", "POST", "/api/side-questions/req1/cancel"},
		// Agents, prompts, triggers, visibility
		{"agents create", "POST", "/api/agents"},
		{"agents prompt put", "PUT", "/api/agents/main/prompt"},
		{"agents prompt preview", "POST", "/api/agents/main/prompt/preview"},
		{"agents triggers create", "POST", "/api/agents/main/triggers"},
		{"visibility toggle", "POST", "/api/visibility/toggle"},
		{"visibility skill toggle", "POST", "/api/visibility/skill/toggle"},
		// Tools, MCP, skills
		{"tools update", "PUT", "/api/tools/bash"},
		{"tools custom create", "POST", "/api/tools/custom"},
		{"tools custom test", "POST", "/api/tools/custom/test"},
		{"mcp save", "POST", "/api/mcp"},
		{"mcp refresh", "POST", "/api/mcp/1/refresh"},
		{"skills create", "POST", "/api/skills"},
		{"skills upload", "POST", "/api/skills/upload"},
		{"skills file write", "PUT", "/api/skills/foo/files/a.py"},
		{"skills file delete", "DELETE", "/api/skills/foo/files/a.py"},
		// ScopeSentry
		{"scopesentry datasource", "POST", "/api/sync/scopesentry/datasource"},
		{"scopesentry sync", "POST", "/api/sync/scopesentry/sync"},
		// LLM config / profiles / policy / test / models
		{"llm set", "POST", "/api/llm"},
		{"llm test", "POST", "/api/llm/test"},
		{"llm policy preview", "POST", "/api/llm/policy"},
		{"llm profiles save", "POST", "/api/llm/profiles"},
		{"llm profiles active", "POST", "/api/llm/profiles/active"},
		{"llm profiles delete", "DELETE", "/api/llm/profiles/1"},
		{"llm retry-policy", "POST", "/api/llm/retry-policy"},
		{"llm pool reset", "POST", "/api/llm/pool/reset"},
		{"llm models", "POST", "/api/llm/models"},
		// Intercept & target-gate
		{"intercept rules create", "POST", "/api/intercept/rules"},
		{"asset-intercept rules create", "POST", "/api/asset-intercept/rules"},
		{"intercept decide", "POST", "/api/intercept/pending/1/decide"},
		{"intercept batch-decide", "POST", "/api/intercept/pending/batch-decide"},
		{"intercept always-allow", "POST", "/api/intercept/pending/1/always-allow"},
		{"intercept tool-config", "PUT", "/api/intercept/tool-config"},
		{"target-gate exemptions", "PUT", "/api/target-gate/exemptions"},
		{"intercept judge", "PUT", "/api/intercept/judge"},
		// Shared browser
		{"browser start", "POST", "/api/browser/start"},
		{"browser control", "POST", "/api/browser/control"},
		{"browser input", "POST", "/api/browser/input"},
	}

	for _, tc := range cases {
		w := doAuthedJSON(t, h, tc.method, tc.path, roTok, `{}`)
		assertAdminForbidden(t, fmt.Sprintf("[%s] %s %s", tc.family, tc.method, tc.path), w)
	}

	// Exhaustive sweep: EVERY non-GET perm.Admin route MUST return 403 for readonly.
	checked := 0
	for pattern, p := range s.apiRoutes().perms {
		if p != perm.Admin || strings.HasPrefix(pattern, "GET ") {
			continue
		}
		method, path := materializeRoutePattern(pattern)
		w := doAuthedJSON(t, h, method, path, roTok, `{}`)
		assertAdminForbidden(t, fmt.Sprintf("[sweep] %s (%s %s)", pattern, method, path), w)
		checked++
	}
	if checked != 182 {
		t.Fatalf("mutating admin sweep checked %d routes, want 182", checked)
	}
}

func TestReadOnlyDeniedOnAllSensitiveGETExceptions(t *testing.T) {
	s, h, _, roTok := newBareRoleServer(t)

	sensitiveGETs := []string{
		// ScopeSentry outbound GETs
		"/api/sync/scopesentry/status",
		"/api/sync/scopesentry/projects",
		"/api/sync/scopesentry/tasks",
		// Workspace / data/ file reads
		"/api/workspace/list",
		"/api/workspace/read",
		"/api/workspace/download",
		// Raw traffic, HAR, rewrite rules, tamper hooks, proxy pool
		"/api/traffic",
		"/api/traffic/hosts",
		"/api/traffic/exchange",
		"/api/traffic/stream",
		"/api/traffic/blob",
		"/api/traffic/export/har",
		"/api/traffic/rewrite-rules",
		"/api/proxy-pool",
		"/api/traffic/hooks",
		"/api/traffic/hooks/1/versions",
		// Finding raw traffic evidence & export, audit, activity detail
		"/api/exploration/findings/1/traffic/1",
		"/api/exploration/findings/1/traffic/1/body",
		"/api/exploration/findings/export",
		"/api/audit",
		"/api/exploration/activity/1",
		// LLM wire records & raw commands
		"/api/llm/records",
		"/api/llm/records/1",
		"/api/llm/context/summary",
		"/api/llm/records/tasks",
		"/api/commands",
		// Tools, MCP, skills
		"/api/tools",
		"/api/mcp",
		"/api/mcp/1/tools",
		"/api/skills",
		"/api/skills/missing",
		"/api/skills/foo/usage",
		"/api/skills/foo/files",
		"/api/skills/foo/files/a.py",
		// Task credentials, intercept rules, target pins, egress audit
		"/api/tasks/1/credentials",
		"/api/tasks/1/intercept-rules",
		"/api/tasks/1/target-pins",
		"/api/tasks/1/egress",
		// Settings, notify, chat-bridges, LLM config/profiles
		"/api/settings",
		"/api/settings/noise",
		"/api/notify/meta",
		"/api/notify/channels",
		"/api/notify/deliveries",
		"/api/chat-bridges",
		"/api/llm",
		"/api/llm/profiles",
		"/api/llm/retry-policy",
		"/api/llm/pool",
		// Agents, prompts, triggers, visibility
		"/api/agents",
		"/api/agents/main",
		"/api/agents/main/triggers",
		"/api/agents/main/prompts",
		"/api/agents/main/variables",
		"/api/agents/main/visibility",
		"/api/visibility/mcp/1",
		"/api/visibility/skill/foo",
		// Interception, approvals, target-gate, judge
		"/api/intercept/rules",
		"/api/asset-intercept/rules",
		"/api/intercept/pending",
		"/api/intercept/pending/1",
		"/api/intercept/history",
		"/api/intercept/history/1",
		"/api/intercept/history/1/execution",
		"/api/intercept/task/1",
		"/api/intercept/task/1/pending-summary",
		"/api/intercept/tool-config",
		"/api/intercept/judge",
		"/api/intercept/judge/usage",
		"/api/target-gate/exemptions",
		"/api/target-gate/exemptions/history",
		"/api/target-gate/posture",
		// Logs (including SSE)
		"/api/logs",
		"/api/logs/history",
		"/api/logs/stream",
		// Shared browser (including SSE)
		"/api/browser/status",
		"/api/browser/stream",
		// Chat, conversations, side-questions (including SSE)
		"/api/chat/mentions",
		"/api/tasks/1/chat/status",
		"/api/conversations",
		"/api/conversations/1/messages",
		"/api/conversations/1/messages/1",
		"/api/conversations/1/target-pins",
		"/api/conversations/1/side-questions",
		"/api/tasks/1/chat/side-questions",
		"/api/tasks/1/intents/1/side-questions",
		"/api/side-questions/req1/events",
		// User management
		"/api/users",
	}

	if len(sensitiveGETs) != 87 {
		t.Fatalf("sensitiveGETs list has %d entries, want 87", len(sensitiveGETs))
	}
	for _, path := range sensitiveGETs {
		w := doAuthedJSON(t, h, "GET", path, roTok, "")
		assertAdminForbidden(t, "GET "+path, w)
	}

	// Exhaustive sweep: EVERY GET perm.Admin route MUST return 403 for readonly.
	checked := 0
	for pattern, p := range s.apiRoutes().perms {
		if p != perm.Admin || !strings.HasPrefix(pattern, "GET ") {
			continue
		}
		method, path := materializeRoutePattern(pattern)
		w := doAuthedJSON(t, h, method, path, roTok, "")
		assertAdminForbidden(t, fmt.Sprintf("[sweep] %s (%s %s)", pattern, method, path), w)
		checked++
	}
	if checked != 87 {
		t.Fatalf("sensitive GET sweep checked %d routes, want 87", checked)
	}
}

func newRBACPGTestServer(t *testing.T) (*Server, http.Handler, *Task, int64, string, string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	if m.pg == nil {
		m.Close()
		db.SkipNoPG(t)
	}
	resetAuthUsersForTest(t, m.pg)
	task, err := m.CreateTask("rbac test task", "readonly verification", nil, 0, 0)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	ctx, cancel := context.WithCancel(context.Background())
	td := t.TempDir()
	s := New(ctx, m, td, td, td)

	adminUser, err := m.pg.GetUserByUsername(artexUsername)
	if err != nil || adminUser == nil {
		stopTestServer(t, s, cancel)
		_ = m.pg.DeleteTask(tid)
		_ = m.Close()
		t.Fatalf("get ARTEX admin: %v, %v", adminUser, err)
	}
	roUser, err := m.pg.CreateLocalUser("viewer", string(dummyBcryptHash), db.RoleReadOnly)
	if err != nil {
		stopTestServer(t, s, cancel)
		_ = m.pg.DeleteTask(tid)
		_ = m.Close()
		t.Fatalf("create readonly user: %v", err)
	}
	adminTok, err := s.issueSessionForUser(httptest.NewRequest("POST", "/api/auth/login", nil), adminUser, s.pwdVersion.Load())
	if err != nil {
		stopTestServer(t, s, cancel)
		_ = m.pg.DeleteTask(tid)
		_ = m.Close()
		t.Fatalf("issue admin session: %v", err)
	}
	roTok, err := s.issueSessionForUser(httptest.NewRequest("POST", "/api/auth/login", nil), roUser, s.pwdVersion.Load())
	if err != nil {
		stopTestServer(t, s, cancel)
		_ = m.pg.DeleteTask(tid)
		_ = m.Close()
		t.Fatalf("issue readonly session: %v", err)
	}

	input := db.RecordFindingInput{
		TaskID:        tid,
		ExplorationID: task.ExpID,
		Worker:        "test",
		VulnClass:     "TEST",
		Summary:       "readonly safe finding summary",
		Name:          "ReadOnly Test Finding",
		Severity:      "low",
	}
	rec, err := s.evidenceStore().Record(context.Background(), input, nil)
	if err != nil {
		stopTestServer(t, s, cancel)
		_ = m.pg.DeleteTask(tid)
		resetAuthUsersForTest(t, m.pg)
		_ = m.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stopTestServer(t, s, cancel)
		_, _ = m.pg.DeleteFindingsByTask(tid)
		_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_ = m.pg.DeleteTask(tid)
		resetAuthUsersForTest(t, m.pg)
		_ = m.Close()
	})
	return s, s.Handler(), task, rec.FindingID, adminTok, roTok
}

func TestRoleMatrixAndStreaming(t *testing.T) {
	s, h, task, findingID, adminTok, roTok := newRBACPGTestServer(t)

	t.Run("SafeReadsAndHealth", func(t *testing.T) {
		// Verify GET /api/health returns authenticated metadata for readonly WITHOUT
		// triggering the outbound updates.newerVersion fetch, while admin DOES trigger it.
		var fetchCalls int
		prevUpdates := updates
		updates = &updateCheck{
			enabled: true,
			fetch: func(context.Context) (string, error) {
				fetchCalls++
				return "v99.0.0", nil
			},
		}
		t.Cleanup(func() { updates = prevUpdates })

		wHealthAnon := doAuthedJSON(t, h, "GET", "/api/health", "", "")
		if wHealthAnon.Code != 200 || strings.TrimSpace(wHealthAnon.Body.String()) != `{"ok":true}` {
			t.Fatalf("unauthed /api/health: status=%d body=%s", wHealthAnon.Code, wHealthAnon.Body.String())
		}
		if fetchCalls != 0 {
			t.Fatalf("unauthed /api/health triggered %d update fetches, want 0", fetchCalls)
		}

		wHealthRO := doAuthedJSON(t, h, "GET", "/api/health", roTok, "")
		if wHealthRO.Code != 200 {
			t.Fatalf("readonly /api/health: status=%d body=%s", wHealthRO.Code, wHealthRO.Body.String())
		}
		var healthRO map[string]any
		if err := json.Unmarshal(wHealthRO.Body.Bytes(), &healthRO); err != nil {
			t.Fatalf("readonly /api/health json: %v", err)
		}
		if healthRO["service"] != "artex" || healthRO["version"] != BuildVersion {
			t.Fatalf("readonly /api/health missing metadata: %s", wHealthRO.Body.String())
		}
		if _, hasLatest := healthRO["latest_version"]; hasLatest {
			t.Fatalf("readonly /api/health unexpectedly exposed latest_version: %s", wHealthRO.Body.String())
		}
		if fetchCalls != 0 {
			t.Fatalf("readonly /api/health triggered %d outbound update checks, want 0", fetchCalls)
		}

		wHealthAdmin := doAuthedJSON(t, h, "GET", "/api/health", adminTok, "")
		if wHealthAdmin.Code != 200 {
			t.Fatalf("admin /api/health: status=%d body=%s", wHealthAdmin.Code, wHealthAdmin.Body.String())
		}
		if fetchCalls != 1 {
			t.Fatalf("admin /api/health update fetch calls = %d, want 1", fetchCalls)
		}

		// Safe read surface: every route MUST return 200 for both readonly and admin.
		safeReads := []string{
			"/api/auth/me",
			"/api/ready",
			"/api/stats",
			"/api/tasks",
			"/api/skill-gaps",
			"/api/task-categories",
			"/api/task-templates",
			fmt.Sprintf("/api/tasks/%s", task.ID),
			fmt.Sprintf("/api/tasks/%s/outcome", task.ID),
			fmt.Sprintf("/api/tasks/%s/lessons", task.ID),
			fmt.Sprintf("/api/tasks/%s/coverage", task.ID),
			fmt.Sprintf("/api/tasks/%s/coverage-graph", task.ID),
			fmt.Sprintf("/api/tasks/%s/asset-refs?asset_id=1", task.ID),
			fmt.Sprintf("/api/tasks/%s/intent-assets", task.ID),
			fmt.Sprintf("/api/tasks/%s/scope", task.ID),
			fmt.Sprintf("/api/tasks/%s/goals", task.ID),
			fmt.Sprintf("/api/tasks/%s/constraints", task.ID),
			fmt.Sprintf("/api/tasks/%s/llm/resolution", task.ID),
			"/api/task-archives",
			"/api/assets",
			"/api/assets/counts",
			"/api/companies",
			fmt.Sprintf("/api/exploration/frontier?task=%s", task.ID),
			fmt.Sprintf("/api/exploration/findings?task=%s", task.ID),
			fmt.Sprintf("/api/exploration/findings/groups?task=%s", task.ID),
			fmt.Sprintf("/api/exploration/findings/asset-tree?task=%s", task.ID),
			fmt.Sprintf("/api/exploration/findings/stats?task=%s", task.ID),
			fmt.Sprintf("/api/exploration/findings/%d", findingID),
			fmt.Sprintf("/api/exploration/findings/%d/lineage", findingID),
			fmt.Sprintf("/api/exploration/findings/%d/retests", findingID),
			fmt.Sprintf("/api/exploration/findings/%d/traffic", findingID),
			"/api/exploration/findings/retests/active",
			fmt.Sprintf("/api/exploration/intents?task=%s", task.ID),
			fmt.Sprintf("/api/exploration/graph?task=%s", task.ID),
			fmt.Sprintf("/api/exploration/nodes?task=%s", task.ID),
			fmt.Sprintf("/api/exploration/activity?task=%s", task.ID),
			fmt.Sprintf("/api/exploration/activity/history?task=%s&session=main", task.ID),
			fmt.Sprintf("/api/exploration/main-sessions?task=%s", task.ID),
			fmt.Sprintf("/api/exploration/tokens?task=%s", task.ID),
			"/api/tokens/daily",
			"/api/tokens/conversations",
			"/api/tokens/usage",
			"/api/commands/stats",
			fmt.Sprintf("/api/llm/records/by-model?task=%s", task.ID),
			fmt.Sprintf("/api/report?task=%s", task.ID),
		}

		for _, path := range safeReads {
			if w := doAuthedJSON(t, h, "GET", path, roTok, ""); w.Code != http.StatusOK {
				t.Errorf("readonly GET %s: status=%d want 200; body=%s", path, w.Code, w.Body.String())
			}
			if w := doAuthedJSON(t, h, "GET", path, adminTok, ""); w.Code != http.StatusOK {
				t.Errorf("admin GET %s: status=%d want 200; body=%s", path, w.Code, w.Body.String())
			}
		}

		// Admin still passes on sensitive GETs where readonly is denied with 403.
		adminOnlyChecks := []string{
			"/api/users",
			"/api/settings",
			"/api/proxy-pool",
			"/api/intercept/rules",
			"/api/target-gate/posture",
			fmt.Sprintf("/api/tasks/%s/egress", task.ID),
			fmt.Sprintf("/api/intercept/task/%s/pending-summary", task.ID),
			fmt.Sprintf("/api/exploration/activity/1?task=%s", task.ID),
		}
		for _, path := range adminOnlyChecks {
			assertAdminForbidden(t, "readonly GET "+path, doAuthedJSON(t, h, "GET", path, roTok, ""))
			if w := doAuthedJSON(t, h, "GET", path, adminTok, ""); w.Code != http.StatusOK {
				t.Errorf("admin GET %s: status=%d want 200; body=%s", path, w.Code, w.Body.String())
			}
		}

		// Sanity-check /api/auth/me payload for readonly principal.
		wMe := doAuthedJSON(t, h, "GET", "/api/auth/me", roTok, "")
		var me struct {
			ID       int64  `json:"id"`
			Username string `json:"username"`
			Role     string `json:"role"`
		}
		if err := json.Unmarshal(wMe.Body.Bytes(), &me); err != nil || me.Role != RoleReadOnly || me.Username != "viewer" {
			t.Fatalf("unexpected readonly /api/auth/me: %s", wMe.Body.String())
		}
	})

	t.Run("StreamActivityStripsDetailForReadOnly", func(t *testing.T) {
		ts := httptest.NewServer(h)
		defer ts.Close()

		openStream := func(tok string) (*http.Response, context.CancelFunc) {
			t.Helper()
			ctx, cancel := context.WithCancel(context.Background())
			req, err := http.NewRequestWithContext(ctx, "GET", ts.URL+"/api/exploration/activity/stream?task="+task.ID, nil)
			if err != nil {
				cancel()
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, err := ts.Client().Do(req)
			if err != nil {
				cancel()
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusOK {
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				cancel()
				t.Fatalf("activity stream status=%d body=%s", resp.StatusCode, string(body))
			}
			return resp, cancel
		}

		roResp, cancelRO := openStream(roTok)
		defer func() {
			cancelRO()
			roResp.Body.Close()
		}()
		adminResp, cancelAdmin := openStream(adminTok)
		defer func() {
			cancelAdmin()
			adminResp.Body.Close()
		}()

		time.Sleep(50 * time.Millisecond)

		const secretDetail = "RAW_TOOL_OUTPUT_SECRET_COOKIE=abc123xyz"
		s.engine.Broadcaster().Publish(task.ID, db.Activity{
			ID:      900001,
			Worker:  "worker-1",
			Kind:    "tool_result",
			Tool:    "bash",
			Summary: "command completed",
			Detail:  secretDetail,
		})

		roData := readNextSSEDataLine(t, roResp.Body, 3*time.Second)
		var roDTO ActivityDTO
		if err := json.Unmarshal([]byte(roData), &roDTO); err != nil {
			t.Fatalf("unmarshal readonly SSE data: %v (raw=%s)", err, roData)
		}
		if roDTO.Summary != "command completed" {
			t.Errorf("readonly SSE summary=%q, want %q", roDTO.Summary, "command completed")
		}
		if roDTO.Detail != "" {
			t.Errorf("readonly SSE leaked Detail=%q, want empty", roDTO.Detail)
		}

		adminData := readNextSSEDataLine(t, adminResp.Body, 3*time.Second)
		var adminDTO ActivityDTO
		if err := json.Unmarshal([]byte(adminData), &adminDTO); err != nil {
			t.Fatalf("unmarshal admin SSE data: %v (raw=%s)", err, adminData)
		}
		if adminDTO.Detail != secretDetail {
			t.Errorf("admin SSE Detail=%q, want %q", adminDTO.Detail, secretDetail)
		}
	})

	t.Run("StreamActivityCapPerUser", func(t *testing.T) {
		prevCap := s.maxSSEPerUser
		s.maxSSEPerUser = 3
		t.Cleanup(func() { s.maxSSEPerUser = prevCap })

		ts := httptest.NewServer(h)
		defer ts.Close()

		open := func(tok string) (*http.Response, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			req, err := http.NewRequestWithContext(ctx, "GET", ts.URL+"/api/exploration/activity/stream?task="+task.ID, nil)
			if err != nil {
				cancel()
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, err := ts.Client().Do(req)
			if err != nil {
				cancel()
				t.Fatal(err)
			}
			return resp, cancel
		}

		var cancels []context.CancelFunc
		var resps []*http.Response
		defer func() {
			for _, c := range cancels {
				c()
			}
			for _, r := range resps {
				r.Body.Close()
			}
		}()

		for i := 0; i < 3; i++ {
			resp, cancel := open(roTok)
			if resp.StatusCode != http.StatusOK {
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				cancel()
				t.Fatalf("stream %d/3: status=%d want 200; body=%s", i+1, resp.StatusCode, string(body))
			}
			resps = append(resps, resp)
			cancels = append(cancels, cancel)
		}

		resp4, cancel4 := open(roTok)
		defer cancel4()
		defer resp4.Body.Close()
		if resp4.StatusCode != http.StatusTooManyRequests {
			body, _ := io.ReadAll(resp4.Body)
			t.Fatalf("4th concurrent stream for readonly: status=%d want 429; body=%s", resp4.StatusCode, string(body))
		}

		respAdmin, cancelAdmin := open(adminTok)
		defer func() {
			cancelAdmin()
			respAdmin.Body.Close()
		}()
		if respAdmin.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(respAdmin.Body)
			t.Fatalf("admin stream while readonly at cap: status=%d want 200; body=%s", respAdmin.StatusCode, string(body))
		}

		cancels[0]()
		resps[0].Body.Close()
		var recovered bool
		for i := 0; i < 40; i++ {
			r, c := open(roTok)
			if r.StatusCode == http.StatusOK {
				recovered = true
				c()
				r.Body.Close()
				break
			}
			c()
			r.Body.Close()
			time.Sleep(25 * time.Millisecond)
		}
		if !recovered {
			t.Fatal("readonly user could not open a new SSE stream after closing an existing one")
		}
	})

	t.Run("ReadOnlyLogout", func(t *testing.T) {
		if w := doAuthedJSON(t, h, "POST", "/api/auth/logout", roTok, ""); w.Code != http.StatusNoContent {
			t.Fatalf("readonly logout: status=%d want 204; body=%s", w.Code, w.Body.String())
		}
		if w := doAuthedJSON(t, h, "GET", "/api/auth/me", roTok, ""); w.Code != http.StatusUnauthorized {
			t.Fatalf("readonly after logout: status=%d want 401", w.Code)
		}
		if w := doAuthedJSON(t, h, "GET", "/api/auth/me", adminTok, ""); w.Code != http.StatusOK {
			t.Fatalf("admin after readonly logout: status=%d want 200", w.Code)
		}
	})
}

func readNextSSEDataLine(t *testing.T, r io.Reader, timeout time.Duration) string {
	t.Helper()
	ch := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "data: ") {
				ch <- strings.TrimPrefix(line, "data: ")
				return
			}
		}
		if err := sc.Err(); err != nil {
			errCh <- err
			return
		}
		errCh <- io.EOF
	}()
	select {
	case data := <-ch:
		return data
	case err := <-errCh:
		t.Fatalf("SSE stream ended before data event: %v", err)
		return ""
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for SSE data event")
		return ""
	}
}

func TestSSERoleDemotionAndDirectHandlerEnforcement(t *testing.T) {
	store := newMemSessions()
	store.users["viewer"] = &db.User{ID: 2, Username: "viewer", Source: db.UserSourceLocal, Role: db.RoleReadOnly}
	store.users["demote-me"] = &db.User{ID: 77, Username: "demote-me", Source: db.UserSourceLocal, Role: db.RoleAdmin}
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}

	roTok, err := s.issueSessionForUser(httptest.NewRequest("POST", "/api/auth/login", nil), store.users["viewer"], 0)
	if err != nil {
		t.Fatal(err)
	}

	// Direct handler call on admin-only SSE endpoints must reject readonly with 403.
	for _, tc := range []struct {
		name string
		fn   http.HandlerFunc
		path string
	}{
		{"streamLogs", s.streamLogs, "/api/logs/stream"},
		{"sideEvents", s.sideEvents, "/api/side-questions/req1/events"},
		{"browserStream", s.browserStream, "/api/browser/stream"},
	} {
		w := httptest.NewRecorder()
		req := requestWithToken("GET", tc.path, roTok)
		tc.fn(w, req)
		assertAdminForbidden(t, "direct "+tc.name, w)
	}

	// Demoting an admin to readonly (without even revoking the session row) must
	// terminate their open streamLogs stream on the next event once cache refreshes.
	adminTok, err := s.issueSessionForUser(httptest.NewRequest("POST", "/api/auth/login", nil), store.users["demote-me"], 0)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor := logSink.recent(0, 1)
	ready := make(chan struct{})
	var once sync.Once
	rec := &flushNotify{ResponseWriter: httptest.NewRecorder(), notify: func() {
		once.Do(func() { close(ready) })
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := requestWithToken("GET", fmt.Sprintf("/api/logs/stream?since=%d", cursor), adminTok).WithContext(ctx)
	done := make(chan struct{})
	go func() {
		s.streamLogs(rec, req)
		close(done)
	}()
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("streamLogs did not start")
	}

	store.mu.Lock()
	store.users["demote-me"].Role = db.RoleReadOnly
	store.mu.Unlock()
	s.sessCache.revokedUser(77)
	logSink.add(LogLine{Text: "event after role demotion"})

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("streamLogs stayed open after admin was demoted to readonly")
	}

	// Disabling a user must also terminate their open stream on the next event.
	store.users["disable-me"] = &db.User{ID: 78, Username: "disable-me", Source: db.UserSourceLocal, Role: db.RoleAdmin}
	disableTok, err := s.issueSessionForUser(httptest.NewRequest("POST", "/api/auth/login", nil), store.users["disable-me"], 0)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor2 := logSink.recent(0, 1)
	ready2 := make(chan struct{})
	var once2 sync.Once
	rec2 := &flushNotify{ResponseWriter: httptest.NewRecorder(), notify: func() {
		once2.Do(func() { close(ready2) })
	}}
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	req2 := requestWithToken("GET", fmt.Sprintf("/api/logs/stream?since=%d", cursor2), disableTok).WithContext(ctx2)
	done2 := make(chan struct{})
	go func() {
		s.streamLogs(rec2, req2)
		close(done2)
	}()
	select {
	case <-ready2:
	case <-time.After(2 * time.Second):
		t.Fatal("second streamLogs did not start")
	}

	now := time.Now()
	store.mu.Lock()
	store.users["disable-me"].DisabledAt = &now
	store.mu.Unlock()
	s.sessCache.revokedUser(78)
	logSink.add(LogLine{Text: "event after user disabled"})

	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatal("streamLogs stayed open after user was disabled")
	}
}
