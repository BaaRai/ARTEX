package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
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
	"POST /api/auth/change-password",
	"POST /api/auth/logout",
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
	for pattern, p := range mux.perms {
		switch p {
		case perm.Public:
			public = append(public, pattern)
		case perm.Authenticated, perm.View, perm.Operate, perm.Approve, perm.Admin:
		default:
			t.Errorf("%s: unknown permission %v", pattern, p)
		}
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

// The real handler answers 401 without a session for every route that is
// not public, so the permission check is part of the production chain.
func TestHandlerDeniesAuthenticatedRoutesWithoutSession(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	h := s.Handler()
	wildcard := regexp.MustCompile(`\{[^}]*\}`)
	for pattern, p := range s.apiRoutes().perms {
		if p == perm.Public {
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

// routePermTable lists every pattern of perms as "path method permission",
// one line each, sorted by path and method (the format of routePermissions).
func routePermTable(perms map[string]perm.Perm) string {
	type row struct{ method, path, perm string }
	rows := make([]row, 0, len(perms))
	width := 0
	for pattern, p := range perms {
		method, path, _ := strings.Cut(pattern, " ")
		rows = append(rows, row{method, path, p.String()})
		width = max(width, len(path))
	}
	slices.SortFunc(rows, func(a, b row) int {
		return cmp.Or(cmp.Compare(a.path, b.path), cmp.Compare(a.method, b.method))
	})
	var b strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&b, "%-*s %-6s %s\n", width, r.path, r.method, r.perm)
	}
	return b.String()
}

// Every route's permission matches routePermissions, so adding, removing or
// reclassifying a route shows up in the review of that list.
func TestRoutePermissionsGolden(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	got := routePermTable(s.apiRoutes().perms)
	want := strings.TrimPrefix(routePermissions, "\n")
	if got == want {
		return
	}
	gotLines, wantLines := strings.Split(got, "\n"), strings.Split(want, "\n")
	for _, l := range gotLines {
		if !slices.Contains(wantLines, l) {
			t.Errorf("registered, not in routePermissions: %q", l)
		}
	}
	for _, l := range wantLines {
		if !slices.Contains(gotLines, l) {
			t.Errorf("in routePermissions, not registered: %q", l)
		}
	}
	if !t.Failed() {
		t.Errorf("routePermissions is not in the order routePermTable writes; want:\n%s", got)
	}
}

// roleTestServer is a server on an in-memory store with one user per role
// set below, each with a session token. Its handler is the production chain
// (handlerFor) around a mux with every real pattern and its real permission,
// served by a stub that answers 204: what is tested is the permission check,
// not the handlers.
type roleTestServer struct {
	s     *Server
	store *memSessions
	h     http.Handler
	mux   *apiMux
	perms map[string]perm.Perm
	token map[string]string // by user name
}

// roleUsers are the users of roleTestServer and their roles. "nobody" has no
// binding at all.
var roleUsers = map[string][]string{
	"viewer":   {"viewer"},
	"operator": {"operator"},
	"approver": {"approver"},
	"admin":    {"admin"},
	"nobody":   nil,
}

func newRoleTestServer(t *testing.T) *roleTestServer {
	t.Helper()
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	rs := &roleTestServer{s: s, store: store, mux: newAPIMux(), perms: s.apiRoutes().perms, token: map[string]string{}}
	for pattern, p := range rs.perms {
		s.handle(rs.mux, pattern, p, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	}
	rs.h = s.handlerFor(rs.mux)
	for name, roles := range roleUsers {
		u := store.addUser(t, name, "")
		store.setRoles(name, roles...)
		tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), u, 0)
		if err != nil {
			t.Fatal(err)
		}
		rs.token[name] = tok
	}
	return rs
}

func (rs *roleTestServer) do(user, method, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	if tok := rs.token[user]; tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	w := httptest.NewRecorder()
	rs.h.ServeHTTP(w, r)
	return w
}

// What each role may do, on representative routes of each class: 204 is
// let through, 403 is refused. Approval is separate from running tasks:
// operator cannot decide an intercept, approver alone cannot read or run.
func TestRolesOnRepresentativeRoutes(t *testing.T) {
	rs := newRoleTestServer(t)
	const ok, no = 204, 403
	for _, tc := range []struct {
		method, path                              string
		viewer, operator, approver, admin, nobody int
	}{
		// Public and Authenticated: any session, no role.
		{"GET", "/api/health", ok, ok, ok, ok, ok},
		{"GET", "/api/me", ok, ok, ok, ok, ok},
		{"POST", "/api/llm/policy", ok, ok, ok, ok, ok},
		// view
		{"GET", "/api/tasks", ok, ok, no, ok, no},
		{"GET", "/api/exploration/findings/7", ok, ok, no, ok, no},
		{"GET", "/api/assets", ok, ok, no, ok, no},
		{"GET", "/api/traffic/exchange", ok, ok, no, ok, no},
		{"GET", "/api/intercept/pending", ok, ok, no, ok, no},
		// operate
		{"POST", "/api/tasks", no, ok, no, ok, no},
		{"POST", "/api/tasks/7/control", no, ok, no, ok, no},
		{"POST", "/api/tasks/7/intents/3/messages", no, ok, no, ok, no},
		{"POST", "/api/chat", no, ok, no, ok, no},
		{"POST", "/api/traffic/replay", no, ok, no, ok, no},
		{"POST", "/api/browser/input", no, ok, no, ok, no},
		{"PATCH", "/api/exploration/findings/7", no, ok, no, ok, no},
		// approve
		{"POST", "/api/intercept/pending/7/decide", no, no, ok, ok, no},
		{"POST", "/api/intercept/pending/batch-decide", no, no, ok, ok, no},
		{"POST", "/api/tasks/7/target-pins/3/revoke", no, no, ok, ok, no},
		{"POST", "/api/tasks/7/scope", no, no, ok, ok, no},
		{"POST", "/api/tasks/7/path-scope", no, no, ok, ok, no},
		{"POST", "/api/companies/7/scope", no, no, ok, ok, no},
		{"POST", "/api/tasks/7/assets", no, no, ok, ok, no},
		{"POST", "/api/tasks/7/retarget", no, no, ok, ok, no},
		// admin: runs code or loosens a gate for every task
		{"POST", "/api/intercept/pending/7/always-allow", no, no, no, ok, no},
		{"PUT", "/api/target-gate/exemptions", no, no, no, ok, no},
		{"POST", "/api/tools/custom/test", no, no, no, ok, no},
		{"POST", "/api/mcp", no, no, no, ok, no},
		{"PUT", "/api/traffic/hooks/7", no, no, no, ok, no},
		{"PUT", "/api/skills/x/files/run.sh", no, no, no, ok, no},
		{"POST", "/api/llm/profiles", no, no, no, ok, no},
		{"POST", "/api/llm/models", no, no, no, ok, no},
		{"PUT", "/api/settings", no, no, no, ok, no},
		{"GET", "/api/logs", no, no, no, ok, no},
		{"DELETE", "/api/traffic?host=x", no, no, no, ok, no},
		{"DELETE", "/api/traffic/hosts", no, no, no, ok, no},
	} {
		for user, want := range map[string]int{"viewer": tc.viewer, "operator": tc.operator, "approver": tc.approver, "admin": tc.admin, "nobody": tc.nobody} {
			if w := rs.do(user, tc.method, tc.path); w.Code != want {
				t.Errorf("%s %s as %s: status %d, want %d", tc.method, tc.path, user, w.Code, want)
			}
		}
	}
}

// Every route, as every user: a route is let through exactly when it is
// public or authenticated, or one of the user's roles grants its permission.
// What each role grants is written out here, not read from package perm. A
// refusal is a 403 that names the permission.
func TestRolesOnEveryRoute(t *testing.T) {
	rs := newRoleTestServer(t)
	grants := map[string][]perm.Perm{
		"viewer":   {perm.View},
		"operator": {perm.View, perm.Operate},
		"approver": {perm.Approve},
		"admin":    {perm.View, perm.Operate, perm.Approve, perm.Admin},
		"nobody":   nil,
	}
	wildcard := regexp.MustCompile(`\{[^}]*\}`)
	for pattern, p := range rs.perms {
		method, path, _ := strings.Cut(pattern, " ")
		path = wildcard.ReplaceAllString(path, "x")
		if _, matched := rs.mux.Handler(httptest.NewRequest(method, path, nil)); matched != pattern {
			t.Errorf("%s: test path %s matches %q", pattern, path, matched)
			continue
		}
		for user, granted := range grants {
			allowed := p == perm.Public || p == perm.Authenticated || slices.Contains(granted, p)
			w := rs.do(user, method, path)
			if allowed != (w.Code == 204) || (!allowed && w.Code != 403) {
				t.Errorf("%s as %s: status %d, want allowed=%v", pattern, user, w.Code, allowed)
				continue
			}
			if !allowed {
				var body struct{ Error, Permission string }
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Permission != p.String() || !strings.Contains(body.Error, p.String()) {
					t.Errorf("%s as %s: 403 body %s, want the permission %s named", pattern, user, w.Body.String(), p)
				}
			}
		}
	}
}

// Roles are read once per request in one store read and trusted until the
// cache entry expires; an authenticated route reads none. A failed read
// answers 503, not 401 or 403. A disabled user has no roles. The cache
// entries are pinned or expired here, so the test does not depend on how
// long sessionRecheck is.
func TestRolesReadOnceAndStoreError(t *testing.T) {
	rs := newRoleTestServer(t)
	reads := func() int {
		rs.store.mu.Lock()
		defer rs.store.mu.Unlock()
		return rs.store.roleReads
	}
	if w := rs.do("viewer", "GET", "/api/me"); w.Code != 204 || reads() != 0 {
		t.Fatalf("GET /api/me: status %d, role reads %d, want 204 and none", w.Code, reads())
	}
	if w := rs.do("viewer", "GET", "/api/tasks"); w.Code != 204 || reads() != 1 {
		t.Fatalf("first view request: status %d, role reads %d, want 204 and 1", w.Code, reads())
	}
	pinCaches(rs.s, true)
	if w := rs.do("viewer", "GET", "/api/assets"); w.Code != 204 || reads() != 1 {
		t.Fatalf("second view request: status %d, role reads %d, want 204 and still 1", w.Code, reads())
	}
	// A changed binding counts once the roles read in the cache expires.
	rs.store.setRoles("viewer")
	if w := rs.do("viewer", "GET", "/api/tasks"); w.Code != 204 {
		t.Fatalf("roles still trusted: status %d, want 204", w.Code)
	}
	expireRoles(rs.s)
	if w := rs.do("viewer", "GET", "/api/tasks"); w.Code != 403 {
		t.Errorf("after the binding was removed: status %d, want 403", w.Code)
	}
	// The session is trusted from the cache; the roles read fails.
	rs.store.setRoles("viewer", "viewer")
	expireRoles(rs.s)
	pinCaches(rs.s, false)
	rs.store.mu.Lock()
	rs.store.err = errors.New("db down")
	rs.store.mu.Unlock()
	if w := rs.do("viewer", "GET", "/api/tasks"); w.Code != 503 {
		t.Errorf("roles read fails: status %d, want 503", w.Code)
	}
	rs.store.mu.Lock()
	rs.store.err = nil
	op := rs.store.users["operator"]
	rs.store.mu.Unlock()
	rs.store.setRoles("operator", "operator")
	rs.store.setDisabled("operator", true)
	if names, err := rs.store.UserRoles(op.ID); err != nil || len(names) != 0 {
		t.Errorf("disabled user: roles %v, %v, want none", names, err)
	}
}

// expireRoles makes every roles read in s's cache stale.
func expireRoles(s *Server) {
	s.sessCache.mu.Lock()
	defer s.sessCache.mu.Unlock()
	for id, e := range s.sessCache.roles {
		e.until = time.Now().Add(-time.Millisecond)
		s.sessCache.roles[id] = e
	}
}

// pinCaches trusts every session check in s's cache for an hour, and every
// roles read too when roles is set.
func pinCaches(s *Server, roles bool) {
	s.sessCache.mu.Lock()
	defer s.sessCache.mu.Unlock()
	for id, e := range s.sessCache.entries {
		e.activeUntil = time.Now().Add(time.Hour)
		s.sessCache.entries[id] = e
	}
	for id, e := range s.sessCache.roles {
		if roles {
			e.until = time.Now().Add(time.Hour)
			s.sessCache.roles[id] = e
		}
	}
}

// Roles are those of the user id the session row verified, not of whoever
// holds the token's user name now: a user renamed while its session check is
// trusted keeps its own roles when an admin takes over the name.
func TestRolesFollowUserIDNotName(t *testing.T) {
	rs := newRoleTestServer(t)
	if w := rs.do("viewer", "GET", "/api/tasks"); w.Code != 204 {
		t.Fatalf("viewer: status %d", w.Code)
	}
	pinCaches(rs.s, false)
	expireRoles(rs.s)
	rs.store.mu.Lock()
	u := rs.store.users["viewer"]
	delete(rs.store.users, "viewer")
	u.Username = "viewer-old"
	rs.store.users["viewer-old"] = u
	rs.store.mu.Unlock()
	rs.store.addUser(t, "viewer", "")
	rs.store.setRoles("viewer", "admin")
	if w := rs.do("viewer", "PUT", "/api/settings"); w.Code != 403 {
		t.Errorf("token of the renamed viewer on an admin route: status %d, want 403", w.Code)
	}
	if w := rs.do("viewer", "GET", "/api/tasks"); w.Code != 204 {
		t.Errorf("token of the renamed viewer on a view route: status %d, want 204", w.Code)
	}
}

// The break-glass user is admin without any binding, so removing its
// bindings cannot lock the recovery account out. A token from before session
// rows acts for ARTEX, also on a server that never read the password state
// and so has no id for ARTEX yet.
func TestBreakGlassAndLegacyTokenRoles(t *testing.T) {
	rs := newRoleTestServer(t)
	artex := artexUser(t, rs.s)
	rs.store.setRoles(artexUsername) // no binding
	sessionTok, err := rs.s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artex, 0)
	if err != nil {
		t.Fatal(err)
	}
	legacyTok, err := signJWT(rs.s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]string{"session": sessionTok, "legacy": legacyTok} {
		rs.token[name] = tok
		for _, c := range []struct{ method, path string }{{"PUT", "/api/settings"}, {"POST", "/api/intercept/pending/7/decide"}, {"GET", "/api/tasks"}} {
			if w := rs.do(name, c.method, c.path); w.Code != 204 {
				t.Errorf("ARTEX %s token, %s %s: status %d, want 204", name, c.method, c.path, w.Code)
			}
		}
	}
	rs.store.setDisabled(artexUsername, true)
	expireRoles(rs.s)
	if names, err := rs.store.UserRoles(artex.ID); err != nil || len(names) != 0 {
		t.Errorf("disabled break-glass user: roles %v, %v, want none", names, err)
	}
}

// A route that is not a GET changes something, so it needs operate, approve
// or admin. The exceptions read only and are listed with their reason.
func TestWritesNeedMoreThanView(t *testing.T) {
	readOnly := map[string]string{
		"POST /api/agents/{key}/prompt/preview": "renders a prompt template; writes nothing",
		"POST /api/llm/policy":                  "resolves draft LLM settings; no data, credentials or network",
	}
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	for pattern, p := range s.apiRoutes().perms {
		method, _, _ := strings.Cut(pattern, " ")
		if method == "GET" || p == perm.Public || (p != perm.View && p != perm.Authenticated) {
			continue
		}
		if _, ok := readOnly[pattern]; !ok {
			t.Errorf("%s is %s: a write route needs operate, approve or admin, or a reason in readOnly", pattern, p)
		}
	}
	for pattern := range readOnly {
		if p := s.apiRoutes().perms[pattern]; p != perm.View && p != perm.Authenticated {
			t.Errorf("readOnly lists %s, which is %s", pattern, p)
		}
	}
}

// streamProbe runs a request through h in the background and records what
// the response held at each flush.
type streamProbe struct {
	mu      sync.Mutex
	body    string
	flushed chan struct{}
	done    chan struct{}
}

func openStream(t *testing.T, h http.Handler, r *http.Request) *streamProbe {
	t.Helper()
	p := &streamProbe{flushed: make(chan struct{}, 64), done: make(chan struct{})}
	rec := httptest.NewRecorder()
	w := &flushNotify{ResponseWriter: rec, notify: func() {
		p.mu.Lock()
		p.body = rec.Body.String()
		p.mu.Unlock()
		select {
		case p.flushed <- struct{}{}:
		default:
		}
	}}
	ctx, cancel := context.WithCancel(r.Context())
	go func() {
		defer close(p.done)
		h.ServeHTTP(w, r.WithContext(ctx))
	}()
	t.Cleanup(func() { cancel(); <-p.done })
	select {
	case <-p.flushed:
	case <-p.done:
		t.Fatalf("stream did not start: status %d body %s", rec.Code, rec.Body.String())
	case <-time.After(5 * time.Second):
		t.Fatal("stream did not start")
	}
	return p
}

func (p *streamProbe) sent(text string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Contains(p.body, text)
}

// waitSent waits until text was sent while the stream stays open.
func (p *streamProbe) waitSent(t *testing.T, text string) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for !p.sent(text) {
		select {
		case <-p.flushed:
		case <-p.done:
			t.Fatalf("stream ended before %q was sent", text)
		case <-deadline:
			t.Fatalf("%q was not sent", text)
		}
	}
}

func (p *streamProbe) waitEnded(t *testing.T, what string) {
	t.Helper()
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		t.Fatalf("stream stayed open after %s", what)
	}
}

// streamUser adds a user with roles to store and returns a session token.
func streamUser(t *testing.T, s *Server, store *memSessions, name string, roles ...string) string {
	t.Helper()
	u := store.addUser(t, name, "")
	store.setRoles(name, roles...)
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), u, 0)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// An open log stream needs the admin permission of its route on every line:
// a user who loses the admin role while keeping viewer is cut off at the next
// line, which is not sent. The stream goes through the real handler.
func TestLogStreamEndsWhenRoleRemoved(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok := streamUser(t, s, store, "olive", "admin", "viewer")
	_, cursor := logSink.recent(0, 1)
	p := openStream(t, s.Handler(), requestWithToken("GET", fmt.Sprintf("/api/logs/stream?since=%d", cursor), tok))
	logSink.add(LogLine{Text: "role-test line while admin"})
	p.waitSent(t, "role-test line while admin")

	store.setRoles("olive", "viewer")
	expireRoles(s)
	logSink.add(LogLine{Text: "role-test line after admin removed"})
	p.waitEnded(t, "the admin role was removed")
	if p.sent("role-test line after admin removed") {
		t.Error("the line after the role was removed was sent")
	}
}

// A wake-up of the log stream that the replay already covered also checks
// the role: a user who loses admin is cut off then, with no line to send.
func TestLogStreamEmptyWakeEndsWhenRoleRemoved(t *testing.T) {
	sink := &logSinkT{cap: 100}
	sink.add(LogLine{Text: "role-test history line"})
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok := streamUser(t, s, store, "olive", "admin", "viewer")
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.streamLogsFrom(w, r, sink) }))
	p := openStream(t, h, requestWithToken("GET", "/api/logs/stream", tok))
	p.waitSent(t, "role-test history line")

	store.setRoles("olive", "viewer")
	expireRoles(s)
	sink.mu.Lock()
	for ch := range sink.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	sink.mu.Unlock()
	p.waitEnded(t, "the admin role was removed and an empty wake-up came")
}

// The activity stream needs view on every event: a user left with approver
// only is cut off at the next event. Needs PostgreSQL (ARTEX_PG_DSN).
func TestActivityStreamEndsWhenRoleRemoved(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("activity stream roles", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
		t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	}
	store := newMemSessions()
	s := &Server{m: m, engine: NewEngine(m), ctx: context.Background(), jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok := streamUser(t, s, store, "vera", "viewer", "approver")
	p := openStream(t, s.Handler(), requestWithToken("GET", "/api/exploration/activity/stream?task="+task.ID, tok))
	s.engine.Broadcaster().Publish(task.ID, db.Activity{ID: 1 << 40, Kind: "text", Summary: "role-test event while viewer"})
	p.waitSent(t, "role-test event while viewer")

	store.setRoles("vera", "approver")
	expireRoles(s)
	s.engine.Broadcaster().Publish(task.ID, db.Activity{ID: 1<<40 + 1, Kind: "text", Summary: "role-test event after viewer removed"})
	p.waitEnded(t, "the viewer role was removed")
	if p.sent("role-test event after viewer removed") {
		t.Error("the event after the role was removed was sent")
	}
}

// The side-question stream needs view on every poll. Needs PostgreSQL.
func TestSideEventsEndWhenRoleRemoved(t *testing.T) {
	f := newSideHTTPFixture(t)
	parent, _ := f.conversation(t)
	e, _, err := f.m.pg.StartSideRequest(t.Context(), f.checkpoint(t, parent), "role-test", "a question")
	if err != nil {
		t.Fatal(err)
	}
	store := newMemSessions()
	f.s.sessions = store
	tok := streamUser(t, f.s, store, "sid", "viewer", "approver")
	p := openStream(t, f.handler, requestWithToken("GET", "/api/side-questions/"+e.ID+"/events", tok))
	p.waitSent(t, "event: snapshot")
	time.Sleep(600 * time.Millisecond) // a few polls: still open
	select {
	case <-p.done:
		t.Fatal("side-question stream ended while the user still had view")
	default:
	}
	store.setRoles("sid", "approver")
	expireRoles(f.s)
	p.waitEnded(t, "the viewer role was removed")
}

// The shared-browser stream needs operate on every event: a user left with
// viewer is cut off at the next frame, which is not sent.
func TestBrowserStreamEndsWhenRoleRemoved(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	s.browser = newSharedBrowser(t.Context(), sharedBrowserConfig{}) // not started: no Chrome
	tok := streamUser(t, s, store, "bo", "operator")
	p := openStream(t, s.Handler(), requestWithToken("GET", "/api/browser/stream", tok))
	s.browser.publish([]byte(`{"type":"frame","n":"role-test frame while operator"}`))
	p.waitSent(t, "role-test frame while operator")

	store.setRoles("bo", "viewer")
	expireRoles(s)
	s.browser.publish([]byte(`{"type":"frame","n":"role-test frame after operator removed"}`))
	p.waitEnded(t, "the operator role was removed")
	if p.sent("role-test frame after operator removed") {
		t.Error("the frame after the role was removed was sent")
	}
}

// Roles come from the user's own bindings and from its groups' bindings,
// read through PostgreSQL: a user whose only binding is through a group gets
// that role's permissions and loses them with the membership. A binding for
// one company grants nothing yet. Needs PostgreSQL (ARTEX_PG_DSN).
func TestGroupRolesThroughHandler(t *testing.T) {
	s, _ := sessionTestServer(t)
	pg := s.m.pg
	stamp := time.Now().UnixNano()
	u, err := pg.CreateUser(db.NewUser{Username: fmt.Sprintf("grace-%d", stamp)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM users WHERE id=$1`, u.ID) })
	var groupID, companyID int64
	if err := pg.QueryRow(`INSERT INTO groups (name) VALUES ($1) RETURNING id`, fmt.Sprintf("operators-%d", stamp)).Scan(&groupID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM groups WHERE id=$1`, groupID) })
	if err := pg.QueryRow(`INSERT INTO companies (name, nkey) VALUES ($1, $1) RETURNING id`, fmt.Sprintf("role-co-%d", stamp)).Scan(&companyID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM companies WHERE id=$1`, companyID) })
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)`, []any{groupID, u.ID}},
		{`INSERT INTO role_bindings (group_id, role) VALUES ($1, 'operator')`, []any{groupID}},
		{`INSERT INTO role_bindings (user_id, role, company_id) VALUES ($1, 'admin', $2)`, []any{u.ID, companyID}},
	} {
		if _, err := pg.Exec(q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), u, s.pwdVersion.Load())
	if err != nil {
		t.Fatal(err)
	}
	mux := newAPIMux()
	for pattern, p := range s.apiRoutes().perms {
		s.handle(mux, pattern, p, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	}
	h := s.handlerFor(mux)
	status := func(method, path string) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, requestWithToken(method, path, tok))
		return w.Code
	}
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/api/tasks", 204},
		{"POST", "/api/tasks/7/control", 204},
		{"POST", "/api/intercept/pending/7/decide", 403},
		{"PUT", "/api/settings", 403}, // the company admin binding is not enforced
	} {
		if got := status(tc.method, tc.path); got != tc.want {
			t.Errorf("through the group: %s %s status %d, want %d", tc.method, tc.path, got, tc.want)
		}
	}
	if _, err := pg.Exec(`DELETE FROM group_members WHERE group_id=$1 AND user_id=$2`, groupID, u.ID); err != nil {
		t.Fatal(err)
	}
	expireRoles(s)
	if got := status("GET", "/api/tasks"); got != 403 {
		t.Errorf("after leaving the group: GET /api/tasks status %d, want 403", got)
	}
	if got := status("GET", "/api/me"); got != 204 {
		t.Errorf("after leaving the group: GET /api/me status %d, want 204", got)
	}
}

// The mux serves HEAD with a GET pattern and its permission. The handler
// gets the request as GET, so a handler that branches on the method cannot
// take HEAD for a write. Every view route is tried as a viewer through the
// production chain; a real server still sends no body for HEAD.
func TestHeadIsServedAsGet(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok := streamUser(t, s, store, "vic", "viewer")
	perms := s.apiRoutes().perms
	mux := newAPIMux()
	var mu sync.Mutex
	seen := map[string]string{}
	for pattern, p := range perms {
		s.handle(mux, pattern, p, func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			seen[pattern] = r.Method
			mu.Unlock()
			_, _ = io.WriteString(w, "listing")
		})
	}
	h := s.handlerFor(mux)
	wildcard := regexp.MustCompile(`\{[^}]*\}`)
	tried := 0
	for pattern, p := range perms {
		method, path, _ := strings.Cut(pattern, " ")
		if method != "GET" || p != perm.View {
			continue
		}
		tried++
		w := httptest.NewRecorder()
		h.ServeHTTP(w, requestWithToken("HEAD", wildcard.ReplaceAllString(path, "x"), tok))
		mu.Lock()
		got := seen[pattern]
		mu.Unlock()
		if w.Code != 200 || got != "GET" {
			t.Errorf("HEAD on %s: status %d, handler saw %q, want 200 and GET", pattern, w.Code, got)
		}
	}
	if tried < 100 {
		t.Fatalf("only %d view routes tried", tried)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	req, err := http.NewRequest("HEAD", srv.URL+"/api/tasks", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || len(body) != 0 {
		t.Errorf("HEAD through a real server: status %d body %q, want 200 and no body", resp.StatusCode, body)
	}
}

// The side-question listing is view and the same handler asks a question on
// POST (operate). A viewer's HEAD with a question in the body is a listing:
// no side question is created and no run starts. Called with a method other
// than GET, POST or DELETE, handleSideQuestions answers 405 and does
// nothing. Needs PostgreSQL.
func TestSideQuestionHeadIsNotASubmission(t *testing.T) {
	f := newSideHTTPFixture(t)
	parent, path := f.conversation(t)
	f.checkpoint(t, parent) // with a snapshot, a submission would start a run
	store := newMemSessions()
	f.s.sessions = store
	tok := streamUser(t, f.s, store, "vic", "viewer")
	const body = `{"question":"asked with HEAD","client_request_id":"head-1"}`
	send := func(method string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		return w.Code
	}
	if code := send("HEAD"); code != 200 {
		t.Errorf("viewer HEAD on the listing: status %d, want 200", code)
	}
	if code := send("POST"); code != 403 {
		t.Errorf("viewer POST: status %d, want 403", code)
	}
	for _, method := range []string{"HEAD", "PUT", "PATCH"} {
		w := httptest.NewRecorder()
		f.s.handleSideQuestions(w, httptest.NewRequest(method, path, strings.NewReader(body)), parent)
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("handleSideQuestions with %s: status %d, want 405", method, w.Code)
		}
	}
	if e, err := f.m.pg.ExistingSideRequest(t.Context(), parent.Key(), "head-1"); err != nil || e != nil {
		t.Errorf("a side question was created: %+v, %v", e, err)
	}
	select {
	case <-f.provider.started:
		t.Error("a side-question run started")
	case <-time.After(200 * time.Millisecond):
	}
}

// routePermissions is every API route with the permission it needs, by path
// and method: the whole classification in one place for review.
// TestRoutePermissionsGolden fails when a route is added, removed or
// reclassified without a change here. A route is classified by what its
// handler does:
//   - public, authenticated: no role; authenticated only for the caller's own
//     account (/api/me) and a preview that reads no data (/api/llm/policy);
//   - view: reads. Configuration secrets (API keys, tokens, MCP env, proxy
//     credentials, stored passwords) are masked; captured traffic, LLM
//     records, command output and MCP server arguments and URLs, which can
//     hold credentials, are readable;
//   - operate: runs, steers or edits tasks and their data, chats, replays
//     traffic, uses the shared browser;
//   - approve: decides what a task may reach: intercept decisions, target
//     pins, task scope, company scope, task scope from assets and retarget
//     (these grant sandbox egress), task filesystem access and task-level
//     intercept rules;
//   - admin: can run code or loosens a gate for every task: tools, MCP,
//     hooks, rewrite rules, skills, agents, LLM keys and profiles, settings,
//     notification and chat bridge config, global intercept and asset rules
//     (always-allow writes one), exemptions, the proxy pool; also the server
//     log, deleting traffic (a host filter can match every host) and the
//     retention prune.
const routePermissions = `
/api/active                                              POST   operate
/api/agents                                              GET    view
/api/agents                                              POST   admin
/api/agents/{key}                                        DELETE admin
/api/agents/{key}                                        GET    view
/api/agents/{key}                                        PATCH  admin
/api/agents/{key}/config                                 PUT    admin
/api/agents/{key}/prompt                                 PUT    admin
/api/agents/{key}/prompt/preview                         POST   view
/api/agents/{key}/prompt/reset                           POST   admin
/api/agents/{key}/prompts                                GET    view
/api/agents/{key}/triggers                               GET    view
/api/agents/{key}/triggers                               POST   admin
/api/agents/{key}/variables                              GET    view
/api/agents/{key}/visibility                             GET    view
/api/agents/{key}/visibility                             PUT    admin
/api/agents/{key}/wrapup                                 PUT    admin
/api/agents/{key}/wrapup/reset                           POST   admin
/api/agents/{key}/wrapup/task-timeout                    PUT    admin
/api/agents/{key}/wrapup/task-timeout/reset              POST   admin
/api/asset-intercept/rules                               GET    view
/api/asset-intercept/rules                               POST   admin
/api/asset-intercept/rules/{id}                          DELETE admin
/api/asset-intercept/rules/{id}                          PUT    admin
/api/asset-intercept/rules/{id}/toggle                   POST   admin
/api/assets                                              DELETE operate
/api/assets                                              GET    view
/api/assets                                              POST   operate
/api/assets/counts                                       GET    view
/api/audit                                               GET    view
/api/auth/change-password                                POST   public
/api/auth/init                                           POST   public
/api/auth/login                                          POST   public
/api/auth/logout                                         POST   public
/api/auth/status                                         GET    public
/api/browser/control                                     POST   operate
/api/browser/input                                       POST   operate
/api/browser/start                                       POST   operate
/api/browser/status                                      GET    view
/api/browser/stream                                      GET    operate
/api/chat                                                POST   operate
/api/chat-bridges                                        GET    view
/api/chat-bridges/{kind}                                 PUT    admin
/api/chat-bridges/{kind}/test                            POST   admin
/api/chat/mentions                                       GET    view
/api/chat/upload                                         POST   operate
/api/commands                                            GET    view
/api/commands/stats                                      GET    view
/api/companies                                           GET    view
/api/companies                                           POST   approve
/api/companies/reattribute                               POST   operate
/api/companies/{id}                                      DELETE approve
/api/companies/{id}                                      GET    view
/api/companies/{id}/scope                                POST   approve
/api/conversations                                       GET    view
/api/conversations                                       POST   operate
/api/conversations/delete/batch                          POST   operate
/api/conversations/{id}                                  DELETE operate
/api/conversations/{id}                                  PATCH  operate
/api/conversations/{id}/messages                         GET    view
/api/conversations/{id}/messages                         POST   operate
/api/conversations/{id}/messages/{seq}                   GET    view
/api/conversations/{id}/profile                          PATCH  operate
/api/conversations/{id}/side-questions                   DELETE operate
/api/conversations/{id}/side-questions                   GET    view
/api/conversations/{id}/side-questions                   POST   operate
/api/conversations/{id}/stop                             POST   operate
/api/conversations/{id}/target-pins                      GET    view
/api/conversations/{id}/target-pins/{pid}/revoke         POST   approve
/api/exploration/activity                                GET    view
/api/exploration/activity/history                        GET    view
/api/exploration/activity/stream                         GET    view
/api/exploration/activity/{seq}                          GET    view
/api/exploration/findings                                GET    view
/api/exploration/findings/asset-tree                     GET    view
/api/exploration/findings/bulk-report-state              POST   operate
/api/exploration/findings/bulk-status                    POST   operate
/api/exploration/findings/export                         GET    view
/api/exploration/findings/groups                         GET    view
/api/exploration/findings/retests/active                 GET    view
/api/exploration/findings/stats                          GET    view
/api/exploration/findings/{id}                           DELETE operate
/api/exploration/findings/{id}                           GET    view
/api/exploration/findings/{id}                           PATCH  operate
/api/exploration/findings/{id}/deepen                    POST   operate
/api/exploration/findings/{id}/lineage                   GET    view
/api/exploration/findings/{id}/retests                   GET    view
/api/exploration/findings/{id}/retests                   POST   operate
/api/exploration/findings/{id}/traffic                   GET    view
/api/exploration/findings/{id}/traffic                   POST   operate
/api/exploration/findings/{id}/traffic/order             PUT    operate
/api/exploration/findings/{id}/traffic/{binding_id}      DELETE operate
/api/exploration/findings/{id}/traffic/{binding_id}      GET    view
/api/exploration/findings/{id}/traffic/{binding_id}      PATCH  operate
/api/exploration/findings/{id}/traffic/{binding_id}/body GET    view
/api/exploration/frontier                                GET    view
/api/exploration/graph                                   GET    view
/api/exploration/intents                                 GET    view
/api/exploration/main-session/new                        POST   operate
/api/exploration/main-sessions                           GET    view
/api/exploration/nodes                                   GET    view
/api/exploration/tokens                                  GET    view
/api/gc                                                  POST   admin
/api/health                                              GET    public
/api/intercept/history                                   GET    view
/api/intercept/history/{id}                              GET    view
/api/intercept/history/{id}/execution                    GET    view
/api/intercept/judge                                     GET    view
/api/intercept/judge                                     PUT    admin
/api/intercept/judge/usage                               GET    view
/api/intercept/pending                                   GET    view
/api/intercept/pending/batch-decide                      POST   approve
/api/intercept/pending/count                             GET    view
/api/intercept/pending/{id}                              GET    view
/api/intercept/pending/{id}/always-allow                 POST   admin
/api/intercept/pending/{id}/decide                       POST   approve
/api/intercept/rules                                     GET    view
/api/intercept/rules                                     POST   admin
/api/intercept/rules/{id}                                DELETE admin
/api/intercept/rules/{id}                                PUT    admin
/api/intercept/rules/{id}/toggle                         POST   admin
/api/intercept/task/{taskID}                             GET    view
/api/intercept/task/{taskID}/pending-summary             GET    view
/api/intercept/tool-config                               GET    view
/api/intercept/tool-config                               PUT    admin
/api/jepa/status                                         GET    view
/api/llm                                                 GET    view
/api/llm                                                 POST   admin
/api/llm/context/summary                                 GET    view
/api/llm/models                                          POST   admin
/api/llm/policy                                          POST   authenticated
/api/llm/pool                                            GET    view
/api/llm/pool/reset                                      POST   admin
/api/llm/profiles                                        GET    view
/api/llm/profiles                                        POST   admin
/api/llm/profiles/active                                 POST   admin
/api/llm/profiles/reload                                 POST   admin
/api/llm/profiles/{id}                                   DELETE admin
/api/llm/records                                         DELETE operate
/api/llm/records                                         GET    view
/api/llm/records/by-model                                GET    view
/api/llm/records/tasks                                   GET    view
/api/llm/records/{id}                                    GET    view
/api/llm/retry-policy                                    GET    view
/api/llm/retry-policy                                    POST   admin
/api/llm/test                                            POST   admin
/api/logs                                                GET    admin
/api/logs/history                                        GET    admin
/api/logs/stream                                         GET    admin
/api/mcp                                                 GET    view
/api/mcp                                                 POST   admin
/api/mcp/{id}                                            DELETE admin
/api/mcp/{id}/refresh                                    POST   admin
/api/mcp/{id}/tools                                      GET    view
/api/me                                                  GET    authenticated
/api/notify/channels                                     GET    view
/api/notify/channels                                     POST   admin
/api/notify/channels/{id}                                DELETE admin
/api/notify/channels/{id}                                PATCH  admin
/api/notify/channels/{id}/test                           POST   admin
/api/notify/deliveries                                   GET    view
/api/notify/deliveries/{id}/retry                        POST   admin
/api/notify/meta                                         GET    view
/api/proxy-pool                                          GET    view
/api/proxy-pool                                          POST   admin
/api/proxy-pool/{id}                                     DELETE admin
/api/proxy-pool/{id}                                     PATCH  admin
/api/proxy-pool/{id}/activate                            POST   admin
/api/proxy-pool/{id}/check                               POST   admin
/api/ready                                               GET    public
/api/report                                              GET    view
/api/settings                                            GET    view
/api/settings                                            PUT    admin
/api/settings/dnslog                                     GET    view
/api/settings/dnslog                                     PUT    admin
/api/settings/dnslog/test                                POST   admin
/api/settings/global-proxy/test                          POST   admin
/api/settings/noise                                      GET    view
/api/settings/python/detect                              POST   admin
/api/settings/ssrf-verification                          GET    view
/api/settings/ssrf-verification                          PUT    admin
/api/settings/web-search/test                            POST   admin
/api/side-questions/{requestID}/cancel                   POST   operate
/api/side-questions/{requestID}/events                   GET    view
/api/skill-gaps                                          GET    view
/api/skills                                              GET    view
/api/skills                                              POST   admin
/api/skills/missing                                      GET    view
/api/skills/upload                                       POST   admin
/api/skills/{name}                                       DELETE admin
/api/skills/{name}/dirs                                  POST   admin
/api/skills/{name}/files                                 GET    view
/api/skills/{name}/files/{file...}                       DELETE admin
/api/skills/{name}/files/{file...}                       GET    view
/api/skills/{name}/files/{file...}                       PUT    admin
/api/skills/{name}/meta                                  PUT    admin
/api/skills/{name}/usage                                 GET    view
/api/stats                                               GET    view
/api/sync/scopesentry/datasource                         POST   admin
/api/sync/scopesentry/projects                           GET    view
/api/sync/scopesentry/status                             GET    view
/api/sync/scopesentry/sync                               POST   operate
/api/sync/scopesentry/tasks                              GET    view
/api/target-gate/exemptions                              GET    view
/api/target-gate/exemptions                              PUT    admin
/api/target-gate/exemptions/history                      GET    view
/api/target-gate/posture                                 GET    view
/api/task-archives                                       GET    view
/api/task-archives/delete/batch                          POST   operate
/api/task-archives/restore/batch                         POST   operate
/api/task-archives/{id}                                  DELETE operate
/api/task-archives/{id}                                  GET    view
/api/task-archives/{id}/restore                          POST   operate
/api/task-categories                                     GET    view
/api/task-categories                                     POST   operate
/api/task-categories/{id}                                DELETE operate
/api/task-categories/{id}                                PATCH  operate
/api/task-templates                                      GET    view
/api/task-templates                                      POST   operate
/api/task-templates/{id}                                 DELETE operate
/api/task-templates/{id}                                 PATCH  operate
/api/tasks                                               GET    view
/api/tasks                                               POST   operate
/api/tasks/archive/batch                                 POST   operate
/api/tasks/category/batch                                POST   operate
/api/tasks/control/batch                                 POST   operate
/api/tasks/{id}                                          DELETE operate
/api/tasks/{id}                                          GET    view
/api/tasks/{id}                                          PATCH  operate
/api/tasks/{id}/archive                                  POST   operate
/api/tasks/{id}/asset-refs                               GET    view
/api/tasks/{id}/assets                                   POST   approve
/api/tasks/{id}/assets/{assetID}                         DELETE operate
/api/tasks/{id}/category                                 PATCH  operate
/api/tasks/{id}/chat/side-questions                      DELETE operate
/api/tasks/{id}/chat/side-questions                      GET    view
/api/tasks/{id}/chat/side-questions                      POST   operate
/api/tasks/{id}/chat/status                              GET    view
/api/tasks/{id}/chat/stop                                POST   operate
/api/tasks/{id}/constraints                              GET    view
/api/tasks/{id}/constraints                              POST   operate
/api/tasks/{id}/constraints/{cid}                        DELETE operate
/api/tasks/{id}/constraints/{cid}                        PATCH  operate
/api/tasks/{id}/control                                  POST   operate
/api/tasks/{id}/coverage                                 GET    view
/api/tasks/{id}/coverage-graph                           GET    view
/api/tasks/{id}/coverage/frontier                        GET    view
/api/tasks/{id}/coverage/waive                           POST   operate
/api/tasks/{id}/credentials                              GET    view
/api/tasks/{id}/credentials                              POST   operate
/api/tasks/{id}/credentials/{cid}                        DELETE operate
/api/tasks/{id}/dreamer/candidates                       GET    view
/api/tasks/{id}/dreamer/settings                         GET    view
/api/tasks/{id}/dreamer/settings                         PUT    operate
/api/tasks/{id}/egress                                   GET    view
/api/tasks/{id}/extend                                   POST   operate
/api/tasks/{id}/goals                                    GET    view
/api/tasks/{id}/goals                                    POST   operate
/api/tasks/{id}/goals/{gid}                              DELETE operate
/api/tasks/{id}/goals/{gid}                              PATCH  operate
/api/tasks/{id}/intent-assets                            GET    view
/api/tasks/{id}/intents/rerun-blocked                    POST   operate
/api/tasks/{id}/intents/{iid}/control                    POST   operate
/api/tasks/{id}/intents/{iid}/messages                   POST   operate
/api/tasks/{id}/intents/{iid}/rerun                      POST   operate
/api/tasks/{id}/intents/{iid}/side-questions             DELETE operate
/api/tasks/{id}/intents/{iid}/side-questions             GET    view
/api/tasks/{id}/intents/{iid}/side-questions             POST   operate
/api/tasks/{id}/intercept-rules                          GET    view
/api/tasks/{id}/intercept-rules                          POST   approve
/api/tasks/{id}/intercept-rules/{rid}                    DELETE approve
/api/tasks/{id}/intercept-rules/{rid}                    PUT    approve
/api/tasks/{id}/intercept-rules/{rid}/toggle             POST   approve
/api/tasks/{id}/jepa                                     GET    view
/api/tasks/{id}/lessons                                  GET    view
/api/tasks/{id}/lessons/extract                          POST   operate
/api/tasks/{id}/llm                                      PUT    operate
/api/tasks/{id}/llm/resolution                           GET    view
/api/tasks/{id}/outcome                                  GET    view
/api/tasks/{id}/path-scope                               GET    view
/api/tasks/{id}/path-scope                               POST   approve
/api/tasks/{id}/path-scope/{row}                         DELETE approve
/api/tasks/{id}/retarget                                 POST   approve
/api/tasks/{id}/scope                                    GET    view
/api/tasks/{id}/scope                                    POST   approve
/api/tasks/{id}/scope/{sid}                              DELETE approve
/api/tasks/{id}/target-pins                              GET    view
/api/tasks/{id}/target-pins/{pid}/revoke                 POST   approve
/api/tasks/{id}/timeout                                  DELETE operate
/api/tokens/conversations                                GET    view
/api/tokens/daily                                        GET    view
/api/tokens/usage                                        GET    view
/api/tools                                               GET    view
/api/tools/custom                                        POST   admin
/api/tools/custom/test                                   POST   admin
/api/tools/custom/{key}                                  DELETE admin
/api/tools/custom/{key}                                  PUT    admin
/api/tools/{key}                                         PUT    admin
/api/tools/{key}/reset                                   POST   admin
/api/traffic                                             DELETE admin
/api/traffic                                             GET    view
/api/traffic/all                                         DELETE admin
/api/traffic/blob                                        GET    view
/api/traffic/exchange                                    GET    view
/api/traffic/export/har                                  GET    view
/api/traffic/hooks                                       GET    view
/api/traffic/hooks                                       POST   admin
/api/traffic/hooks/dry-run                               POST   admin
/api/traffic/hooks/{id}                                  DELETE admin
/api/traffic/hooks/{id}                                  PUT    admin
/api/traffic/hooks/{id}/rollback                         POST   admin
/api/traffic/hooks/{id}/toggle                           POST   admin
/api/traffic/hooks/{id}/versions                         GET    view
/api/traffic/hosts                                       DELETE admin
/api/traffic/hosts                                       GET    view
/api/traffic/import/har                                  POST   operate
/api/traffic/ingest                                      POST   operate
/api/traffic/replay                                      POST   operate
/api/traffic/retention/run                               POST   admin
/api/traffic/rewrite-rules                               GET    view
/api/traffic/rewrite-rules                               POST   admin
/api/traffic/rewrite-rules/{id}                          DELETE admin
/api/traffic/rewrite-rules/{id}                          PUT    admin
/api/traffic/rewrite-rules/{id}/toggle                   POST   admin
/api/traffic/stream                                      GET    view
/api/triggers/{id}                                       DELETE admin
/api/triggers/{id}                                       PATCH  admin
/api/uploads/init                                        POST   operate
/api/uploads/{id}                                        DELETE operate
/api/uploads/{id}                                        GET    view
/api/uploads/{id}/chunks/{index}                         POST   operate
/api/uploads/{id}/chunks/{index}                         PUT    operate
/api/uploads/{id}/complete                               POST   operate
/api/visibility/skill/toggle                             POST   admin
/api/visibility/skill/{name}                             GET    view
/api/visibility/toggle                                   POST   admin
/api/visibility/{kind}/{id}                              GET    view
/api/workspace/delete                                    DELETE operate
/api/workspace/download                                  GET    view
/api/workspace/list                                      GET    view
/api/workspace/mkdir                                     POST   operate
/api/workspace/read                                      GET    view
/api/workspace/upload                                    POST   operate
/api/workspace/write                                     POST   operate
`
