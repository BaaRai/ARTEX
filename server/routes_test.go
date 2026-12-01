package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/server/perm"
)

// The routes requireAuth serves without a session. They must be exactly the
// routes tagged perm.Public.
var wantPublicRoutes = []string{
	"GET /api/auth/status",
	"POST /api/auth/init",
	"POST /api/auth/login",
	"POST /api/auth/change-password",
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
		case perm.Authenticated:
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
// only allowed direct calls are the one inside handle and the root mux that
// splits /api/ from the web UI.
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
			case name == "server.go" && recv != nil && recv.Name == "root":
			default:
				t.Errorf("%s: raw %s call; register API routes with s.handle", fset.Position(call.Pos()), sel.Sel.Name)
			}
			return true
		})
	}
}

// A route added to the mux without a permission is denied with 403, even
// with a valid session. Unknown paths and methods behave as before.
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
	h := s.requireAuth(mux.requirePerm())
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
}

func TestHandleWithoutPermissionPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("handle with a zero permission did not panic")
		}
	}()
	(&Server{}).handle(newAPIMux(), "GET /api/x", 0, func(http.ResponseWriter, *http.Request) {})
}
