//go:build unix

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
)

const (
	synthHeader = "synthetic-header-secret-7f3a"
	synthEnv    = "synthetic-env-secret-91bc"
)

func TestResolveMCPEnv(t *testing.T) {
	stored := &db.MCPServer{Env: json.RawMessage(`{"A":"a-old","B":"b-old"}`)}
	cases := []struct {
		name string
		req  string
		old  *db.MCPServer
		want string // "" = error
	}{
		{"omitted keeps all", ``, stored, `{"A":"a-old","B":"b-old"}`},
		{"null keeps all", `null`, stored, `{"A":"a-old","B":"b-old"}`},
		{"new row omitted", ``, nil, `{}`},
		{"replace one keep one remove none", `{"A":"a-new","B":null}`, stored, `{"A":"a-new","B":"b-old"}`},
		{"absent key is removed", `{"B":null}`, stored, `{"B":"b-old"}`},
		{"empty object removes all", `{}`, stored, `{}`},
		{"add key", `{"A":null,"B":null,"C":"c"}`, stored, `{"A":"a-old","B":"b-old","C":"c"}`},
		{"keep unknown key refused", `{"Z":null}`, stored, ""},
		{"keep on new row refused", `{"A":null}`, nil, ""},
		{"non-string refused", `{"A":5}`, stored, ""},
		{"non-object refused", `["A"]`, stored, ""},
	}
	for _, c := range cases {
		got, err := resolveMCPEnv(json.RawMessage(c.req), c.old)
		if c.want == "" {
			if err == nil {
				t.Errorf("%s: want error, got %s", c.name, got)
			} else if strings.Contains(err.Error(), "old") {
				t.Errorf("%s: error leaks a value: %v", c.name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		var g, w map[string]string
		_ = json.Unmarshal(got, &g)
		_ = json.Unmarshal([]byte(c.want), &w)
		if len(g) != len(w) {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
			continue
		}
		for k, v := range w {
			if g[k] != v {
				t.Errorf("%s: got %s want %s", c.name, got, c.want)
			}
		}
	}
}

func TestMCPViewHasNoEnvValues(t *testing.T) {
	v := newMCPView(&db.MCPServer{ID: 1, Name: "n", Transport: "http", Env: json.RawMessage(`{"X-Api-Key":"` + synthHeader + `","Authorization":"Bearer ` + synthHeader + `"}`)})
	raw, _ := json.Marshal(v)
	if strings.Contains(string(raw), synthHeader) || strings.Contains(string(raw), `"env"`) {
		t.Fatalf("view leaks env: %s", raw)
	}
	if strings.Join(v.EnvKeys, ",") != "Authorization,X-Api-Key" {
		t.Fatalf("env_keys %v", v.EnvKeys)
	}
}

func listMCPBody(t *testing.T, s *Server) string {
	t.Helper()
	rec := httptest.NewRecorder()
	s.pgListMCP(rec, httptest.NewRequest(http.MethodGet, "/api/mcp", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

// The list never carries a value; an unrelated edit and an enable toggle keep the stored secret;
// replace and remove change only what was asked.
func TestMCPSecretsWriteOnlyThroughAPI(t *testing.T) {
	e := newPlatEnv(t)
	name := uniq("sec")
	rec := postMCP(t, e.s, map[string]any{"name": name, "transport": "http", "url": "http://127.0.0.1:9/mcp", "enabled": false,
		"env": map[string]string{"X-Api-Key": synthHeader, "Authorization": "Bearer " + synthEnv}})
	if rec.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), synthHeader) {
		t.Fatal("save response leaks a secret")
	}
	row := e.mcpNamed(name)
	t.Cleanup(func() { _ = e.m.pg.DeleteMCP(row.ID) })

	body := listMCPBody(t, e.s)
	if strings.Contains(body, synthHeader) || strings.Contains(body, synthEnv) {
		t.Fatalf("list leaks a secret: %s", body)
	}
	if !strings.Contains(body, `"X-Api-Key"`) || !strings.Contains(body, `"env_keys"`) {
		t.Fatalf("list lacks env_keys: %s", body)
	}
	stored := func() map[string]string {
		var m map[string]string
		_ = json.Unmarshal(e.mcpNamed(name).Env, &m)
		return m
	}

	// enable toggle exactly as the web sends it: the list item, no env
	rec = postMCP(t, e.s, map[string]any{"id": row.ID, "name": name, "transport": "http", "url": "http://127.0.0.1:9/mcp", "enabled": true, "env_keys": []string{"X-Api-Key"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("toggle: %d %s", rec.Code, rec.Body.String())
	}
	if got := stored(); got["X-Api-Key"] != synthHeader || got["Authorization"] != "Bearer "+synthEnv {
		t.Fatalf("toggle changed the secrets: %v", got)
	}

	// unrelated edit with an explicit keep of both keys
	rec = postMCP(t, e.s, map[string]any{"id": row.ID, "name": name, "transport": "http", "url": "http://127.0.0.1:9/other", "enabled": true,
		"env": map[string]any{"X-Api-Key": nil, "Authorization": nil}})
	if rec.Code != http.StatusOK {
		t.Fatalf("keep: %d %s", rec.Code, rec.Body.String())
	}
	if got := stored(); got["X-Api-Key"] != synthHeader || got["Authorization"] != "Bearer "+synthEnv || e.mcpNamed(name).URL != "http://127.0.0.1:9/other" {
		t.Fatalf("keep changed the secrets: %v", got)
	}

	// replace one, keep one
	rec = postMCP(t, e.s, map[string]any{"id": row.ID, "name": name, "transport": "http", "url": "http://127.0.0.1:9/other", "enabled": true,
		"env": map[string]any{"X-Api-Key": "replaced-value", "Authorization": nil}})
	if rec.Code != http.StatusOK {
		t.Fatalf("replace: %d %s", rec.Code, rec.Body.String())
	}
	if got := stored(); got["X-Api-Key"] != "replaced-value" || got["Authorization"] != "Bearer "+synthEnv {
		t.Fatalf("replace result: %v", got)
	}

	// remove one by leaving it out
	rec = postMCP(t, e.s, map[string]any{"id": row.ID, "name": name, "transport": "http", "url": "http://127.0.0.1:9/other", "enabled": true,
		"env": map[string]any{"Authorization": nil}})
	if rec.Code != http.StatusOK {
		t.Fatalf("remove: %d %s", rec.Code, rec.Body.String())
	}
	if got := stored(); len(got) != 1 || got["Authorization"] != "Bearer "+synthEnv {
		t.Fatalf("remove result: %v", got)
	}

	// keeping a key that has no stored value is refused and writes nothing
	rec = postMCP(t, e.s, map[string]any{"id": row.ID, "name": name, "transport": "http", "url": "http://127.0.0.1:9/other", "enabled": true,
		"env": map[string]any{"Nope": nil}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("keep of unknown key: %d", rec.Code)
	}
	if got := stored(); len(got) != 1 {
		t.Fatalf("refused save wrote: %v", got)
	}

	// an update of a row that does not exist is a 404, not a silent no-op
	rec = postMCP(t, e.s, map[string]any{"id": 987654321, "name": name, "transport": "http", "url": "http://127.0.0.1:9/x", "enabled": false})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing row: %d", rec.Code)
	}
}

// stdio credentials (process environment) follow the same rule.
func TestMCPStdioEnvWriteOnly(t *testing.T) {
	e := newPlatEnv(t)
	name := uniq("secstdio")
	rec := postMCP(t, e.s, map[string]any{"name": name, "transport": "stdio", "command": "true", "enabled": false, "env": map[string]string{"API_TOKEN": synthEnv}})
	if rec.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	row := e.mcpNamed(name)
	t.Cleanup(func() { _ = e.m.pg.DeleteMCP(row.ID) })
	if body := listMCPBody(t, e.s); strings.Contains(body, synthEnv) {
		t.Fatalf("list leaks stdio secret: %s", body)
	}
	rec = postMCP(t, e.s, map[string]any{"id": row.ID, "name": name, "transport": "stdio", "command": "true", "enabled": true})
	if rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	if !strings.Contains(string(e.mcpNamed(name).Env), synthEnv) {
		t.Fatal("unrelated edit dropped the stdio secret")
	}
}

// The inventory and the save route sit behind the operator login: no token, no response.
func TestMCPRoutesRequireAuth(t *testing.T) {
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil || m.pg == nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	for _, rt := range []struct{ method, path string }{
		{http.MethodGet, "/api/mcp"},
		{http.MethodPost, "/api/mcp"},
		{http.MethodDelete, "/api/mcp/1"},
		{http.MethodGet, "/api/mcp/1/tools"},
		{http.MethodPost, "/api/mcp/1/refresh"},
	} {
		for _, auth := range []string{"", "Bearer not-a-valid-token"} {
			req := httptest.NewRequest(rt.method, rt.path, strings.NewReader("{}"))
			if auth != "" {
				req.Header.Set("Authorization", auth)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s %s auth=%q: %d", rt.method, rt.path, auth, rec.Code)
			}
		}
	}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authorized list: %d", rec.Code)
	}
}
