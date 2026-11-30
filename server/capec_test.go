package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/capec"
	"github.com/Autumn-27/artex/db"
)

func TestCAPECHostTools(t *testing.T) {
	c, err := capec.Load()
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{capec: capec.NewWithCatalog(c, nil)}
	got := map[string]bool{}
	for _, tool := range s.capecHostTools() {
		got[tool.Name()] = true
	}
	for _, name := range []string{
		"mitre_capec_catalog", "mitre_capec_search", "mitre_capec_object", "mitre_capec_patterns",
		"mitre_capec_categories", "mitre_capec_views", "mitre_capec_related", "mitre_capec_coverage",
		"mitre_capec_capabilities", "mitre_capec_map", "mitre_capec_unmap",
	} {
		if !got[name] {
			t.Fatalf("missing host tool %s", name)
		}
	}
}

func TestCAPECRoutesPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, td, td, td)
	defer stopTestServer(t, s, cancel)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, body any, auth bool) (int, map[string]any) {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		if auth {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	if code, _ := do("GET", "/api/capec/catalog", nil, false); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated catalog status = %d", code)
	}
	if code, out := do("GET", "/api/capec/catalog", nil, true); code != http.StatusOK || out["stats"] == nil {
		t.Fatalf("catalog status = %d, body = %v", code, out)
	}
	if code, out := do("GET", "/api/capec/objects/CAPEC-66", nil, true); code != http.StatusOK {
		t.Fatalf("object status = %d, body = %v", code, out)
	}
	if code, _ := do("GET", "/api/capec/objects/not-a-real-id", nil, true); code != http.StatusNotFound {
		t.Fatal("expected 404 for unknown object")
	}
	for _, path := range []string{
		"/api/capec/search?text=sql%20injection&kind=pattern&limit=10",
		"/api/capec/patterns?limit=10", "/api/capec/categories?limit=10",
		"/api/capec/views?limit=10", "/api/capec/related?id=CAPEC-66",
		"/api/capec/capabilities?limit=10",
	} {
		if code, out := do("GET", path, nil, true); code != http.StatusOK {
			t.Fatalf("%s status = %d, body = %v", path, code, out)
		}
	}

	taskID := int64(987654327)
	mappingBody := map[string]any{
		"task_id": taskID, "entity_type": "finding", "entity_id": 7, "pattern_id": "CAPEC-66",
		"source": "manual", "confidence": 0.9, "evidence": "public source review", "status": "observed",
	}
	if code, _ := do("POST", "/api/capec/mappings", mappingBody, true); code != http.StatusBadRequest {
		t.Fatalf("unconfirmed mapping status = %d", code)
	}
	mappingBody["confirm"] = true
	code, out := do("POST", "/api/capec/mappings", mappingBody, true)
	if code != http.StatusOK {
		t.Fatalf("create mapping status = %d, body = %v", code, out)
	}
	mapping, ok := out["mapping"].(map[string]any)
	if !ok || mapping["pattern_name"] == nil {
		t.Fatalf("unexpected mapping body: %v", out["mapping"])
	}
	mappingID := int64(mapping["id"].(float64))
	defer do("DELETE", fmt.Sprintf("/api/capec/mappings/%d?task=%d&confirm=true", mappingID, taskID), nil, true)
	if code, out := do("GET", fmt.Sprintf("/api/capec/mappings?task=%d&pattern_id=CAPEC-66", taskID), nil, true); code != http.StatusOK {
		t.Fatalf("list mappings status = %d, body = %v", code, out)
	} else if rows, ok := out["mappings"].([]any); !ok || len(rows) == 0 {
		t.Fatalf("unexpected mappings: %v", out["mappings"])
	}
	if code, out := do("GET", fmt.Sprintf("/api/capec/coverage?task=%d", taskID), nil, true); code != http.StatusOK || out["rows"] == nil {
		t.Fatalf("coverage status = %d, body = %v", code, out)
	}
}
