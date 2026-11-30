package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/d3fend"
	"github.com/Autumn-27/artex/db"
)

func TestD3FENDHostTools(t *testing.T) {
	c, err := d3fend.Load()
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{d3fend: d3fend.NewWithCatalog(c, nil)}
	got := map[string]bool{}
	for _, tool := range s.d3fendHostTools() {
		got[tool.Name()] = true
	}
	for _, name := range []string{
		"mitre_d3fend_catalog", "mitre_d3fend_search", "mitre_d3fend_object", "mitre_d3fend_related", "mitre_d3fend_descendants",
		"mitre_d3fend_tactics", "mitre_d3fend_countermeasures", "mitre_d3fend_assess", "mitre_d3fend_capabilities",
		"mitre_d3fend_profile_save", "mitre_d3fend_profiles", "mitre_d3fend_profile_delete", "mitre_d3fend_map",
		"mitre_d3fend_unmap", "mitre_d3fend_coverage",
	} {
		if !got[name] {
			t.Fatalf("missing host tool %s", name)
		}
	}
}

func TestD3FENDRoutesPG(t *testing.T) {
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

	if code, _ := do("GET", "/api/d3fend/catalog", nil, false); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated catalog status = %d", code)
	}
	if code, out := do("GET", "/api/d3fend/catalog", nil, true); code != http.StatusOK || out["stats"] == nil {
		t.Fatalf("catalog status = %d, body = %v", code, out)
	}
	if code, out := do("GET", "/api/d3fend/objects/D3-CH", nil, true); code != http.StatusOK {
		t.Fatalf("object status = %d, body = %v", code, out)
	} else if obj, ok := out["object"].(map[string]any); !ok || obj["external_id"] != "D3-CH" {
		t.Fatalf("unexpected object body: %v", out["object"])
	}
	if code, _ := do("GET", "/api/d3fend/objects/not-a-real-id", nil, true); code != http.StatusNotFound {
		t.Fatalf("invalid object status = %d", code)
	}
	if code, out := do("GET", "/api/d3fend/search?text=credential&kind=technique&limit=10", nil, true); code != http.StatusOK {
		t.Fatalf("search status = %d, body = %v", code, out)
	} else if objects, ok := out["objects"].([]any); !ok || len(objects) == 0 {
		t.Fatalf("unexpected search results: %v", out["objects"])
	}
	if code, out := do("GET", "/api/d3fend/tactics", nil, true); code != http.StatusOK {
		t.Fatalf("tactics status = %d, body = %v", code, out)
	} else if rows, ok := out["tactics"].([]any); !ok || len(rows) == 0 {
		t.Fatalf("unexpected tactics: %v", out["tactics"])
	}
	if code, out := do("GET", "/api/d3fend/countermeasures?attack_id=T1003.005&limit=10", nil, true); code != http.StatusOK {
		t.Fatalf("countermeasures status = %d, body = %v", code, out)
	} else if rows, ok := out["countermeasures"].([]any); !ok || len(rows) == 0 {
		t.Fatalf("unexpected countermeasures: %v", out["countermeasures"])
	}
	if code, out := do("POST", "/api/d3fend/assess", map[string]any{"objects": []string{"D3-CH"}}, true); code != http.StatusOK || out["candidates"] == nil {
		t.Fatalf("assess status = %d, body = %v", code, out)
	}
	if code, out := do("GET", "/api/d3fend/capabilities?kind=technique&limit=10", nil, true); code != http.StatusOK {
		t.Fatalf("capabilities status = %d, body = %v", code, out)
	} else if caps, ok := out["capabilities"].([]any); !ok || len(caps) == 0 {
		t.Fatalf("unexpected capabilities: %v", out["capabilities"])
	}

	taskID := int64(987654323)
	profileBody := map[string]any{
		"task_id": taskID, "asset_id": 42, "name": "credential profile",
		"objects": []string{"D3-CH", "D3-PLM"},
	}
	if code, _ := do("POST", "/api/d3fend/profiles", profileBody, true); code != http.StatusBadRequest {
		t.Fatalf("unconfirmed profile status = %d", code)
	}
	profileBody["confirm"] = true
	code, out := do("POST", "/api/d3fend/profiles", profileBody, true)
	if code != http.StatusOK {
		t.Fatalf("create profile status = %d, body = %v", code, out)
	}
	profile, ok := out["profile"].(map[string]any)
	if !ok || profile["id"] == nil {
		t.Fatalf("unexpected profile body: %v", out["profile"])
	}
	profileID := int64(profile["id"].(float64))
	defer do("DELETE", fmt.Sprintf("/api/d3fend/profiles/%d?task=%d&confirm=true", profileID, taskID), nil, true)
	if code, out := do("GET", fmt.Sprintf("/api/d3fend/profiles?task=%d&asset_id=42", taskID), nil, true); code != http.StatusOK {
		t.Fatalf("list profiles status = %d, body = %v", code, out)
	} else if rows, ok := out["profiles"].([]any); !ok || len(rows) == 0 {
		t.Fatalf("unexpected profiles: %v", out["profiles"])
	}
	if code, out := do("POST", "/api/d3fend/assess", map[string]any{"profile_id": profileID}, true); code != http.StatusOK || out["profile"] == nil {
		t.Fatalf("assess by profile status = %d, body = %v", code, out)
	}

	mappingBody := map[string]any{
		"task_id": taskID, "entity_type": "finding", "entity_id": 7, "object_id": "D3-CH",
		"source": "manual", "confidence": 0.9, "evidence": "credential material", "status": "observed",
	}
	if code, _ := do("POST", "/api/d3fend/mappings", mappingBody, true); code != http.StatusBadRequest {
		t.Fatalf("unconfirmed mapping status = %d", code)
	}
	mappingBody["confirm"] = true
	code, out = do("POST", "/api/d3fend/mappings", mappingBody, true)
	if code != http.StatusOK {
		t.Fatalf("create mapping status = %d, body = %v", code, out)
	}
	mapping, ok := out["mapping"].(map[string]any)
	if !ok || mapping["object_name"] == nil || mapping["object_kind"] != "technique" {
		t.Fatalf("unexpected mapping body: %v", out["mapping"])
	}
	mappingID := int64(mapping["id"].(float64))
	defer do("DELETE", fmt.Sprintf("/api/d3fend/mappings/%d?task=%d&confirm=true", mappingID, taskID), nil, true)
	if code, out := do("GET", fmt.Sprintf("/api/d3fend/mappings?task=%d&object_id=D3-CH", taskID), nil, true); code != http.StatusOK {
		t.Fatalf("list mappings status = %d, body = %v", code, out)
	} else if rows, ok := out["mappings"].([]any); !ok || len(rows) == 0 {
		t.Fatalf("unexpected mappings: %v", out["mappings"])
	}
	if code, out := do("GET", fmt.Sprintf("/api/d3fend/coverage?task=%d&kind=technique", taskID), nil, true); code != http.StatusOK || out["rows"] == nil {
		t.Fatalf("coverage status = %d, body = %v", code, out)
	}
}
