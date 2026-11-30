package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/emb3d"
)

func TestEMB3DHostTools(t *testing.T) {
	c, err := emb3d.Load()
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{emb3d: emb3d.NewWithCatalog(c, nil)}
	got := map[string]bool{}
	for _, tool := range s.emb3dHostTools() {
		got[tool.Name()] = true
	}
	for _, name := range []string{
		"mitre_emb3d_catalog", "mitre_emb3d_search", "mitre_emb3d_object", "mitre_emb3d_threats", "mitre_emb3d_mitigations",
		"mitre_emb3d_assess", "mitre_emb3d_capabilities", "mitre_emb3d_profile_save", "mitre_emb3d_profiles",
		"mitre_emb3d_profile_delete", "mitre_emb3d_map", "mitre_emb3d_unmap",
	} {
		if !got[name] {
			t.Fatalf("missing host tool %s", name)
		}
	}
}

func TestEMB3DRoutesPG(t *testing.T) {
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

	if code, _ := do("GET", "/api/emb3d/catalog", nil, false); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated catalog status = %d", code)
	}
	if code, out := do("GET", "/api/emb3d/catalog", nil, true); code != http.StatusOK || out["stats"] == nil {
		t.Fatalf("catalog status = %d, body = %v", code, out)
	}
	if code, out := do("GET", "/api/emb3d/objects/PID-311", nil, true); code != http.StatusOK {
		t.Fatalf("object status = %d, body = %v", code, out)
	} else if obj, ok := out["object"].(map[string]any); !ok || obj["external_id"] != "PID-311" {
		t.Fatalf("unexpected object body: %v", out["object"])
	}
	if code, _ := do("GET", "/api/emb3d/objects/not-a-real-id", nil, true); code != http.StatusNotFound {
		t.Fatalf("invalid object status = %d", code)
	}
	if code, out := do("GET", "/api/emb3d/search?text=firmware&kind=threat&limit=10", nil, true); code != http.StatusOK {
		t.Fatalf("search status = %d, body = %v", code, out)
	} else if objects, ok := out["objects"].([]any); !ok || len(objects) == 0 {
		t.Fatalf("unexpected search results: %v", out["objects"])
	}
	if code, out := do("GET", "/api/emb3d/threats?properties=PID-311", nil, true); code != http.StatusOK {
		t.Fatalf("threats status = %d, body = %v", code, out)
	} else if rows, ok := out["threats"].([]any); !ok || len(rows) == 0 {
		t.Fatalf("unexpected threats: %v", out["threats"])
	}
	if code, out := do("GET", "/api/emb3d/mitigations?threat_id=TID-101", nil, true); code != http.StatusOK {
		t.Fatalf("mitigations status = %d, body = %v", code, out)
	} else if rows, ok := out["mitigations"].([]any); !ok || len(rows) == 0 {
		t.Fatalf("unexpected mitigations: %v", out["mitigations"])
	}
	if code, out := do("POST", "/api/emb3d/assess", map[string]any{"properties": []string{"PID-311"}}, true); code != http.StatusOK || out["threats"] == nil {
		t.Fatalf("assess status = %d, body = %v", code, out)
	}
	if code, out := do("GET", "/api/emb3d/capabilities?category=Application%20Software&limit=10", nil, true); code != http.StatusOK {
		t.Fatalf("capabilities status = %d, body = %v", code, out)
	} else if caps, ok := out["capabilities"].([]any); !ok || len(caps) == 0 {
		t.Fatalf("unexpected capabilities: %v", out["capabilities"])
	}

	taskID := int64(987654322)
	profileBody := map[string]any{
		"task_id": taskID, "asset_id": 42, "name": "shop firmware",
		"properties": []string{"PID-311", "PID-312"},
	}
	if code, _ := do("POST", "/api/emb3d/profiles", profileBody, true); code != http.StatusBadRequest {
		t.Fatalf("unconfirmed profile status = %d", code)
	}
	profileBody["confirm"] = true
	code, out := do("POST", "/api/emb3d/profiles", profileBody, true)
	if code != http.StatusOK {
		t.Fatalf("create profile status = %d, body = %v", code, out)
	}
	profile, ok := out["profile"].(map[string]any)
	if !ok || profile["id"] == nil {
		t.Fatalf("unexpected profile body: %v", out["profile"])
	}
	profileID := int64(profile["id"].(float64))
	defer do("DELETE", fmt.Sprintf("/api/emb3d/profiles/%d?task=%d&confirm=true", profileID, taskID), nil, true)
	if code, out := do("GET", fmt.Sprintf("/api/emb3d/profiles?task=%d&asset_id=42", taskID), nil, true); code != http.StatusOK {
		t.Fatalf("list profiles status = %d, body = %v", code, out)
	} else if rows, ok := out["profiles"].([]any); !ok || len(rows) == 0 {
		t.Fatalf("unexpected profiles: %v", out["profiles"])
	}
	if code, out := do("POST", "/api/emb3d/assess", map[string]any{"profile_id": profileID}, true); code != http.StatusOK || out["profile"] == nil {
		t.Fatalf("assess by profile status = %d, body = %v", code, out)
	}

	mappingBody := map[string]any{
		"task_id": taskID, "entity_type": "finding", "entity_id": 7, "object_id": "PID-311",
		"source": "manual", "confidence": 0.9, "evidence": "HTTP service", "status": "observed",
	}
	if code, _ := do("POST", "/api/emb3d/mappings", mappingBody, true); code != http.StatusBadRequest {
		t.Fatalf("unconfirmed mapping status = %d", code)
	}
	mappingBody["confirm"] = true
	code, out = do("POST", "/api/emb3d/mappings", mappingBody, true)
	if code != http.StatusOK {
		t.Fatalf("create mapping status = %d, body = %v", code, out)
	}
	mapping, ok := out["mapping"].(map[string]any)
	if !ok || mapping["object_name"] == nil || mapping["object_kind"] != "property" {
		t.Fatalf("unexpected mapping body: %v", out["mapping"])
	}
	mappingID := int64(mapping["id"].(float64))
	defer do("DELETE", fmt.Sprintf("/api/emb3d/mappings/%d?task=%d&confirm=true", mappingID, taskID), nil, true)
	if code, out := do("GET", fmt.Sprintf("/api/emb3d/mappings?task=%d&object_id=PID-311", taskID), nil, true); code != http.StatusOK {
		t.Fatalf("list mappings status = %d, body = %v", code, out)
	} else if rows, ok := out["mappings"].([]any); !ok || len(rows) == 0 {
		t.Fatalf("unexpected mappings: %v", out["mappings"])
	}
	if code, out := do("GET", fmt.Sprintf("/api/emb3d/coverage?task=%d&kind=property", taskID), nil, true); code != http.StatusOK || out["rows"] == nil {
		t.Fatalf("coverage status = %d, body = %v", code, out)
	}
}
