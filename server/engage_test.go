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
	"github.com/Autumn-27/artex/engage"
)

func TestENGAGEHostTools(t *testing.T) {
	c, err := engage.Load()
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{engage: engage.NewWithCatalog(c, nil)}
	got := map[string]bool{}
	for _, tool := range s.engageHostTools() {
		got[tool.Name()] = true
	}
	for _, name := range []string{
		"mitre_engage_catalog", "mitre_engage_search", "mitre_engage_object", "mitre_engage_goals", "mitre_engage_approaches",
		"mitre_engage_activities", "mitre_engage_vulnerabilities", "mitre_engage_attack_mappings", "mitre_engage_references",
		"mitre_engage_matrix", "mitre_engage_coverage", "mitre_engage_layer", "mitre_engage_capabilities",
		"mitre_engage_profile_save", "mitre_engage_profiles", "mitre_engage_profile_delete", "mitre_engage_map", "mitre_engage_unmap",
	} {
		if !got[name] {
			t.Fatalf("missing host tool %s", name)
		}
	}
}

func TestENGAGERoutesPG(t *testing.T) {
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

	if code, _ := do("GET", "/api/engage/catalog", nil, false); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated catalog status = %d", code)
	}
	if code, out := do("GET", "/api/engage/catalog", nil, true); code != http.StatusOK || out["stats"] == nil {
		t.Fatalf("catalog status = %d, body = %v", code, out)
	}
	if code, out := do("GET", "/api/engage/objects/EAC0005", nil, true); code != http.StatusOK {
		t.Fatalf("object status = %d, body = %v", code, out)
	}
	if code, _ := do("GET", "/api/engage/objects/not-a-real-id", nil, true); code != http.StatusNotFound {
		t.Fatal("expected 404 for unknown object")
	}
	for _, path := range []string{
		"/api/engage/search?text=lure&kind=activity&limit=10",
		"/api/engage/goals?limit=10", "/api/engage/approaches?limit=10",
		"/api/engage/activities?limit=10", "/api/engage/vulnerabilities?limit=10",
		"/api/engage/references?limit=10", "/api/engage/attack-mappings?id=T1003&limit=10",
		"/api/engage/matrix", "/api/engage/capabilities?limit=10",
	} {
		if code, out := do("GET", path, nil, true); code != http.StatusOK {
			t.Fatalf("%s status = %d, body = %v", path, code, out)
		}
	}

	taskID := int64(987654326)
	profileBody := map[string]any{
		"task_id": taskID, "asset_id": 43, "name": "engage profile",
		"objects": []string{"EAC0005", "EAP0001"},
	}
	if code, _ := do("POST", "/api/engage/profiles", profileBody, true); code != http.StatusBadRequest {
		t.Fatalf("unconfirmed profile status = %d", code)
	}
	profileBody["confirm"] = true
	code, out := do("POST", "/api/engage/profiles", profileBody, true)
	if code != http.StatusOK {
		t.Fatalf("create profile status = %d, body = %v", code, out)
	}
	profile, ok := out["profile"].(map[string]any)
	if !ok || profile["id"] == nil {
		t.Fatalf("unexpected profile body: %v", out["profile"])
	}
	profileID := int64(profile["id"].(float64))
	defer do("DELETE", fmt.Sprintf("/api/engage/profiles/%d?task=%d&confirm=true", profileID, taskID), nil, true)
	if code, out := do("GET", fmt.Sprintf("/api/engage/profiles?task=%d&asset_id=43", taskID), nil, true); code != http.StatusOK {
		t.Fatalf("list profiles status = %d, body = %v", code, out)
	} else if rows, ok := out["profiles"].([]any); !ok || len(rows) == 0 {
		t.Fatalf("unexpected profiles: %v", out["profiles"])
	}

	mappingBody := map[string]any{
		"task_id": taskID, "entity_type": "finding", "entity_id": 7, "activity_id": "EAC0005",
		"source": "manual", "confidence": 0.9, "evidence": "public source review", "status": "observed",
	}
	if code, _ := do("POST", "/api/engage/mappings", mappingBody, true); code != http.StatusBadRequest {
		t.Fatalf("unconfirmed mapping status = %d", code)
	}
	mappingBody["confirm"] = true
	code, out = do("POST", "/api/engage/mappings", mappingBody, true)
	if code != http.StatusOK {
		t.Fatalf("create mapping status = %d, body = %v", code, out)
	}
	mapping, ok := out["mapping"].(map[string]any)
	if !ok || mapping["activity_name"] == nil {
		t.Fatalf("unexpected mapping body: %v", out["mapping"])
	}
	mappingID := int64(mapping["id"].(float64))
	defer do("DELETE", fmt.Sprintf("/api/engage/mappings/%d?task=%d&confirm=true", mappingID, taskID), nil, true)
	if code, out := do("GET", fmt.Sprintf("/api/engage/mappings?task=%d&activity_id=EAC0005", taskID), nil, true); code != http.StatusOK {
		t.Fatalf("list mappings status = %d, body = %v", code, out)
	} else if rows, ok := out["mappings"].([]any); !ok || len(rows) == 0 {
		t.Fatalf("unexpected mappings: %v", out["mappings"])
	}
	if code, out := do("GET", fmt.Sprintf("/api/engage/coverage?task=%d", taskID), nil, true); code != http.StatusOK || out["rows"] == nil {
		t.Fatalf("coverage status = %d, body = %v", code, out)
	}
	if code, out := do("GET", fmt.Sprintf("/api/engage/layer?task=%d", taskID), nil, true); code != http.StatusOK || out["domain"] != "Engage" {
		t.Fatalf("layer status = %d, body = %v", code, out)
	}
}
