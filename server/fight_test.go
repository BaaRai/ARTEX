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
	"github.com/Autumn-27/artex/fight"
)

func TestFIGHTHostTools(t *testing.T) {
	c, err := fight.Load()
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{fight: fight.NewWithCatalog(c, nil)}
	got := map[string]bool{}
	for _, tool := range s.fightHostTools() {
		got[tool.Name()] = true
	}
	for _, name := range []string{
		"mitre_fight_catalog", "mitre_fight_search", "mitre_fight_object", "mitre_fight_tactics", "mitre_fight_techniques",
		"mitre_fight_mitigations", "mitre_fight_data_sources", "mitre_fight_groups", "mitre_fight_campaigns",
		"mitre_fight_coverage", "mitre_fight_navigator", "mitre_fight_capabilities", "mitre_fight_profile_save",
		"mitre_fight_profiles", "mitre_fight_profile_delete", "mitre_fight_map", "mitre_fight_unmap",
	} {
		if !got[name] {
			t.Fatalf("missing host tool %s", name)
		}
	}
}

func TestFIGHTRoutesPG(t *testing.T) {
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

	if code, _ := do("GET", "/api/fight/catalog", nil, false); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated catalog status = %d", code)
	}
	if code, out := do("GET", "/api/fight/catalog", nil, true); code != http.StatusOK || out["stats"] == nil {
		t.Fatalf("catalog status = %d, body = %v", code, out)
	}
	if code, out := do("GET", "/api/fight/objects/FGT5004", nil, true); code != http.StatusOK {
		t.Fatalf("object status = %d, body = %v", code, out)
	} else if obj, ok := out["object"].(map[string]any); !ok || obj["external_id"] != "FGT5004" {
		t.Fatalf("unexpected object body: %v", out["object"])
	}
	if code, _ := do("GET", "/api/fight/objects/not-a-real-id", nil, true); code != http.StatusNotFound {
		t.Fatalf("invalid object status = %d", code)
	}
	if code, out := do("GET", "/api/fight/search?text=network&kind=technique&limit=10", nil, true); code != http.StatusOK {
		t.Fatalf("search status = %d, body = %v", code, out)
	} else if objects, ok := out["objects"].([]any); !ok || len(objects) == 0 {
		t.Fatalf("unexpected search results: %v", out["objects"])
	}
	if code, out := do("GET", "/api/fight/tactics", nil, true); code != http.StatusOK {
		t.Fatalf("tactics status = %d, body = %v", code, out)
	} else if rows, ok := out["tactics"].([]any); !ok || len(rows) != 15 {
		t.Fatalf("unexpected tactics: %v", out["tactics"])
	}
	if code, out := do("GET", "/api/fight/techniques?limit=10", nil, true); code != http.StatusOK {
		t.Fatalf("techniques status = %d, body = %v", code, out)
	} else if rows, ok := out["techniques"].([]any); !ok || len(rows) != 10 {
		t.Fatalf("unexpected techniques: %v", out["techniques"])
	}
	if code, out := do("GET", "/api/fight/data-sources?limit=10", nil, true); code != http.StatusOK {
		t.Fatalf("data sources status = %d, body = %v", code, out)
	} else if rows, ok := out["data_sources"].([]any); !ok || len(rows) != 10 {
		t.Fatalf("unexpected data sources: %v", out["data_sources"])
	}
	if code, out := do("GET", "/api/fight/groups?limit=10", nil, true); code != http.StatusOK {
		t.Fatalf("groups status = %d, body = %v", code, out)
	} else if rows, ok := out["groups"].([]any); !ok || len(rows) != 10 {
		t.Fatalf("unexpected groups: %v", out["groups"])
	}
	if code, out := do("GET", "/api/fight/campaigns?limit=10", nil, true); code != http.StatusOK {
		t.Fatalf("campaigns status = %d, body = %v", code, out)
	} else if rows, ok := out["campaigns"].([]any); !ok || len(rows) != 2 {
		t.Fatalf("unexpected campaigns: %v", out["campaigns"])
	}
	if code, out := do("GET", "/api/fight/capabilities?limit=10", nil, true); code != http.StatusOK {
		t.Fatalf("capabilities status = %d, body = %v", code, out)
	} else if caps, ok := out["capabilities"].([]any); !ok || len(caps) != 10 {
		t.Fatalf("unexpected capabilities: %v", out["capabilities"])
	}

	taskID := int64(987654325)
	profileBody := map[string]any{
		"task_id": taskID, "asset_id": 42, "name": "fight profile",
		"objects": []string{"FGT5004", "FGM5091"},
	}
	if code, _ := do("POST", "/api/fight/profiles", profileBody, true); code != http.StatusBadRequest {
		t.Fatalf("unconfirmed profile status = %d", code)
	}
	profileBody["confirm"] = true
	code, out := do("POST", "/api/fight/profiles", profileBody, true)
	if code != http.StatusOK {
		t.Fatalf("create profile status = %d, body = %v", code, out)
	}
	profile, ok := out["profile"].(map[string]any)
	if !ok || profile["id"] == nil {
		t.Fatalf("unexpected profile body: %v", out["profile"])
	}
	profileID := int64(profile["id"].(float64))
	defer do("DELETE", fmt.Sprintf("/api/fight/profiles/%d?task=%d&confirm=true", profileID, taskID), nil, true)
	if code, out := do("GET", fmt.Sprintf("/api/fight/profiles?task=%d&asset_id=42", taskID), nil, true); code != http.StatusOK {
		t.Fatalf("list profiles status = %d, body = %v", code, out)
	} else if rows, ok := out["profiles"].([]any); !ok || len(rows) == 0 {
		t.Fatalf("unexpected profiles: %v", out["profiles"])
	}

	mappingBody := map[string]any{
		"task_id": taskID, "entity_type": "finding", "entity_id": 7, "technique_id": "FGT5004",
		"source": "manual", "confidence": 0.9, "evidence": "public source review", "status": "observed",
	}
	if code, _ := do("POST", "/api/fight/mappings", mappingBody, true); code != http.StatusBadRequest {
		t.Fatalf("unconfirmed mapping status = %d", code)
	}
	mappingBody["confirm"] = true
	code, out = do("POST", "/api/fight/mappings", mappingBody, true)
	if code != http.StatusOK {
		t.Fatalf("create mapping status = %d, body = %v", code, out)
	}
	mapping, ok := out["mapping"].(map[string]any)
	if !ok || mapping["technique_name"] == nil {
		t.Fatalf("unexpected mapping body: %v", out["mapping"])
	}
	mappingID := int64(mapping["id"].(float64))
	defer do("DELETE", fmt.Sprintf("/api/fight/mappings/%d?task=%d&confirm=true", mappingID, taskID), nil, true)
	if code, out := do("GET", fmt.Sprintf("/api/fight/mappings?task=%d&technique_id=FGT5004", taskID), nil, true); code != http.StatusOK {
		t.Fatalf("list mappings status = %d, body = %v", code, out)
	} else if rows, ok := out["mappings"].([]any); !ok || len(rows) == 0 {
		t.Fatalf("unexpected mappings: %v", out["mappings"])
	}
	if code, out := do("GET", fmt.Sprintf("/api/fight/coverage?task=%d", taskID), nil, true); code != http.StatusOK || out["rows"] == nil {
		t.Fatalf("coverage status = %d, body = %v", code, out)
	}
	if code, out := do("GET", fmt.Sprintf("/api/fight/navigator?task=%d", taskID), nil, true); code != http.StatusOK || out["domain"] != "FiGHT" {
		t.Fatalf("navigator status = %d, body = %v", code, out)
	}
}
