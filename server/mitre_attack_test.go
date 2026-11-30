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
	"github.com/Autumn-27/artex/mitreattack"
)

func TestMITREHostTools(t *testing.T) {
	c, err := mitreattack.Load()
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{mitre: mitreattack.NewWithCatalog(c, nil)}
	got := map[string]bool{}
	for _, tool := range s.mitreHostTools() {
		got[tool.Name()] = true
	}
	for _, name := range []string{
		"mitre_attack_catalog", "mitre_attack_matrix", "mitre_attack_search", "mitre_attack_technique",
		"mitre_attack_coverage", "mitre_attack_navigator", "mitre_attack_capabilities",
		"mitre_attack_map", "mitre_attack_unmap",
	} {
		if !got[name] {
			t.Fatalf("missing host tool %s", name)
		}
	}
}

func TestMITREAttackRoutesPG(t *testing.T) {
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

	if code, _ := do("GET", "/api/attack/catalog", nil, false); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated catalog status = %d", code)
	}
	if code, out := do("GET", "/api/attack/catalog", nil, true); code != http.StatusOK || out["stats"] == nil {
		t.Fatalf("catalog status = %d, body = %v", code, out)
	}
	if code, out := do("GET", "/api/attack/objects/T1059.001", nil, true); code != http.StatusOK {
		t.Fatalf("object status = %d, body = %v", code, out)
	} else if obj, ok := out["object"].(map[string]any); !ok || obj["external_id"] != "T1059.001" {
		t.Fatalf("unexpected object body: %v", out["object"])
	}
	if code, _ := do("GET", "/api/attack/objects/not-a-real-id", nil, true); code != http.StatusNotFound {
		t.Fatalf("invalid object status = %d", code)
	}
	if code, out := do("GET", "/api/attack/matrix?domain=ics", nil, true); code != http.StatusOK || out["domain"] != "ics" {
		t.Fatalf("matrix status = %d, body = %v", code, out)
	} else if tactics, ok := out["tactics"].([]any); !ok || len(tactics) != 12 {
		t.Fatalf("unexpected ICS matrix: %v", out["tactics"])
	}
	if code, out := do("GET", "/api/attack/search?text=PowerShell&domain=enterprise&kind=technique&limit=10", nil, true); code != http.StatusOK {
		t.Fatalf("search status = %d, body = %v", code, out)
	} else if objects, ok := out["objects"].([]any); !ok || len(objects) == 0 {
		t.Fatalf("unexpected search results: %v", out["objects"])
	}
	if code, out := do("GET", "/api/attack/capabilities?technique_id=T1059.001", nil, true); code != http.StatusOK {
		t.Fatalf("capabilities status = %d, body = %v", code, out)
	} else if caps, ok := out["capabilities"].([]any); !ok || len(caps) == 0 {
		t.Fatalf("unexpected capabilities: %v", out["capabilities"])
	}

	taskID := int64(987654321)
	body := map[string]any{
		"task_id": taskID, "entity_type": "finding", "entity_id": 1,
		"technique_id": "T1059.001", "source": "manual", "confidence": 0.9,
		"evidence": "captured command", "status": "observed",
	}
	if code, _ := do("POST", "/api/attack/mappings", body, true); code != http.StatusBadRequest {
		t.Fatalf("unconfirmed mapping status = %d", code)
	}
	body["confirm"] = true
	code, out := do("POST", "/api/attack/mappings", body, true)
	if code != http.StatusOK {
		t.Fatalf("create mapping status = %d, body = %v", code, out)
	}
	mapping, ok := out["mapping"].(map[string]any)
	if !ok || mapping["technique_name"] == nil || mapping["domain"] != "enterprise" {
		t.Fatalf("unexpected mapping body: %v", out["mapping"])
	}
	id := int64(mapping["id"].(float64))
	defer do("DELETE", fmt.Sprintf("/api/attack/mappings/%d?task=%d&confirm=true", id, taskID), nil, true)

	listPath := fmt.Sprintf("/api/attack/mappings?task=%d&technique_id=T1059.001", taskID)
	if code, out := do("GET", listPath, nil, true); code != http.StatusOK {
		t.Fatalf("list mappings status = %d, body = %v", code, out)
	} else if rows, ok := out["mappings"].([]any); !ok || len(rows) == 0 {
		t.Fatalf("unexpected mappings: %v", out["mappings"])
	}
	if code, out := do("GET", fmt.Sprintf("/api/attack/coverage?task=%d", taskID), nil, true); code != http.StatusOK || out["rows"] == nil {
		t.Fatalf("coverage status = %d, body = %v", code, out)
	}
	if code, out := do("GET", fmt.Sprintf("/api/attack/navigator?task=%d&domain=enterprise&name=test", taskID), nil, true); code != http.StatusOK {
		t.Fatalf("navigator status = %d, body = %v", code, out)
	} else if techniques, ok := out["techniques"].([]any); !ok || len(techniques) == 0 {
		t.Fatalf("unexpected Navigator layer: %v", out["techniques"])
	}
}
