package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestTaskTemplateHTTPCRUD(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	do := func(method, path string, body any) (int, map[string]any) {
		var data []byte
		if body != nil {
			data, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(data))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	name := fmt.Sprintf("http-template-%d", time.Now().UnixNano())
	code, created := do(http.MethodPost, "/api/task-templates", map[string]any{
		"name": name, "description": "description", "goal": "goal",
	})
	if code != http.StatusCreated {
		t.Fatalf("create status=%d body=%v", code, created)
	}
	id := int64(created["id"].(float64))
	t.Cleanup(func() { _, _ = m.pg.DeleteTaskTemplate(id) })

	code, duplicate := do(http.MethodPost, "/api/task-templates", map[string]any{
		"name": "  " + name + "  ", "description": "other", "goal": "other",
	})
	if code != http.StatusConflict {
		t.Fatalf("duplicate status=%d body=%v", code, duplicate)
	}

	code, updated := do(http.MethodPatch, fmt.Sprintf("/api/task-templates/%d", id), map[string]any{"goal": "patched goal"})
	if code != http.StatusOK || updated["goal"] != "patched goal" || updated["description"] != "description" {
		t.Fatalf("patch status=%d body=%v", code, updated)
	}
	code, _ = do(http.MethodPatch, fmt.Sprintf("/api/task-templates/%d", id), map[string]any{
		"goal": strings.Repeat("x", db.MaxTaskTemplateTextRunes+1),
	})
	if code != http.StatusBadRequest {
		t.Fatalf("overlong patch status=%d, want %d", code, http.StatusBadRequest)
	}
	code, _ = do(http.MethodPost, "/api/task-templates", map[string]any{
		"name": "oversized", "description": strings.Repeat("x", maxTaskTemplateRequestBytes+1), "goal": "goal",
	})
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized create status=%d, want %d", code, http.StatusRequestEntityTooLarge)
	}
	code, listed := do(http.MethodGet, "/api/task-templates", nil)
	if code != http.StatusOK || listed["templates"] == nil {
		t.Fatalf("list status=%d body=%v", code, listed)
	}
	code, deleted := do(http.MethodDelete, fmt.Sprintf("/api/task-templates/%d", id), nil)
	if code != http.StatusOK || int64(deleted["deleted"].(float64)) != id {
		t.Fatalf("delete status=%d body=%v", code, deleted)
	}
}

func TestTaskTemplateHTTPGoals(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, body any) (int, map[string]any) {
		var data []byte
		if body != nil {
			data, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(data))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	goals := []map[string]any{
		{"text": "  Enumerate login endpoints  ", "vulnclass": "auth"},
		{"text": "Test access control"},
	}
	name := fmt.Sprintf("http-goals-template-%d", time.Now().UnixNano())
	code, created := do(http.MethodPost, "/api/task-templates", map[string]any{
		"name": name, "description": "description", "goal": "goal", "goals": goals,
	})
	if code != http.StatusCreated {
		t.Fatalf("create status=%d body=%v", code, created)
	}
	id := int64(created["id"].(float64))
	t.Cleanup(func() { _, _ = m.pg.DeleteTaskTemplate(id) })
	gotGoals, ok := created["goals"].([]any)
	if !ok || len(gotGoals) != 2 {
		t.Fatalf("created goals = %#v, want 2 entries", created["goals"])
	}
	first := gotGoals[0].(map[string]any)
	if first["text"] != "Enumerate login endpoints" || first["vulnclass"] != "auth" {
		t.Fatalf("created first goal = %#v", first)
	}

	code, withoutGoals := do(http.MethodPost, "/api/task-templates", map[string]any{
		"name": name + "-empty", "description": "d", "goal": "g",
	})
	if code != http.StatusCreated {
		t.Fatalf("create without goals status=%d body=%v", code, withoutGoals)
	}
	emptyID := int64(withoutGoals["id"].(float64))
	t.Cleanup(func() { _, _ = m.pg.DeleteTaskTemplate(emptyID) })
	emptyGoals, ok := withoutGoals["goals"].([]any)
	if !ok || len(emptyGoals) != 0 {
		t.Fatalf("default goals = %#v, want []", withoutGoals["goals"])
	}

	code, replaced := do(http.MethodPatch, fmt.Sprintf("/api/task-templates/%d", id), map[string]any{
		"goals": []map[string]any{{"text": "Check IDOR", "vulnclass": "idor"}},
	})
	if code != http.StatusOK {
		t.Fatalf("replace goals status=%d body=%v", code, replaced)
	}
	gotGoals, _ = replaced["goals"].([]any)
	if len(gotGoals) != 1 || gotGoals[0].(map[string]any)["text"] != "Check IDOR" {
		t.Fatalf("replaced goals = %#v", replaced["goals"])
	}

	code, omitted := do(http.MethodPatch, fmt.Sprintf("/api/task-templates/%d", id), map[string]any{"description": "patched"})
	if code != http.StatusOK {
		t.Fatalf("patch description status=%d body=%v", code, omitted)
	}
	gotGoals, _ = omitted["goals"].([]any)
	if len(gotGoals) != 1 || gotGoals[0].(map[string]any)["text"] != "Check IDOR" {
		t.Fatalf("omitted goals patch changed goals: %#v", omitted["goals"])
	}

	code, cleared := do(http.MethodPatch, fmt.Sprintf("/api/task-templates/%d", id), map[string]any{"goals": []any{}})
	if code != http.StatusOK {
		t.Fatalf("clear goals status=%d body=%v", code, cleared)
	}
	gotGoals, ok = cleared["goals"].([]any)
	if !ok || len(gotGoals) != 0 {
		t.Fatalf("cleared goals = %#v, want []", cleared["goals"])
	}

	code, _ = do(http.MethodPatch, fmt.Sprintf("/api/task-templates/%d", id), map[string]any{
		"goals": []map[string]any{{"text": "   "}},
	})
	if code != http.StatusBadRequest {
		t.Fatalf("invalid goal status=%d, want 400", code)
	}
	tooMany := make([]map[string]any, db.MaxTaskTemplateGoals+1)
	for i := range tooMany {
		tooMany[i] = map[string]any{"text": fmt.Sprintf("goal %d", i)}
	}
	code, _ = do(http.MethodPost, "/api/task-templates", map[string]any{
		"name": name + "-many", "description": "d", "goal": "g", "goals": tooMany,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("too many goals status=%d, want 400", code)
	}
}

func TestConversationPatchReturnsPinState(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	conversation, err := m.pg.CreateConversation("mainagent", "pin through http", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteConversation(conversation.ID) })
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(map[string]any{"title": "  pinned title  ", "pinned": true})
	req := httptest.NewRequest(http.MethodPatch, fmt.Sprintf("/api/conversations/%d", conversation.ID), bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch status=%d body=%s", rec.Code, rec.Body.String())
	}
	var updated struct {
		Title    string  `json:"title"`
		Pinned   bool    `json:"pinned"`
		PinnedAt *string `json:"pinned_at"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Title != "pinned title" || !updated.Pinned || updated.PinnedAt == nil {
		t.Fatalf("unexpected conversation patch response: %+v", updated)
	}

	body, _ = json.Marshal(map[string]any{"title": strings.Repeat("x", maxConversationTitleRunes+1)})
	req = httptest.NewRequest(http.MethodPatch, fmt.Sprintf("/api/conversations/%d", conversation.ID), bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("overlong conversation title status=%d body=%s", rec.Code, rec.Body.String())
	}

	body, _ = json.Marshal(map[string]any{"title": strings.Repeat("x", maxConversationRequestBytes+1)})
	req = httptest.NewRequest(http.MethodPatch, fmt.Sprintf("/api/conversations/%d", conversation.ID), bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized conversation patch status=%d body=%s", rec.Code, rec.Body.String())
	}

	body, _ = json.Marshal(map[string]any{
		"agent_key": "mainagent", "title": strings.Repeat("x", maxConversationTitleRunes+1),
	})
	req = httptest.NewRequest(http.MethodPost, "/api/conversations", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("overlong conversation create status=%d body=%s", rec.Code, rec.Body.String())
	}

	body, _ = json.Marshal(map[string]any{
		"agent_key": "mainagent", "title": strings.Repeat("x", maxConversationRequestBytes+1),
	})
	req = httptest.NewRequest(http.MethodPost, "/api/conversations", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized conversation create status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestTaskTemplateMissingCategoryIsBadRequest(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, body any) *httptest.ResponseRecorder {
		data, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(data))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}

	suffix := time.Now().UnixNano()
	category, err := m.pg.CreateTaskCategory(fmt.Sprintf("deleted-%d", suffix))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.DeleteTaskCategory(category.ID); err != nil {
		t.Fatal(err)
	}
	template, err := m.pg.CreateTaskTemplate(db.TaskTemplateInput{
		Name: fmt.Sprintf("template-%d", suffix), Description: "description", Goal: "goal",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.DeleteTaskTemplate(template.ID) })

	for _, tc := range []struct {
		name, method, path string
		body               map[string]any
	}{
		{"create", http.MethodPost, "/api/task-templates", map[string]any{
			"name": fmt.Sprintf("other-%d", suffix), "description": "description", "goal": "goal", "category_id": category.ID,
		}},
		{"patch", http.MethodPatch, fmt.Sprintf("/api/task-templates/%d", template.ID), map[string]any{
			"goal": "patched", "category_id": category.ID,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(tc.method, tc.path, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s, want %d", rec.Code, rec.Body.String(), http.StatusBadRequest)
			}
		})
	}
}
