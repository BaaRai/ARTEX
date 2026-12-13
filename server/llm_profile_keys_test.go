package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Keyring HTTP API: CRUD returns masked key objects only (hint, never the
// secret), the profile list carries api_keys, and the per-key test runs the
// stored profile with exactly that key (success touches it, failure records
// a failure + cooldown).
func TestLLMProfileKeysCRUDMaskingAndTest(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	s := New(t.Context(), m, t.TempDir(), t.TempDir(), t.TempDir())
	s.allowLoopbackModels = true // fake endpoints listen on loopback (test-only guard seam)

	var hits atomic.Int32
	var gotKey atomic.Value
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotKey.Store(r.Header.Get("x-api-key"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(anthropicOKReply))
	}))
	defer good.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`))
	}))
	defer bad.Close()

	sfx := fmt.Sprintf("-%d", time.Now().UnixNano())
	pid, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "t-keys" + sfx, Format: "anthropic", Model: "m", BaseURL: good.URL, Streaming: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, pid) })

	call := func(h http.HandlerFunc, method string, vals map[string]string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, "/api/llm/profiles/x/keys", rdr)
		for k, v := range vals {
			req.SetPathValue(k, v)
		}
		rec := httptest.NewRecorder()
		h(rec, req)
		return rec
	}
	pidVals := func(extra map[string]string) map[string]string {
		vals := map[string]string{"id": strconv.FormatInt(pid, 10)}
		for k, v := range extra {
			vals[k] = v
		}
		return vals
	}

	// Validation: blank key 400, missing profile 404.
	if rec := call(s.pgCreateProfileKey, http.MethodPost, pidVals(nil), map[string]any{"api_key": "  "}); rec.Code != http.StatusBadRequest {
		t.Fatalf("blank key: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(s.pgCreateProfileKey, http.MethodPost, map[string]string{"id": "987654321"}, map[string]any{"api_key": "sk-x"}); rec.Code != http.StatusNotFound {
		t.Fatalf("missing profile: HTTP %d %s", rec.Code, rec.Body.String())
	}

	// Create: 201 masked objects, default label "Key 1", hints only.
	rec := call(s.pgCreateProfileKey, http.MethodPost, pidVals(nil), map[string]any{"api_key": "sk-goodkey-1111"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create key 1: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "sk-goodkey-1111") {
		t.Fatalf("create response leaked the secret: %s", rec.Body.String())
	}
	var k1 LLMProfileKeyDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &k1); err != nil {
		t.Fatal(err)
	}
	if k1.Label != "Key 1" || k1.Hint != "…1111" || !k1.Enabled || k1.ID == 0 {
		t.Fatalf("key 1 DTO = %+v", k1)
	}
	rec = call(s.pgCreateProfileKey, http.MethodPost, pidVals(nil), map[string]any{"label": "second", "api_key": "sk-goodkey-2222"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create key 2: HTTP %d %s", rec.Code, rec.Body.String())
	}
	var k2 LLMProfileKeyDTO
	_ = json.Unmarshal(rec.Body.Bytes(), &k2)
	if k2.Label != "second" || k2.Hint != "…2222" {
		t.Fatalf("key 2 DTO = %+v", k2)
	}

	// Profile list carries masked api_keys and no secret anywhere.
	rec = httptest.NewRecorder()
	s.pgListProfiles(rec, httptest.NewRequest(http.MethodGet, "/api/llm/profiles", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("list profiles: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "sk-goodkey-1111") || strings.Contains(rec.Body.String(), "sk-goodkey-2222") {
		t.Fatalf("profile list leaked a keyring secret: %s", rec.Body.String())
	}
	var list struct {
		Profiles []LLMProfileDTO
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	var listed *LLMProfileDTO
	for i := range list.Profiles {
		if list.Profiles[i].ID == strconv.FormatInt(pid, 10) {
			listed = &list.Profiles[i]
		}
	}
	if listed == nil || len(listed.APIKeys) != 2 || listed.APIKeys[0].Hint != "…1111" || listed.APIKeys[1].Label != "second" {
		t.Fatalf("listed profile api_keys = %+v", listed)
	}

	// PATCH: disable + relabel; a blank label is a 400; a missing key is a 404.
	rec = call(s.pgUpdateProfileKey, http.MethodPatch, pidVals(map[string]string{"keyId": strconv.FormatInt(k1.ID, 10)}), map[string]any{"enabled": false})
	if rec.Code != http.StatusOK {
		t.Fatalf("patch disable: HTTP %d %s", rec.Code, rec.Body.String())
	}
	var patched LLMProfileKeyDTO
	_ = json.Unmarshal(rec.Body.Bytes(), &patched)
	if patched.Enabled {
		t.Fatalf("patched key still enabled: %+v", patched)
	}
	if rec := call(s.pgUpdateProfileKey, http.MethodPatch, pidVals(map[string]string{"keyId": strconv.FormatInt(k1.ID, 10)}), map[string]any{"label": " "}); rec.Code != http.StatusBadRequest {
		t.Fatalf("blank label patch: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(s.pgUpdateProfileKey, http.MethodPatch, pidVals(map[string]string{"keyId": "987654321"}), map[string]any{"enabled": true}); rec.Code != http.StatusNotFound {
		t.Fatalf("patch missing key: HTTP %d %s", rec.Code, rec.Body.String())
	}

	// Only the still-enabled key is effective now.
	if keys, err := m.pg.ProfileAPIKeys(pid); err != nil || len(keys) != 1 || keys[0] != "sk-goodkey-2222" {
		t.Fatalf("ProfileAPIKeys = %v (%v)", keys, err)
	}

	// Per-key test: runs the stored profile with exactly this key.
	rec = call(s.pgTestProfileKey, http.MethodPost, pidVals(map[string]string{"keyId": strconv.FormatInt(k2.ID, 10)}), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("test key: HTTP %d %s", rec.Code, rec.Body.String())
	}
	var tres struct {
		OK        bool   `json:"ok"`
		Error     string `json:"error"`
		LatencyMS *int64 `json:"latency_ms"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &tres)
	if !tres.OK || tres.LatencyMS == nil {
		t.Fatalf("test key result = %+v (%s)", tres, rec.Body.String())
	}
	if got, _ := gotKey.Load().(string); hits.Load() != 1 || got != "sk-goodkey-2222" {
		t.Fatalf("fake saw key %q hits=%d, want the tested key exactly once", got, hits.Load())
	}
	rows, err := m.pg.ListProfileKeys(pid)
	if err != nil {
		t.Fatal(err)
	}
	var tested *db.LLMProfileKey
	for _, r := range rows {
		if r.ID == k2.ID {
			tested = r
		}
	}
	if tested == nil || tested.LastUsedAt == nil {
		t.Fatalf("successful test did not touch the key: %+v", rows)
	}

	// A failing key test records a failure + cooldown, without echoing it.
	badID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "t-keys-bad" + sfx, Format: "anthropic", Model: "m", BaseURL: bad.URL, Streaming: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, badID) })
	bk, err := m.pg.CreateProfileKey(badID, "", "sk-badkey-3333")
	if err != nil {
		t.Fatal(err)
	}
	rec = call(s.pgTestProfileKey, http.MethodPost, map[string]string{
		"id": strconv.FormatInt(badID, 10), "keyId": strconv.FormatInt(bk.ID, 10),
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("bad key test: HTTP %d %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &tres)
	if tres.OK || tres.Error == "" || strings.Contains(rec.Body.String(), "sk-badkey-3333") {
		t.Fatalf("bad key test result = %+v body=%s", tres, rec.Body.String())
	}
	brows, _ := m.pg.ListProfileKeys(badID)
	if len(brows) != 1 || brows[0].FailCount != 1 || brows[0].CooldownUntil == nil {
		t.Fatalf("failed test did not record failure/cooldown: %+v", brows)
	}

	// DELETE: 204, then 404 on repeat.
	if rec := call(s.pgDeleteProfileKey, http.MethodDelete, pidVals(map[string]string{"keyId": strconv.FormatInt(k1.ID, 10)}), nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete key: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(s.pgDeleteProfileKey, http.MethodDelete, pidVals(map[string]string{"keyId": strconv.FormatInt(k1.ID, 10)}), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("re-delete key: HTTP %d %s", rec.Code, rec.Body.String())
	}
}
