package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// ---------- LLM profile keyring (multi-key accounts) ----------
//
// One profile can hold several API keys (e.g. multiple NVIDIA NIM accounts
// behind the same endpoint). The legacy single llm_profiles.api_key keeps
// working exactly as before: these rows are an addition, and db.ProfileAPIKeys
// falls back to the legacy key when a profile has no keyring rows. Secrets are
// sealed at rest (db colLLMProfileKey) and never leave these handlers: every
// response carries the masked LLMProfileKeyDTO shape only.

// llmConfigEqual replaces the former `activeCfg == cfg` comparison in
// applyLLM: agent.Config now carries the APIKeys ring ([]string), so it is no
// longer comparable with == (this blocked the server package from compiling
// at all). DeepEqual keeps the same cache-sharing decision — a false result
// only builds a fresh provider instead of sharing the cached one. Transport
// agent: replace with a Config equality helper if you add one while wiring
// loadProfileConfig/loadLLMConfig to the keyring.
func llmConfigEqual(a, b agent.Config) bool { return reflect.DeepEqual(a, b) }

// scrubLLMSecret removes a secret from an error/message string before it is
// written to a response, so a provider or driver error that happens to echo
// the submitted key cannot leak it back to the browser.
func scrubLLMSecret(msg, secret string) string {
	if secret == "" {
		return msg
	}
	return strings.ReplaceAll(msg, secret, "…")
}

// scrubLLMError scrubs provider/test error text with the exact ring keys
// plus credential shapes (config.RedactSecrets) before it is returned to
// the browser or persisted anywhere.
func scrubLLMError(msg string, keys ...string) string {
	return config.RedactSecrets(msg, keys...)
}

// applyProfileKeyring resolves the profile's effective keyring onto cfg:
// DB keyring rows (enabled, rotation order) win as APIKeys with their ids
// and persisted cooldown/fail state attached, and rotation outcomes are
// persisted back through OnKeyFailure/OnKeySuccess. When the profile has
// keyring rows but none enabled, the ring is cleared fail-closed (no
// legacy resurrection). When it has no rows at all, the legacy scalar key
// ConfigFrom already set stands. Loader errors are fail-soft to that
// legacy value.
func (s *Server) applyProfileKeyring(cfg *agent.Config, p *db.LLMProfile) {
	if s == nil || s.m == nil || s.m.pg == nil || p == nil {
		return
	}
	pg := s.m.pg
	all, err := pg.ListProfileKeys(p.ID)
	if err != nil || len(all) == 0 {
		return
	}
	rows, err := pg.EffectiveProfileKeys(p.ID)
	if err != nil {
		return
	}
	if len(rows) == 0 {
		cfg.APIKeys = nil
		cfg.APIKey = ""
		return
	}
	keys := make([]string, 0, len(rows))
	ids := make([]int64, 0, len(rows))
	untils := make([]time.Time, 0, len(rows))
	fails := make([]int, 0, len(rows))
	for _, r := range rows {
		keys = append(keys, r.APIKey)
		ids = append(ids, r.ID)
		var until time.Time
		if r.CooldownUntil != nil {
			until = *r.CooldownUntil
		}
		untils = append(untils, until)
		fails = append(fails, r.FailCount)
	}
	cfg.APIKeys = keys
	cfg.APIKey = keys[0]
	cfg.KeyIDs = ids
	cfg.KeyCooldownUntil = untils
	cfg.KeyFailCounts = fails
	cfg.OnKeyFailure = func(id int64, until time.Time) { _ = pg.FailLLMKey(id, until) }
	cfg.OnKeySuccess = func(id int64) {
		_ = pg.ResetLLMKeyFailures(id)
		_ = pg.TouchLLMKey(id)
	}
}

// loadProfileForKeyring resolves the {id} path profile for a keyring handler,
// writing the error response itself. ok=false means the caller must return.
func (s *Server) loadProfileForKeyring(w http.ResponseWriter, pg *db.DB, profileID int64) (p *db.LLMProfile, ok bool) {
	p, err := pg.ProfileByID(profileID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return nil, false
	}
	if p == nil {
		writeErr(w, 404, "LLM profile not found")
		return nil, false
	}
	return p, true
}

// pgCreateProfileKey handles POST /api/llm/profiles/{id}/keys
// body {label?, api_key} -> 201 masked key object. A blank label defaults to
// "Key N" in the db layer.
func (s *Server) pgCreateProfileKey(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	profileID, ok := pathInt(r, "id")
	if !ok || profileID <= 0 {
		writeErr(w, 400, "invalid profile id")
		return
	}
	var body struct {
		Label  string `json:"label"`
		APIKey string `json:"api_key"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if _, ok := s.loadProfileForKeyring(w, pg, profileID); !ok {
		return
	}
	if strings.TrimSpace(body.APIKey) == "" {
		writeErr(w, 400, "api_key is required")
		return
	}
	k, err := pg.CreateProfileKey(profileID, body.Label, body.APIKey)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrLLMProfileKeyEmpty):
			writeErr(w, 400, "api_key is required")
		case errors.Is(err, db.ErrLLMProfileNotFound):
			writeErr(w, 404, "LLM profile not found")
		default:
			writeErr(w, 500, scrubLLMSecret(err.Error(), strings.TrimSpace(body.APIKey)))
		}
		return
	}
	s.invalidateProfileAgents()
	s.reapplyActiveProfile()
	writeJSON(w, http.StatusCreated, llmProfileKeyDTO(k))
}

// pgUpdateProfileKey handles PATCH /api/llm/profiles/{id}/keys/{keyId}
// body {label?, enabled?} -> 200 updated masked key object. A present but
// blank label is a 400 (labels are never empty once stored).
func (s *Server) pgUpdateProfileKey(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	profileID, ok := pathInt(r, "id")
	if !ok || profileID <= 0 {
		writeErr(w, 400, "invalid profile id")
		return
	}
	keyID, ok := pathInt(r, "keyId")
	if !ok || keyID <= 0 {
		writeErr(w, 400, "invalid key id")
		return
	}
	var body struct {
		Label   *string `json:"label"`
		Enabled *bool   `json:"enabled"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if body.Label != nil && strings.TrimSpace(*body.Label) == "" {
		writeErr(w, 400, "label must not be empty when provided")
		return
	}
	if _, ok := s.loadProfileForKeyring(w, pg, profileID); !ok {
		return
	}
	k, err := pg.UpdateProfileKey(profileID, keyID, body.Label, body.Enabled)
	if err != nil {
		if errors.Is(err, db.ErrLLMProfileKeyNotFound) {
			writeErr(w, 404, "LLM profile key not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	s.invalidateProfileAgents()
	s.reapplyActiveProfile()
	writeJSON(w, http.StatusOK, llmProfileKeyDTO(k))
}

// pgDeleteProfileKey handles DELETE /api/llm/profiles/{id}/keys/{keyId} -> 204.
func (s *Server) pgDeleteProfileKey(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	profileID, ok := pathInt(r, "id")
	if !ok || profileID <= 0 {
		writeErr(w, 400, "invalid profile id")
		return
	}
	keyID, ok := pathInt(r, "keyId")
	if !ok || keyID <= 0 {
		writeErr(w, 400, "invalid key id")
		return
	}
	if _, ok := s.loadProfileForKeyring(w, pg, profileID); !ok {
		return
	}
	if err := pg.DeleteProfileKey(profileID, keyID); err != nil {
		if errors.Is(err, db.ErrLLMProfileKeyNotFound) {
			writeErr(w, 404, "LLM profile key not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	s.invalidateProfileAgents()
	s.reapplyActiveProfile()
	w.WriteHeader(http.StatusNoContent)
}

// pgTestProfileKey handles POST /api/llm/profiles/{id}/keys/{keyId}/test ->
// {ok, error?, latency_ms?}. It runs the ordinary POST /api/llm/test logic
// (testLLM) as stored for this profile with this key as the form key, so the
// SSRF/private-endpoint guard, guarded transport and redirect policy are
// exactly the ones the profile test button uses; the key only ever goes to the
// profile's own stored endpoint. A success touches the key and clears its
// failure state; a failure records one failure with a 5-minute cooldown.
func (s *Server) pgTestProfileKey(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	profileID, ok := pathInt(r, "id")
	if !ok || profileID <= 0 {
		writeErr(w, 400, "invalid profile id")
		return
	}
	keyID, ok := pathInt(r, "keyId")
	if !ok || keyID <= 0 {
		writeErr(w, 400, "invalid key id")
		return
	}
	if _, ok := s.loadProfileForKeyring(w, pg, profileID); !ok {
		return
	}
	k, err := pg.ProfileKeyByID(profileID, keyID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if k == nil {
		writeErr(w, 404, "LLM profile key not found")
		return
	}
	secret := strings.TrimSpace(k.APIKey)
	if secret == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "this key is empty"})
		return
	}
	// Only profile_id + this key are sent: testLLM fills provider/model/
	// base_url/proxy/streaming from the stored profile, and the explicit form
	// key wins over the stored-key fallback, so the test runs the profile as
	// stored with exactly this one key.
	body, _ := json.Marshal(map[string]any{"profile_id": profileID, "api_key": secret})
	req := httptest.NewRequest(http.MethodPost, "/api/llm/test", bytes.NewReader(body)).WithContext(r.Context())
	rec := httptest.NewRecorder()
	s.testLLM(rec, req)

	var out struct {
		OK        bool   `json:"ok"`
		Error     string `json:"error"`
		LatencyMS *int64 `json:"latency_ms"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != http.StatusOK {
		msg := scrubLLMSecret(strings.TrimSpace(out.Error), secret)
		if msg == "" {
			msg = scrubLLMSecret(strings.TrimSpace(rec.Body.String()), secret)
		}
		if msg == "" {
			msg = "connection test failed"
		}
		writeErr(w, rec.Code, msg)
		return
	}
	if out.OK {
		_ = pg.TouchLLMKey(keyID)
		_ = pg.ResetLLMKeyFailures(keyID)
	} else {
		_ = pg.FailLLMKey(keyID, time.Now().Add(5*time.Minute))
	}
	resp := map[string]any{"ok": out.OK}
	if out.Error != "" {
		resp["error"] = scrubLLMSecret(out.Error, secret)
	}
	if out.LatencyMS != nil {
		resp["latency_ms"] = *out.LatencyMS
	}
	writeJSON(w, http.StatusOK, resp)
}
