// LLM config HTTP handlers (get/set/test)
// Extracted verbatim from server.go during the onda 6 H5 god-file split.
// Byte-exact move; see ARCHITECTURE.md section 2 for the register.

package server

import (
	"log"
	"os"
	"strings"

	"encoding/json"
	"github.com/Autumn-27/artex/agent"
	"net/http"
)

// setLLM configures the LLM at runtime. A blank api_key keeps the existing key.
func (s *Server) setLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider        string  `json:"provider"`
		Model           string  `json:"model"`
		BaseURL         string  `json:"base_url"`
		Proxy           string  `json:"proxy"`
		APIKey          string  `json:"api_key"`
		RatePerSecond   float64 `json:"rate_per_second"`
		RatePerMinute   float64 `json:"rate_per_minute"`
		ContextWindowK  int     `json:"context_window_k"`
		ThinkingType    string  `json:"thinking_type"`
		ReasoningEffort string  `json:"reasoning_effort"`
		CustomHeaders   string  `json:"custom_headers"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if isMaskedSecret(req.Proxy) { // getLLM returns the proxy masked: keep the current one
		s.cfgMu.Lock()
		req.Proxy = s.llmCfg.Proxy
		s.cfgMu.Unlock()
	}
	cfg := agent.ConfigFrom(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = req.RatePerSecond, req.RatePerMinute
	cfg.ThinkingType = req.ThinkingType
	cfg.ReasoningEffort = req.ReasoningEffort
	cfg.CustomHeaders = req.CustomHeaders
	if k := req.ContextWindowK; k > 0 { // 0 = keep default (200K); cap at 1M
		if k > 1000 {
			k = 1000
		}
		cfg.ContextWindowK = k
	}
	// A rotated token at the same gateway still uses that gateway's saved
	// headers. Neither secret follows a changed endpoint or egress proxy.
	s.cfgMu.Lock()
	if sameLLMRoute(req.Provider, req.BaseURL, cfg.Proxy, s.llmCfg.Provider(), s.llmCfg.BaseURL, s.llmCfg.Proxy) {
		if cfg.APIKey == "" && cfg.NeedsAPIKey() {
			cfg.APIKey = s.llmCfg.APIKey
		}
		if cfg.CustomHeaders == "" && cfg.Format == agent.FormatBedrockGateway {
			cfg.CustomHeaders = s.llmCfg.CustomHeaders
		}
	}
	s.cfgMu.Unlock()
	// Keyless formats (Ollama) need no key; the others keep/require one.
	if cfg.APIKey == "" && cfg.NeedsAPIKey() {
		writeErr(w, 400, "api_key required")
		return
	}
	// Same endpoint and proxy guard as a saved profile (checkModelRoute).
	if err := s.checkModelRoute(r.Context(), cfg); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Valida o que VAI ser salvo, incluindo as override de afinidade que esta
	// request legacy não sabe expressar: o perfil as carrega e o runtime tem que
	// rodar exatamente com o que foi persistido (era o que o prepareLegacyLLMProfile
	// do base fazia dentro do setLLM; aqui o save já delega para ele).
	profile, perr := s.prepareLegacyLLMProfile(cfg)
	if perr != nil {
		writeErr(w, 500, "load provider settings failed: "+perr.Error())
		return
	}
	cfg.Options, cfg.SessionHeaderKey = profile.Options, profile.SessionHeaderKey
	// Validate provider construction before persisting it as the active profile.
	if _, err := cfg.NewProvider(); err != nil {
		writeErr(w, 400, "provider init failed: "+err.Error())
		return
	}
	if err := s.saveLLMConfig(cfg); err != nil {
		writeErr(w, 500, "persist provider failed: "+err.Error())
		return
	}
	s.invalidateProfileAgents()
	// O runtime é construído a partir da configuração COMPLETA que foi persistida —
	// o body desta rota legacy não carrega max_tokens/max_tokens_field nem as
	// override de afinidade, então aplicar o cfg derivado do request deixava o
	// runtime divergindo do perfil salvo (o base faz exatamente este reload).
	liveCfg, ok := s.loadLLMConfig()
	if !ok {
		writeErr(w, 500, "saved provider is unavailable")
		return
	}
	if err := s.applyLLM(liveCfg); err != nil {
		writeErr(w, 400, "provider init failed: "+err.Error())
		return
	}
	log.Printf("[engine] LLM configured via UI: %s / %s", liveCfg.Provider(), liveCfg.Model)
	s.getLLM(w, r)
}

// loadLLMConfig reads the active LLM profile from PG (llm_profiles).
func (s *Server) loadLLMConfig() (agent.Config, bool) {
	p, err := s.m.pg.ActiveProfile()
	if err != nil || p == nil {
		return agent.Config{}, false
	}
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = p.RatePerSecond, p.RatePerMinute
	cfg.ContextWindowK = p.ContextWindowK
	cfg.ThinkingType = p.ThinkingType
	cfg.ReasoningEffort = p.ReasoningEffort
	cfg.Stream = p.Streaming
	cfg.MaxTokens, cfg.MaxTokensField = p.MaxTokens, p.MaxTokensField
	cfg.SessionHeaderKey = p.SessionHeaderKey
	cfg.UserAgent = p.UserAgent
	cfg.RefusalFallbackModel = refusalFallbackModel()
	cfg.CustomHeaders = p.CustomHeaders
	// Affinity/cache policy do perfil (llm_affinity.go): sem esta linha o runtime
	// roda com Options zero enquanto o banco guarda o valor salvo — os testes de
	// afinidade comparavam exatamente isso.
	cfg.Options = p.Options
	s.applyProfileRetry(&cfg, p)
	// Ollama profiles run keyless (local server); the other formats need a key.
	if cfg.APIKey == "" && cfg.NeedsAPIKey() {
		return cfg, false
	}
	s.cfgMu.Lock()
	s.llmProf = p.Name
	s.cfgMu.Unlock()
	return cfg, true
}

// saveLLMConfig persists the LLM config as the active "default" profile in PG.
// The profile assembly lives in prepareLegacyLLMProfile (server.go): the merge
// brought both copies and this one predates the affinity columns, so it delegates
// instead of drifting again on the next column.
func (s *Server) saveLLMConfig(cfg agent.Config) error {
	p, err := s.prepareLegacyLLMProfile(cfg)
	if err != nil {
		return err
	}
	newID, err := s.m.pg.SaveProfile(p)
	if err != nil {
		return err
	}
	return s.m.pg.SetActiveProfile(newID)
}

// refusalFallbackModel returns ARTEX_REFUSAL_FALLBACK_MODEL ("" = feature off):
// once a model refuses a pentest turn (Anthropic cyber classifier), the provider
// transparently continues with this model instead of losing every further turn.
func refusalFallbackModel() string {
	return strings.TrimSpace(os.Getenv("ARTEX_REFUSAL_FALLBACK_MODEL"))
}

// loadProfileConfig builds an agent.Config from a specific profile id (with its key).
// ok=false when the profile is missing or unusable (no api key for the key-requiring
// formats).
func (s *Server) loadProfileConfig(id int64) (agent.Config, bool) {
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return agent.Config{}, false
	}
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = p.RatePerSecond, p.RatePerMinute
	cfg.ContextWindowK = p.ContextWindowK
	cfg.ThinkingType = p.ThinkingType
	cfg.ReasoningEffort = p.ReasoningEffort
	cfg.Stream = p.Streaming
	cfg.MaxTokens, cfg.MaxTokensField = p.MaxTokens, p.MaxTokensField
	cfg.ExtraBody = p.ExtraBody
	cfg.SessionHeaderKey = p.SessionHeaderKey
	cfg.UserAgent = p.UserAgent
	cfg.RefusalFallbackModel = refusalFallbackModel()
	cfg.CustomHeaders = p.CustomHeaders
	// Afinidade/política de cache do perfil (ver loadLLMConfig): o dedup do merge
	// tinha ficado com a cópia sem esta linha.
	cfg.Options = p.Options
	s.applyProfileRetry(&cfg, p)
	if cfg.APIKey == "" && cfg.NeedsAPIKey() {
		return cfg, false
	}
	return cfg, true
}

// invalidateProfileAgents drops the per-profile ChatAgent + provider caches so a profile
// save/activate/delete — or an agent's binding change — rebuilds pinned tasks' agents
// (and re-resolves each agent's bound model) on their next round.
func (s *Server) invalidateProfileAgents() {
	s.profMu.Lock()
	s.profChatAgents = map[int64]*agent.ChatAgent{}
	s.profMu.Unlock()
	s.provCache.invalidate()
	s.provCacheMu.Lock()
	s.provCacheGen++
	s.provByProfile = map[int64]*provEntry{}
	s.provCacheMu.Unlock()
	s.invalidateTaskAgents()
	// A profile rebuild (save/activate/delete, or an agent re-binding) may change the
	// credentials behind an exhausted binding — fresh credentials mean fresh quota — so
	// clear every quota exclusion recorded while a task ran.
	s.bindExcludedMu.Lock()
	s.bindExcluded = map[bindExclusionKey]map[int64]bool{}
	s.bindExcludedMu.Unlock()
}

// effectiveProfileForAgent resolves the LLM profile id an agent should run on, by
// precedence: agent binding (agents.llm_profile_id) → pin (task/conversation) → nil
// (caller falls back to the global active profile). A binding to a deleted profile
// can't happen (FK ON DELETE SET NULL); an otherwise-invalid one is dropped downstream
// by loadProfileConfig, letting the caller fall back.
func (s *Server) effectiveProfileForAgent(agentKey string, pinID *int64) *int64 {
	if s.m.pg != nil && agentKey != "" {
		if a, _ := s.m.pg.GetAgentByKey(agentKey); a != nil && a.LLMProfileID != nil {
			return a.LLMProfileID
		}
	}
	return pinID
}
