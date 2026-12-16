// Settings GET/PUT handlers + payload assembly
// Extracted verbatim from server.go during the onda 6 H5 god-file split.
// Byte-exact move; see ARCHITECTURE.md section 2 for the register.

package server

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// getSettings returns the runtime app settings the UI toggles. The Brave API key
// is returned as a boolean presence flag (brave_key_set), never the value itself,
// so the UI can show "configured" without echoing the secret back.
func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.settingsPayload())
}

func (s *Server) settingsPayload() map[string]any {
	on, backend, braveKey, tavilyKey, keenableKey, proxy := s.m.WebSearch()
	// A view única do proxy global: o endereço mascarado E a entrada do pool que o
	// deixou ativo ({id,label}, null quando o operador setou na mão). O merge tinha
	// ficado com a cópia anterior à pool de proxy, e o teste do activate exige a
	// entrada nomeada no /api/settings.
	globalProxy, poolEntry := s.globalProxyView()
	pyStored, _, _ := s.m.pg.GetSetting(settingPythonInterp)
	proxyCheckURL, _, _ := s.m.pg.GetSetting(settingProxyCheckURL)
	concOn, concLimit := s.m.ConcurrencyLimit()
	if concLimit == 0 {
		concLimit = defaultConcurrencyLimit // when off, still echo a sane default to the UI
	}
	limits := notifyLimits(s.m.pg)
	return map[string]any{
		"traffic_capture":          s.m.TrafficEnabled(),
		"traffic_retention_days":   trafficRetentionDays(s.m.pg),
		"agent_traffic_binding":    s.m.pg.GetBool(settingAgentTrafficBinding, false),
		"triage_profile_id":        s.triageProfileID(),
		"triage_min_confidence":    s.triageMinConfidence(),
		"llm_record":               s.m.LLMRecordEnabled(),
		"web_search_enabled":       on,
		"web_search_backend":       backend,
		"brave_key_set":            strings.TrimSpace(braveKey) != "",
		"tavily_key_set":           strings.TrimSpace(tavilyKey) != "",
		"keenable_key_set":         strings.TrimSpace(keenableKey) != "",
		"web_search_proxy":         maskedSecret(proxy), // proxies may carry user:pass: masked when set, "" = direct
		"web_search_proxy_set":     proxy != "",
		"global_proxy":             maskedSecret(globalProxy), // global egress proxy, masked when set, "" = direct
		"global_proxy_set":         globalProxy != "",
		"global_proxy_pool_entry":  poolEntry,                   // {id,label} da entrada ativa do pool; null quando setado na mão
		"proxy_check_url":          maskedSecret(proxyCheckURL), // echo URL for the pool health check, masked when set (a path or query can hold a token), "" = reachability only
		"proxy_check_url_set":      proxyCheckURL != "",
		"python_interpreter":       strings.TrimSpace(pyStored), // user/auto-set value (empty = use runtime detection)
		"workers":                  s.m.Workers(),               // number of concurrent worker agents (default 3); applies to tasks started afterwards
		"task_concurrency_enabled": concOn,                      // task concurrency cap switch (default off)
		"task_concurrency_limit":   concLimit,                   // max simultaneously running tasks (default 5 when enabled)
		// LLM failover pool. Default off; when on, agents on the global active profile automatically
		// switch to the next profile when the current one is unavailable. bind_fallback only matters when the pool is on (default off).
		"llm_pool_enabled":       s.m.LLMPoolEnabled(),
		"llm_pool_bind_fallback": s.m.LLMPoolBindFallback(),
		// operation-constraint injection scope (default both on): splices this task's allow/deny constraints into the matching agents' system prompts.
		"constraints_inject_planner": s.constraintInjectPlanner(),
		"constraints_inject_worker":  s.constraintInjectWorker(),
		// Experimental: noa model-driven context compaction (default off). When on, noa takes over context
		// compaction for the platform's four agent kinds, replacing built-in compaction; read once per run, applies to runs started afterwards.
		"noa_compaction": s.m.NoaCompactionEnabled(),
		"goal_oracle":    s.m.GoalOracleEnabled(),
		// Vulnerability IM push global settings. Channels are standalone resources managed via /api/notify/*;
		// only the three items that "apply to all channels" live here.
		"notify_enabled":             s.m.pg.GetBool(settingNotifyEnabled, true),
		"notify_public_base_url":     notifyPublicBaseURL(s.m.pg),
		"notify_digest_interval_min": notifyDigestIntervalMin(s.m.pg),
		// Render limits of IM messages; 0 = no truncation.
		"notify_summary_max_runes": limits.SummaryRunes,
		"notify_assets_max_shown":  limits.AssetsShown,
		// Effective target noise profile (off by default): the stored setting, else ARTEX_NOISE_PROFILE.
		"noise_profile": egress.CurrentProfile().Name,
	}
}

// notifyPublicBaseURL reads the external address used in push backlinks.
func notifyPublicBaseURL(pg *db.DB) string {
	v, _, _ := pg.GetSetting(settingNotifyPublicBaseURL)
	return v
}

// notifyDigestIntervalMin reads the digest interval (minutes), falling back to the default when invalid or unset.
// Echo the default instead of an empty string so the UI can fill the effective value into the input.
func notifyDigestIntervalMin(pg *db.DB) int {
	v, ok, _ := pg.GetSetting(settingNotifyDigestMinutes)
	if !ok {
		return notifyDefaultDigestMinutes
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return notifyDefaultDigestMinutes
	}
	return n
}

// pgDetectPython re-runs interpreter detection, stores + returns it.
func (s *Server) pgDetectPython(w http.ResponseWriter, r *http.Request) {
	p := detectPython()
	if p == "" {
		writeErr(w, 404, "no python detected (neither python3 nor python is on PATH)")
		return
	}
	if err := s.m.pg.SetSetting(settingPythonInterp, p); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"python_interpreter": p})
}

// putSettings applies a settings change. Toggling traffic_capture rebuilds the
// agents (applyLLM) so the new proxy/traffic-tools/prompt state takes hold — when
// off, agents get no proxy config, no traffic tools, and no proxy prompt content.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TrafficCapture      *bool `json:"traffic_capture"`
		AgentTrafficBinding *bool `json:"agent_traffic_binding"`
		// Traffic retention window in days; 0 keeps recorded traffic forever.
		TrafficRetentionDays *int  `json:"traffic_retention_days"`
		LLMRecord            *bool `json:"llm_record"` // LLM recording switch (default off); takes effect immediately, no agent rebuild needed
		// Web search. WebSearchEnabled/Backend toggle the tool + backend; BraveKey/TavilyKey/KeenableKey
		// are optional — omit (null) to leave a stored key untouched, send "" to clear. The Keenable
		// key is optional even when its backend is selected: empty uses the keyless public endpoint.
		WebSearchEnabled *bool   `json:"web_search_enabled"`
		WebSearchBackend *string `json:"web_search_backend"`
		BraveKey         *string `json:"brave_search_api_key"`
		TavilyKey        *string `json:"tavily_search_api_key"`
		KeenableKey      *string `json:"keenable_search_api_key"`
		WebSearchProxy   *string `json:"web_search_proxy"`   // dedicated egress proxy (http/https/socks5); null = keep, "" = clear
		GlobalProxy      *string `json:"global_proxy"`       // global egress proxy (http/https/socks5); null = keep, "" = clear (direct)
		ProxyCheckURL    *string `json:"proxy_check_url"`    // echo URL for the pool health check (http/https); null or masked = keep, "" = clear
		PythonInterp     *string `json:"python_interpreter"` // python interpreter path for the custom script tool
		Workers          *int    `json:"workers"`            // number of concurrent worker agents (>0); applies to tasks started afterwards
		// task concurrency cap: max simultaneously "running" tasks. Off = unlimited; on, new tasks beyond the cap queue and start automatically as slots free up.
		ConcurrencyEnabled *bool `json:"task_concurrency_enabled"`
		ConcurrencyLimit   *int  `json:"task_concurrency_limit"`
		// LLM failover pool switch + the "fall back to the pool chain even when a bound profile fails" switch. Both need the
		// provider chain rebuilt to take effect, via the changed → applyLLM path below.
		LLMPoolEnabled      *bool `json:"llm_pool_enabled"`
		LLMPoolBindFallback *bool `json:"llm_pool_bind_fallback"`
		// operation-constraint injection scope switches (default both on); take effect immediately (planner/worker read them every round), no agent rebuild needed.
		ConstraintsInjectPlanner *bool `json:"constraints_inject_planner"`
		ConstraintsInjectWorker  *bool `json:"constraints_inject_worker"`
		// Triage profile: an llm_profiles row serving the decision-model (/v1/systemone)
		// contract, used for closed-list judgements (report_finding dedup). 0/null-safe:
		// omit = keep, 0 = off. Read per agent run, so it applies to runs started afterwards.
		TriageProfileID *int64 `json:"triage_profile_id"`
		// Suppression threshold for a duplicate answer (0..1). Lower catches more real
		// duplicates and risks suppressing a distinct one; the caller is told to
		// re-register in that case, which is what makes the low end affordable.
		TriageMinConfidence *float64 `json:"triage_min_confidence"`
		// Experimental: noa context compaction switch (default off); read per run, applies to runs started afterwards, no agent rebuild needed.
		NoaCompaction *bool `json:"noa_compaction"`
		// Onda 3.1: goal-met Reason-pass oracle confirmation before done (default ON); read per verdict, no rebuild.
		GoalOracle *bool `json:"goal_oracle"`
		notifySettingsPatch
		// Target noise profile: off|quiet|balanced|aggressive; null = unchanged. Applies to the next request, no agent rebuild.
		NoiseProfile *string `json:"noise_profile"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// The echo URL is masked in GET: echoing the placeholder keeps it. It is
	// validated before any field is written, so a bad value changes nothing.
	req.ProxyCheckURL = keepIfMasked(req.ProxyCheckURL)
	var proxyCheckURL string
	if req.ProxyCheckURL != nil {
		u, err := validateProxyCheckURL(*req.ProxyCheckURL)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if u != nil {
			proxyCheckURL = u.String()
		}
	}
	notifications, err := req.notifySettingsPatch.values()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// Validated before any other field is written, so a bad value changes nothing.
	var noise egress.Profile
	if req.NoiseProfile != nil {
		var ok bool
		if noise, ok = egress.ProfileByName(*req.NoiseProfile); !ok {
			writeErr(w, 400, "noise_profile must be off, quiet, balanced or aggressive")
			return
		}
		if err := s.m.pg.SetSetting(settingNoiseProfile, noise.Name); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		egress.SetProfile(noise)
	}
	// Triage settings are checked before either is stored. A profile id that does
	// not exist resolves to "off" at run time, which reads as a broken dedup rather
	// than as a rejected setting; a threshold outside 0..1 is silently ignored by
	// the agent. Reject both here instead of storing them.
	if req.TriageProfileID != nil {
		if *req.TriageProfileID < 0 {
			writeErr(w, 400, "triage_profile_id must be >= 0 (0 turns the duplicate check off)")
			return
		}
		if *req.TriageProfileID > 0 {
			if p, err := s.m.pg.ProfileByID(*req.TriageProfileID); err != nil || p == nil {
				writeErr(w, 400, fmt.Sprintf("triage_profile_id %d does not match any LLM profile", *req.TriageProfileID))
				return
			}
		}
	}
	if req.TriageMinConfidence != nil && (*req.TriageMinConfidence < 0 || *req.TriageMinConfidence > 1) {
		writeErr(w, 400, "triage_min_confidence must be between 0 and 1")
		return
	}
	// A masked placeholder echoed back keeps the stored secret, like null.
	req.BraveKey, req.TavilyKey, req.KeenableKey = keepIfMasked(req.BraveKey), keepIfMasked(req.TavilyKey), keepIfMasked(req.KeenableKey)
	req.WebSearchProxy, req.GlobalProxy = keepIfMasked(req.WebSearchProxy), keepIfMasked(req.GlobalProxy)
	if req.TrafficRetentionDays != nil {
		if *req.TrafficRetentionDays < 0 || *req.TrafficRetentionDays > maxTrafficRetentionDays {
			writeErr(w, 400, fmt.Sprintf("traffic_retention_days must be between 0 and %d", maxTrafficRetentionDays))
			return
		}
		if err := s.m.pg.SetSetting(settingTrafficRetentionDays, strconv.Itoa(*req.TrafficRetentionDays)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ConstraintsInjectPlanner != nil {
		if err := s.m.pg.SetBool(settingConstraintsInjectPlanner, *req.ConstraintsInjectPlanner); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ConstraintsInjectWorker != nil {
		if err := s.m.pg.SetBool(settingConstraintsInjectWorker, *req.ConstraintsInjectWorker); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.TriageMinConfidence != nil {
		if err := s.m.pg.SetSetting(settingTriageMinConfidence, strconv.FormatFloat(*req.TriageMinConfidence, 'f', 3, 64)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		s.applyTriageThreshold()
	}
	if req.TriageProfileID != nil {
		if err := s.m.pg.SetSetting(settingTriageProfile, strconv.FormatInt(*req.TriageProfileID, 10)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NoaCompaction != nil {
		// The resolver is read per run; toggling takes effect immediately for runs started afterwards, no applyLLM rebuild needed.
		if err := s.m.SetNoaCompaction(*req.NoaCompaction); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.GoalOracle != nil {
		// Read per completion verdict: toggling applies to the next done-candidate round, no rebuild.
		if err := s.m.SetGoalOracle(*req.GoalOracle); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.Workers != nil {
		if err := s.m.SetWorkers(*req.Workers); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.ConcurrencyEnabled != nil || req.ConcurrencyLimit != nil {
		// Partial PUT: fields not supplied fall back to current values, so changing one doesn't reset the other.
		curOn, curLimit := s.m.ConcurrencyLimit()
		if curLimit == 0 {
			curLimit = defaultConcurrencyLimit
		}
		on, limit := curOn, curLimit
		if req.ConcurrencyEnabled != nil {
			on = *req.ConcurrencyEnabled
		}
		if req.ConcurrencyLimit != nil {
			limit = *req.ConcurrencyLimit
		}
		if err := s.m.SetConcurrency(on, limit); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		// Reconcile immediately: turning off releases all queued tasks, raising the cap backfills starts — no need to wait for the next tick.
		go s.reconcileConcurrency()
	}
	if req.PythonInterp != nil {
		if err := s.m.pg.SetSetting(settingPythonInterp, strings.TrimSpace(*req.PythonInterp)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.LLMRecord != nil {
		// The recorder reads this flag on every call; toggling takes effect immediately, no applyLLM rebuild needed.
		if err := s.m.SetLLMRecordEnabled(*req.LLMRecord); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	changed := false
	if req.LLMPoolEnabled != nil {
		if err := s.m.SetLLMPoolEnabled(*req.LLMPoolEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true // the provider chain itself changes shape → rebuild
	}
	if req.LLMPoolBindFallback != nil {
		if err := s.m.SetLLMPoolBindFallback(*req.LLMPoolBindFallback); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if req.LLMPoolEnabled != nil || req.LLMPoolBindFallback != nil {
		// Pinned tasks' planner/worker and per-profile chat agents hold providers
		// built under the OLD switch state — drop them so they pick up the new one.
		s.invalidateProfileAgents()
	}
	if req.AgentTrafficBinding != nil {
		if err := s.m.pg.SetBool(settingAgentTrafficBinding, *req.AgentTrafficBinding); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.TrafficCapture != nil {
		if err := s.m.SetTrafficEnabled(*req.TrafficCapture); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if req.ProxyCheckURL != nil {
		// Read per check, so no rebuild: it only changes what the next check
		// fetches. The store error is logged, not returned: it is about a
		// secret setting.
		if err := s.m.pg.SetSetting(settingProxyCheckURL, proxyCheckURL); err != nil {
			log.Printf("[settings] proxy check URL not saved: %v", err)
			writeErr(w, 500, "the proxy check URL could not be saved")
			return
		}
	}
	if req.GlobalProxy != nil {
		// Validation failure (bad scheme/host) is a client error; a failure to
		// save or apply a valid value is not.
		if v := strings.TrimSpace(*req.GlobalProxy); v != "" {
			if _, err := traffic.ValidateProxyURL(v); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
		if err := s.m.SetGlobalProxy(*req.GlobalProxy); err != nil {
			log.Printf("[settings] global proxy not saved or applied: %v", err)
			writeErr(w, 500, "the global proxy could not be saved or applied")
			return
		}
		changed = true // capture-off egress is baked into agents at build time → rebuild
	}
	if req.WebSearchEnabled != nil || req.WebSearchBackend != nil || req.BraveKey != nil || req.TavilyKey != nil || req.KeenableKey != nil || req.WebSearchProxy != nil {
		// Fill unspecified fields from current state so a partial PUT doesn't reset them.
		on, backend, _, _, _, _ := s.m.WebSearch()
		if req.WebSearchEnabled != nil {
			on = *req.WebSearchEnabled
		}
		if req.WebSearchBackend != nil {
			backend = *req.WebSearchBackend
		}
		if err := s.m.SetWebSearch(on, backend, req.BraveKey, req.TavilyKey, req.KeenableKey, req.WebSearchProxy); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if changed {
		// rebuild agents so the new proxy/tools/prompt/web-search take hold (only if LLM configured).
		s.cfgMu.Lock()
		cfg, on := s.llmCfg, s.llmOn
		s.cfgMu.Unlock()
		if on {
			if err := s.applyLLM(cfg); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
		}
	}
	if err := s.m.pg.SetSettingsAtomic(r.Context(), notifications); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, 200, s.settingsPayload())
}

// testWebSearch probes the form settings. Saved credentials are only used
// on the configured route.
func (s *Server) testWebSearch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Backend     string  `json:"web_search_backend"`
		Proxy       *string `json:"web_search_proxy"`
		BraveKey    string  `json:"brave_search_api_key"`
		TavilyKey   string  `json:"tavily_search_api_key"`
		KeenableKey string  `json:"keenable_search_api_key"`
	}
	// An omitted proxy uses the saved route. An explicit empty proxy means direct.
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeErr(w, 400, "invalid search test request")
		return
	}
	_, storedBackend, braveKey, tavilyKey, keenableKey, storedProxy := s.m.WebSearch()
	backend := strings.ToLower(strings.TrimSpace(req.Backend))
	if backend == "" {
		backend = storedBackend
	}
	proxy := strings.TrimSpace(storedProxy)
	if req.Proxy != nil && !isMaskedSecret(*req.Proxy) {
		proxy = strings.TrimSpace(*req.Proxy)
	}
	fail := func(msg string) { writeJSON(w, 200, map[string]any{"ok": false, "error": msg, "backend": backend}) }
	cfg := actool.WebSearchConfig{Backend: backend, KeenableTitle: agent.KeenableSearchTitle}
	wall := 30 * time.Second
	probeQuery := "test"
	// Only select the active backend's key. A saved key is bound to the
	// backend and proxy it was configured for, even when the key is optional.
	sameRoute := backend == storedBackend && proxy == strings.TrimSpace(storedProxy)
	var supplied, stored string
	var key *string
	// These are the fixed origins used by the search providers.
	endpoint := &url.URL{Scheme: "https"}
	switch backend {
	case "brave-free":
		endpoint.Host = "api.search.brave.com"
		supplied, stored, key = req.BraveKey, braveKey, &cfg.BraveAPIKey
	case "tavily":
		endpoint.Host = "api.tavily.com"
		supplied, stored, key = req.TavilyKey, tavilyKey, &cfg.TavilyAPIKey
	case "keenable":
		endpoint.Host = "api.keenable.ai"
		supplied, stored, key = req.KeenableKey, keenableKey, &cfg.KeenableAPIKey
	case deepSeekWebSearchBackend:
		if !sameRoute {
			fail("the saved profile requires its configured search route")
			return
		}
		profile, err := s.m.pg.ActiveProfile()
		if err != nil || profile == nil || proxy != strings.TrimSpace(profile.Proxy) {
			fail("an active profile with the same proxy is required")
			return
		}
		// The probe cannot enforce a redirect policy. Only use the official
		// messages endpoint, never a custom profile host or redirect path.
		u, err := url.Parse(strings.TrimSpace(profile.BaseURL))
		if err != nil || profile.Format != "anthropic" || u.Scheme != "https" ||
			!strings.EqualFold(u.Hostname(), "api.deepseek.com") || (u.Port() != "" && u.Port() != "443") ||
			u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			fail("the active profile must use the official messages endpoint")
			return
		}
		switch strings.TrimRight(u.EscapedPath(), "/") {
		case "/anthropic", "/anthropic/v1", "/anthropic/v1/messages":
			cfg.DeepSeekBaseURL = "https://api.deepseek.com/anthropic"
		default:
			fail("the active profile must use the official messages endpoint")
			return
		}
		cfg.DeepSeekAPIKey, cfg.DeepSeekModel = profile.APIKey, profile.Model
		wall = 120 * time.Second
		probeQuery = "DeepSeek company official website"
	case "ddgs":
		endpoint.Host = "html.duckduckgo.com"
	default:
		writeJSON(w, 200, map[string]any{"ok": false, "error": "unknown search backend"})
		return
	}
	if key != nil {
		*key = strings.TrimSpace(supplied)
		if *key == "" || isMaskedSecret(*key) {
			if !sameRoute && strings.TrimSpace(stored) != "" {
				fail("enter the API key to test a different backend or proxy")
				return
			}
			*key = stored
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), wall)
	defer cancel()
	guard := newModelURLGuard(s)
	if proxy != "" {
		u, err := guard.validateModelURL(ctx, proxy, "proxy", true)
		if err != nil {
			fail("search proxy is invalid or not allowed")
			return
		}
		// The probe cannot set a separate TLS server name. An HTTPS proxy
		// must present a certificate valid for the pinned IP address.
		cfg.Proxy = u.String()
	}
	if backend == deepSeekWebSearchBackend {
		var err error
		endpoint, err = guard.validateURL(ctx, cfg.DeepSeekBaseURL, "endpoint")
		if err != nil {
			fail("search endpoint is invalid or not allowed")
			return
		}
	}
	// Without a configured proxy, the probe uses http.DefaultTransport.
	// Refuse any implicit change of route before releasing credentials.
	if cfg.Proxy == "" {
		if via, err := http.ProxyFromEnvironment(&http.Request{URL: endpoint}); err != nil || via != nil {
			fail("an environment proxy would override direct search. Configure the search proxy explicitly")
			return
		}
	}
	results, err := actool.WebSearchProbe(ctx, cfg, probeQuery, 3)
	if err != nil {
		var hostnameError x509.HostnameError
		if strings.HasPrefix(cfg.Proxy, "https://") && errors.As(err, &hostnameError) {
			fail("TLS name verification failed. HTTPS proxy certificates must cover the validated IP address")
			return
		}
		fail("search test failed. Check the backend, API key and proxy")
		return
	}
	if len(results) == 0 {
		fail("search returned 0 results (possibly rate-limited or the proxy is unreachable)")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(results), "backend": backend})
}
