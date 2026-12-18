package server

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

var (
	claudeModelList    = agent.ListClaudeModels
	claudeAPIModelList = agent.ListClaudeAPIModels
)

const claudeAPIModelsTimeout = 10 * time.Second

// claudeOAuthStoredToken returns a stored claude-oauth profile's token for a
// request on proxy. withheld: the token exists but was saved for another proxy.
func claudeOAuthStoredToken(stored *db.LLMProfile, proxy string) (token string, withheld bool) {
	if stored == nil || stored.Format != string(agent.FormatClaudeOAuth) || strings.TrimSpace(stored.APIKey) == "" {
		return "", false
	}
	if !sameLLMRoute(stored.Format, "", proxy, stored.Format, stored.BaseURL, stored.Proxy) {
		return "", true
	}
	return strings.TrimSpace(stored.APIKey), false
}

// listClaudeModels answers POST /api/llm/models for claude-oauth: the Models
// API list for the profile's token, else Claude Code's own list. No token, or
// a 401, is reported as agent.ClaudeTokenMessage.
func (s *Server) listClaudeModels(w http.ResponseWriter, r *http.Request, formToken, proxy string, stored *db.LLMProfile) {
	token := formToken
	if token == "" {
		var withheld bool
		if token, withheld = claudeOAuthStoredToken(stored, proxy); withheld {
			writeJSON(w, 200, map[string]any{"ok": false, "error": claudeTokenWithheld})
			return
		}
	}
	if token == "" {
		writeJSON(w, 200, map[string]any{"ok": false, "error": agent.ClaudeTokenMessage})
		return
	}
	var proxyURL *url.URL
	if proxy != "" {
		var err error
		if proxyURL, err = newModelURLGuard(s).validateURL(r.Context(), proxy, "proxy"); err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	models, err := s.claudeAPIModels(r.Context(), token, proxy, proxyURL)
	if agent.IsClaudeAuthError(err) {
		writeJSON(w, 200, map[string]any{"ok": false, "error": claudeModelsError(err)})
		return
	}
	if len(models) == 0 {
		if models, err = claudeModelList(r.Context(), token, proxy); err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": claudeModelsError(err)})
			return
		}
	}
	if len(models) == 0 {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "Claude Code returned no models for this token; enter a model ID by hand"})
		return
	}
	values := make([]string, 0, len(models))
	for _, m := range models {
		values = append(values, m.Value)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "models": values, "model_info": models})
}

// claudeAPIModels calls the Models API through the profile's proxy with the
// same guarded transport as the other model lists.
func (s *Server) claudeAPIModels(ctx context.Context, token, proxy string, proxyURL *url.URL) ([]agent.ClaudeModel, error) {
	ctx, cancel := context.WithTimeout(ctx, claudeAPIModelsTimeout)
	defer cancel()
	guard := newModelURLGuard(s)
	base := s.modelTransport(guard, proxyURL)
	defer base.CloseIdleConnections()
	client := &http.Client{
		Transport:     &guardedModelTransport{guard: guard, base: base, proxy: proxy, checkURL: true},
		CheckRedirect: sameOriginModelRedirects{guard: guard}.CheckRedirect,
		Timeout:       claudeAPIModelsTimeout,
	}
	models, err := claudeAPIModelList(ctx, client, token)
	if err != nil && !agent.IsClaudeAuthError(err) {
		slog.Warn("[llm] claude-oauth: Models API list unavailable, showing Claude Code's list instead", "err", err)
	}
	return models, err
}

const claudeTokenWithheld = "the saved CLAUDE_CODE_OAUTH_TOKEN is only sent over the proxy it was saved for: enter the token again to use a different proxy"

func claudeModelsError(err error) string {
	if agent.IsClaudeAuthError(err) {
		return agent.ClaudeTokenMessage
	}
	return "could not load the model list from Claude Code: " + err.Error()
}
