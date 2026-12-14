package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// chatGPTStatus is intentionally a small, credential-free API representation.
// The App Server retains the login id and OAuth credentials; neither crosses
// this boundary.
func (s *Server) chatGPTStatus(w http.ResponseWriter, r *http.Request) {
	if s.chatgpt == nil {
		writeJSON(w, http.StatusServiceUnavailable, agent.ChatGPTStatus{State: "disconnected", Error: agent.ErrChatGPTUnavailable.Error()})
		return
	}
	status, err := s.chatgpt.Status(r.Context())
	if err != nil && status.Error == "" {
		status.Error = safeChatGPTHTTPError(err)
	}
	code := http.StatusOK
	if errors.Is(err, agent.ErrChatGPTUnavailable) || errors.Is(err, agent.ErrChatGPTDisabled) {
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, status)
}

func (s *Server) chatGPTLogin(w http.ResponseWriter, r *http.Request) {
	if s.chatgpt == nil {
		writeErr(w, http.StatusServiceUnavailable, agent.ErrChatGPTUnavailable.Error())
		return
	}
	challenge, err := s.chatgpt.Login(r.Context())
	if err != nil {
		writeErr(w, chatGPTHTTPStatus(err), safeChatGPTHTTPError(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"verification_url": challenge.VerificationURL,
		"user_code":        challenge.UserCode,
	})
}

func (s *Server) chatGPTCancel(w http.ResponseWriter, r *http.Request) {
	if s.chatgpt == nil {
		writeErr(w, http.StatusServiceUnavailable, agent.ErrChatGPTUnavailable.Error())
		return
	}
	if err := s.chatgpt.Cancel(r.Context()); err != nil {
		writeErr(w, chatGPTHTTPStatus(err), safeChatGPTHTTPError(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) chatGPTLogout(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Confirm bool `json:"confirm"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !body.Confirm {
		writeErr(w, http.StatusBadRequest, "confirm is required to disconnect the shared ChatGPT account")
		return
	}
	if s.chatgpt == nil {
		writeErr(w, http.StatusServiceUnavailable, agent.ErrChatGPTUnavailable.Error())
		return
	}
	if err := s.chatgpt.Logout(r.Context()); err != nil {
		writeErr(w, chatGPTHTTPStatus(err), safeChatGPTHTTPError(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) chatGPTModels(w http.ResponseWriter, r *http.Request) {
	if s.chatgpt == nil || !s.chatgpt.Config().Enabled {
		writeErr(w, http.StatusServiceUnavailable, agent.ErrChatGPTDisabled.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	models, err := s.chatgpt.Models(ctx)
	if err != nil {
		writeErr(w, chatGPTHTTPStatus(err), safeChatGPTHTTPError(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, models)
}

func (s *Server) chatGPTTest(w http.ResponseWriter, r *http.Request) {
	if s.chatgpt == nil || !s.chatgpt.Config().Enabled {
		writeErr(w, http.StatusServiceUnavailable, agent.ErrChatGPTDisabled.Error())
		return
	}
	var body struct {
		ProfileID *int64 `json:"profile_id"`
		Model     string `json:"model"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	model := strings.TrimSpace(body.Model)
	if body.ProfileID != nil {
		pg := s.pg(w)
		if pg == nil {
			return
		}
		profile, err := pg.ProfileByID(*body.ProfileID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if profile == nil {
			writeErr(w, http.StatusNotFound, "LLM profile not found")
			return
		}
		if profile.Format != string(agent.FormatChatGPT) {
			writeErr(w, http.StatusBadRequest, "profile is not a ChatGPT OAuth profile")
			return
		}
		if model == "" {
			model = profile.Model
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	models, err := s.chatgpt.Models(ctx)
	if err != nil {
		writeErr(w, chatGPTHTTPStatus(err), safeChatGPTHTTPError(err))
		return
	}
	if model == "" {
		model = models.Default
	}
	if !slices.Contains(models.Models, model) {
		writeErr(w, http.StatusBadRequest, "Select a model available to the connected ChatGPT account")
		return
	}
	result, err := s.chatgpt.Complete(ctx, model, "", "Reply with the single word OK.", nil, nil)
	if err != nil {
		writeErr(w, chatGPTHTTPStatus(err), safeChatGPTHTTPError(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "model": model, "reply": result.Text})
}

func chatGPTHTTPStatus(err error) int {
	switch {
	case errors.Is(err, agent.ErrChatGPTUnauthenticated):
		return http.StatusUnauthorized
	case errors.Is(err, agent.ErrChatGPTUsageLimit):
		return http.StatusTooManyRequests
	case errors.Is(err, agent.ErrChatGPTDisabled), errors.Is(err, agent.ErrChatGPTUnavailable):
		return http.StatusServiceUnavailable
	case errors.Is(err, context.Canceled):
		return http.StatusRequestTimeout
	default:
		return http.StatusBadGateway
	}
}

func safeChatGPTHTTPError(err error) string {
	return agent.SafeChatGPTError(err)
}
