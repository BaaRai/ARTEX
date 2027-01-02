package server

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// ChatGPT subscription login endpoints. ARTEX shares the Codex CLI/ChatGPT
// desktop login file (auth.json); these endpoints report whether that login is
// usable and drive the same device-code OAuth flow when the operator wants to
// sign in from the panel (including inside a container).

type chatGPTLoginState struct {
	login    *agent.ChatGPTDeviceLogin
	nextPoll time.Time
	done     bool
	result   *agent.ChatGPTLoginResult
	errMsg   string
}

func (s *Server) chatGPTAuthHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// chatGPTAuthStatus returns the shared login status (email/plan/expiry only,
// never tokens).
func (s *Server) chatGPTAuthStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, agent.ChatGPTAuthStatusNow())
}

// chatGPTLoginStart begins a device-code sign-in and returns the URL + code to
// show to the operator. The pending login is kept in memory and polled by the
// UI through chatGPTLoginPoll.
func (s *Server) chatGPTLoginStart(w http.ResponseWriter, r *http.Request) {
	login, err := agent.StartChatGPTDeviceLogin(r.Context(), s.chatGPTAuthHTTPClient(), s.chatGPTAuthBase)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not create a sign-in session")
		return
	}
	id := hex.EncodeToString(raw[:])
	now := time.Now()
	s.chatGPTLoginMu.Lock()
	if s.chatGPTLogins == nil {
		s.chatGPTLogins = map[string]*chatGPTLoginState{}
	}
	for key, st := range s.chatGPTLogins {
		if st.done || (!st.login.ExpiresAt.IsZero() && now.After(st.login.ExpiresAt)) {
			delete(s.chatGPTLogins, key)
		}
	}
	s.chatGPTLogins[id] = &chatGPTLoginState{login: login}
	s.chatGPTLoginMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"login_id":         id,
		"verification_url": login.VerificationURL,
		"user_code":        login.UserCode,
		"interval_seconds": login.IntervalSeconds,
		"expires_at":       login.ExpiresAt,
	})
}

// chatGPTLoginPoll checks one pending device sign-in. While the user has not
// approved the code it answers {"status":"pending"}; on success it persists the
// shared login and reloads any active ChatGPT profile.
func (s *Server) chatGPTLoginPoll(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "missing ChatGPT login id")
		return
	}
	now := time.Now()
	s.chatGPTLoginMu.Lock()
	st := s.chatGPTLogins[id]
	if st == nil {
		s.chatGPTLoginMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"status": "error", "error": "ChatGPT sign-in session expired; start again"})
		return
	}
	if st.done {
		result, errMsg := st.result, st.errMsg
		s.chatGPTLoginMu.Unlock()
		if result != nil {
			writeJSON(w, http.StatusOK, map[string]any{"status": "complete", "auth": result.Auth})
		} else {
			if errMsg == "" {
				errMsg = "ChatGPT sign-in failed"
			}
			writeJSON(w, http.StatusOK, map[string]any{"status": "error", "error": errMsg})
		}
		return
	}
	if !st.login.ExpiresAt.IsZero() && now.After(st.login.ExpiresAt) {
		st.done = true
		st.errMsg = "ChatGPT sign-in expired; start again"
		errMsg := st.errMsg
		s.chatGPTLoginMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"status": "error", "error": errMsg})
		return
	}
	if now.Before(st.nextPoll) {
		interval := st.login.IntervalSeconds
		s.chatGPTLoginMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"status": "pending", "interval_seconds": interval})
		return
	}
	st.nextPoll = now.Add(st.login.Interval)
	login := st.login
	s.chatGPTLoginMu.Unlock()

	result, err := agent.PollChatGPTDeviceLogin(r.Context(), s.chatGPTAuthHTTPClient(), login)
	if errors.Is(err, agent.ErrChatGPTLoginPending) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "pending", "interval_seconds": login.IntervalSeconds})
		return
	}
	s.chatGPTLoginMu.Lock()
	st = s.chatGPTLogins[id]
	if st == nil {
		s.chatGPTLoginMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"status": "error", "error": "ChatGPT sign-in session expired; start again"})
		return
	}
	st.done = true
	if err != nil {
		st.errMsg = err.Error()
		errMsg := st.errMsg
		s.chatGPTLoginMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"status": "error", "error": errMsg})
		return
	}
	st.result = result
	s.chatGPTLoginMu.Unlock()

	if s.m != nil && s.m.pg != nil {
		s.invalidateProfileAgents()
		s.reapplyActiveProfile()
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "complete", "auth": result.Auth})
}
