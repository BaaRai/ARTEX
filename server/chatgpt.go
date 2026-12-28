package server

import (
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/chatgptauth"
)

// ChatGPT sign-in is deliberately local to the operator's browser. The
// callback is the exact loopback URI registered with OpenAI, so a LAN visitor
// cannot start a sign-in that would return to another person's machine.
func chatgptLoopbackRequest(r *http.Request) bool {
	return r.Host == "127.0.0.1:8787" || r.Host == "localhost:8787"
}

// chatgptConnection resolves a connection id to its Manager, or nil if ChatGPT
// sign-in isn't available at all or the id is malformed. "" means the one
// connection every install had before per-profile connections existed.
func (s *Server) chatgptConnection(id string) *chatgptauth.Manager {
	if s.chatgptAuth == nil {
		return nil
	}
	m, err := s.chatgptAuth.Manager(id)
	if err != nil {
		return nil
	}
	return m
}

func connectionIDParam(r *http.Request) string {
	return strings.TrimSpace(r.URL.Query().Get("connection_id"))
}

func (s *Server) chatgptConnectStart(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !chatgptLoopbackRequest(r) || r.Header.Get("Origin") != "http://"+r.Host {
		writeErr(w, http.StatusForbidden, "Open ARTEX on this machine at localhost:8787 to connect ChatGPT")
		return
	}
	if s.chatgptAuth == nil {
		writeErr(w, http.StatusServiceUnavailable, "ChatGPT sign-in is unavailable")
		return
	}
	id := connectionIDParam(r)
	generated := false
	if id == "" {
		// No connection yet (a brand-new profile, not saved): mint one now so
		// this sign-in gets its own OAuth client registration from the start,
		// never reusing another account's and inheriting its workspace lock.
		newID, err := chatgptauth.NewConnectionID()
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "Could not start ChatGPT sign-in")
			return
		}
		id, generated = newID, true
	}
	authorizeURL, err := s.chatgptAuth.Start(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "Could not start ChatGPT sign-in")
		return
	}
	resp := map[string]string{"url": authorizeURL}
	if generated {
		resp["connection_id"] = id
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) chatgptCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Host != "127.0.0.1:8787" || s.chatgptAuth == nil {
		http.Error(w, "ChatGPT sign-in unavailable", http.StatusForbidden)
		return
	}
	status := "error"
	if err := s.chatgptAuth.Callback(r.Context(), r.URL.Query()); err == nil {
		status = "connected"
		s.invalidateProfileAgents()
		s.reapplyActiveProfile()
	}
	http.Redirect(w, r, "http://localhost:8787/system/llm/?chatgpt="+status, http.StatusSeeOther)
}

func (s *Server) chatgptStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.chatgptAuth == nil {
		writeJSON(w, http.StatusOK, map[string]any{"connected": false, "sharing": false})
		return
	}
	writeJSON(w, http.StatusOK, s.chatgptAuth.Status(connectionIDParam(r)))
}

func (s *Server) chatgptModels(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	m := s.chatgptConnection(connectionIDParam(r))
	if m == nil {
		writeErr(w, http.StatusServiceUnavailable, "ChatGPT sign-in is unavailable")
		return
	}
	models, err := m.Models(r.Context())
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "Could not load ChatGPT models")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"models": models})
}

func (s *Server) chatgptUsage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"windows":    []any{},
		"manage_url": "https://chatgpt.com/settings/usage",
	})
}

func (s *Server) chatgptDisconnect(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	m := s.chatgptConnection(connectionIDParam(r))
	if m == nil {
		writeErr(w, http.StatusServiceUnavailable, "ChatGPT sign-in is unavailable")
		return
	}
	if err := m.Disconnect(r.Context()); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "Could not disconnect ChatGPT")
		return
	}
	s.invalidateProfileAgents()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
