package server

import (
	"net/http"
)

// ChatGPT sign-in is deliberately local to the operator's browser. The
// callback is the exact loopback URI registered with OpenAI, so a LAN visitor
// cannot start a sign-in that would return to another person's machine.
func chatgptLoopbackRequest(r *http.Request) bool {
	return r.Host == "127.0.0.1:8787" || r.Host == "localhost:8787"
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
	url, err := s.chatgptAuth.Start(r.Context())
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "Could not start ChatGPT sign-in")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"url": url})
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
	writeJSON(w, http.StatusOK, s.chatgptAuth.Status())
}

func (s *Server) chatgptModels(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.chatgptAuth == nil {
		writeErr(w, http.StatusServiceUnavailable, "ChatGPT sign-in is unavailable")
		return
	}
	models, err := s.chatgptAuth.Models(r.Context())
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
	if s.chatgptAuth == nil {
		writeErr(w, http.StatusServiceUnavailable, "ChatGPT sign-in is unavailable")
		return
	}
	if err := s.chatgptAuth.Disconnect(r.Context()); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "Could not disconnect ChatGPT")
		return
	}
	s.invalidateProfileAgents()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
