package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// Sign in with ChatGPT (SIWC) account endpoints. OAuth credentials live in the
// protected credential directory (keyDir/siwc by default), and the loopback
// callback is served by this server at http://127.0.0.1:<port>/auth/callback.

func (s *Server) chatGPTAuthHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (s *Server) chatGPTStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, agent.ChatGPTAuthStatusNow())
}

func (s *Server) chatGPTLoginStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClientID string `json:"client_id"` // empty = new dynamic registration; set = reauthorize saved account
	}
	if r.Body != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	redirectURI, err := siwcRedirectURI(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	start, err := agent.StartChatGPTLogin(r.Context(), s.chatGPTAuthHTTPClient(), redirectURI, strings.TrimSpace(req.ClientID), s.siwcIssuer)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "start ChatGPT sign-in: "+err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, start)
}

// siwcRedirectURI builds the required loopback redirect from the browser's
// ARTEX origin. SIWC requires http://127.0.0.1[:port]/auth/callback exactly;
// localhost is accepted from the request and normalized to 127.0.0.1.
func siwcRedirectURI(r *http.Request) (string, error) {
	host := strings.TrimSpace(r.Host)
	h, port, err := net.SplitHostPort(host)
	if err != nil {
		h = host
		port = ""
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	if h != "127.0.0.1" && h != "localhost" && h != "::1" {
		return "", errors.New("open ARTEX via http://127.0.0.1:<port> (or forward the panel port) so the Sign in with ChatGPT loopback callback reaches this server; for a remote VM, complete OAuth locally and import the credential record")
	}
	if port != "" {
		return "http://127.0.0.1:" + port + "/auth/callback", nil
	}
	return "http://127.0.0.1/auth/callback", nil
}

func (s *Server) chatGPTLoginPoll(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, agent.PollChatGPTLogin(r.PathValue("id")))
}

func (s *Server) chatGPTLogout(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClientID string `json:"client_id"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	res, err := agent.LogoutChatGPT(r.Context(), s.chatGPTAuthHTTPClient(), strings.TrimSpace(req.ClientID))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.m != nil && s.m.pg != nil {
		s.invalidateProfileAgents()
		s.reapplyActiveProfile()
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) chatGPTActivateAccount(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClientID string `json:"client_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	req.ClientID = strings.TrimSpace(req.ClientID)
	if req.ClientID == "" {
		writeErr(w, http.StatusBadRequest, "client_id required")
		return
	}
	status, err := agent.SetChatGPTActiveAccount(req.ClientID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.m != nil && s.m.pg != nil {
		s.invalidateProfileAgents()
		s.reapplyActiveProfile()
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "auth": status})
}

// chatGPTOAuthCallback handles the SIWC loopback callback. It is served on the
// root mux (not /api/) because OpenAI redirects the browser here without an
// ARTEX bearer token; the OAuth state is validated against the pending login.
func (s *Server) chatGPTOAuthCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	res := agent.HandleChatGPTCallback(r.Context(), s.chatGPTAuthHTTPClient(), r.URL.Query())
	if res.OK && s.m != nil && s.m.pg != nil {
		s.invalidateProfileAgents()
		s.reapplyActiveProfile()
	}
	status := http.StatusOK
	title := "ChatGPT sign-in complete"
	if !res.OK {
		status = http.StatusBadRequest
		title = "ChatGPT sign-in failed"
	}
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%s</title></head>
<body style="font-family:system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem;line-height:1.5">
<h1>%s</h1><p>%s</p><p><a href="/system/llm">Return to ARTEX LLM settings</a></p></body></html>`,
		html.EscapeString(title), html.EscapeString(title), html.EscapeString(res.Message))
}
