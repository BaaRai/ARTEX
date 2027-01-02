package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strings"
)

// Company SSO through the devops gateway.
//
// The gateway (APISIX openid-connect plugin) authenticates the browser against
// the company identity provider and forwards X-Userinfo (base64 JSON) and
// X-Access-Token to upstream. When ARTEX_GATEWAY_SSO=1, POST /api/auth/sso
// signs the single ARTEX account in from that identity: the caller gets the
// same session token a password login would issue, so the console no longer
// shows its own password page behind the gateway.
//
// The headers are trusted only when the gateway is the only way in: the pod is
// not exposed directly and the gateway overwrites both headers after a
// successful login. Keep ARTEX_GATEWAY_SSO unset when the panel is reachable
// without that gateway, or a caller could forge the headers.

func gatewaySSOEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_GATEWAY_SSO"))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// decodeGWUserinfo decodes the gateway's X-Userinfo header (base64 JSON of the
// OIDC userinfo claims). Accepts standard and URL-safe alphabets, padded or not.
func decodeGWUserinfo(raw string) map[string]any {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(raw); err == nil {
			var m map[string]any
			if json.Unmarshal(b, &m) == nil && len(m) > 0 {
				return m
			}
		}
	}
	return nil
}

func gwClaim(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

// POST /api/auth/sso — issues a session from the SSO identity the gateway put
// on the request. 404 when the gateway SSO mode is off, 401 when the headers
// are absent (the request did not come through the authenticated gateway).
func (s *Server) authSSOLogin(w http.ResponseWriter, r *http.Request) {
	if !gatewaySSOEnabled() {
		writeErr(w, 404, "SSO login is not enabled")
		return
	}
	if s.pg(w) == nil {
		return
	}
	info := decodeGWUserinfo(r.Header.Get("X-Userinfo"))
	if info == nil {
		writeErr(w, 401, "SSO identity missing")
		return
	}
	email := strings.ToLower(gwClaim(info, "email"))
	sub := gwClaim(info, "sub")
	if email == "" && sub == "" {
		writeErr(w, 401, "SSO identity missing")
		return
	}
	if doms := strings.TrimSpace(os.Getenv("ARTEX_SSO_ALLOWED_DOMAINS")); doms != "" && email != "" {
		ok := false
		for _, d := range strings.Split(doms, ",") {
			d = strings.ToLower(strings.TrimSpace(d))
			if d != "" && strings.HasSuffix(email, "@"+d) {
				ok = true
				break
			}
		}
		if !ok {
			writeErr(w, 403, "SSO account is not allowed")
			return
		}
	}
	if s.pwdState.Load() == pwdUnreadable {
		s.loadPasswordVersion()
	}
	if s.pwdState.Load() == pwdUnreadable {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	store := s.sessionStore()
	if store == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	u, err := store.GetUserByUsername(artexUsername)
	if err != nil || u == nil {
		logSessionStoreError("SSO user lookup", err)
		writeErr(w, 403, "ARTEX account is not initialized")
		return
	}
	version := s.pwdVersion.Load()
	tok, err := s.issueSession(r, u, version)
	if err != nil {
		issueSessionFailed(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"token": tok,
		"email": email,
		"name":  gwClaim(info, "name"),
	})
}
