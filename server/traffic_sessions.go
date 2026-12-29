package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/traffic"
)

const maxSessionUpsertBodySize = 512 << 10 // 512 KiB

// listTrafficSessions returns metadata summaries of live RAM-only browser
// sessions. Cookie and token values are never returned.
func (s *Server) listTrafficSessions(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": tr.Sessions().List()})
}

// upsertTrafficSession validates and stores a RAM-only live browser session
// jar. Requests targeting the ARTEX panel host or carrying the caller's own
// ARTEX bearer token are rejected with 400.
func (s *Server) upsertTrafficSession(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSessionUpsertBodySize)
	dec := json.NewDecoder(r.Body)
	var req traffic.SessionUpsert
	if err := dec.Decode(&req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "bad json: unexpected trailing data")
		return
	}

	panelHost, _, _ := splitPanelHostPort(r.Host, r.TLS != nil)
	panelHost = canonicalPanelHost(panelHost)
	if panelHost != "" {
		for _, rawSite := range req.Sites {
			norm, err := traffic.NormalizeSessionSite(rawSite)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if sessionSiteCoversPanelHost(norm, panelHost) {
				writeErr(w, http.StatusBadRequest, "session sites must not equal or cover the ARTEX panel host")
				return
			}
		}
		for _, tok := range req.Tokens {
			normHost, err := traffic.NormalizeSessionHost(tok.Host)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if sessionSiteCoversPanelHost(normHost, panelHost) {
				writeErr(w, http.StatusBadRequest, "session token host must not target the ARTEX panel host")
				return
			}
		}
	}

	callerTokens := extractCallerSessionTokens(r)
	if len(callerTokens) > 0 && sessionUpsertCarriesToken(req, callerTokens) {
		writeErr(w, http.StatusBadRequest, "session must not include caller panel credentials")
		return
	}

	summary, err := tr.Sessions().Upsert(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": summary})
}

// deleteTrafficSession removes a single live session from RAM by label.
func (s *Server) deleteTrafficSession(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	deleted := tr.Sessions().Delete(r.PathValue("label"))
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}

// clearTrafficSessions removes all live sessions from RAM.
func (s *Server) clearTrafficSessions(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	deleted := tr.Sessions().Clear()
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}

func canonicalPanelHost(host string) string {
	h := normalizeIngestHost(host)
	if h == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().String()
	}
	return h
}

func sessionSiteCoversPanelHost(normSite, panelHost string) bool {
	if normSite == "" || panelHost == "" {
		return false
	}
	if strings.HasPrefix(normSite, "*.") {
		base := normSite[2:]
		return panelHost == base || traffic.HostMatchesSite(panelHost, normSite)
	}
	return normSite == panelHost || (isLoopbackIngestHost(normSite) && isLoopbackIngestHost(panelHost))
}

func sessionUpsertCarriesToken(req traffic.SessionUpsert, callerTokens []string) bool {
	for _, c := range req.Cookies {
		if valueCarriesCallerToken(c.Value, callerTokens) {
			return true
		}
	}
	for _, tok := range req.Tokens {
		if valueCarriesCallerToken(tok.Value, callerTokens) {
			return true
		}
	}
	return false
}

const maxCallerTokenDecodeDepth = 4

func valueCarriesCallerToken(raw string, callerTokens []string) bool {
	return valueCarriesCallerTokenDepth(raw, callerTokens, maxCallerTokenDecodeDepth)
}

func valueCarriesCallerTokenDepth(raw string, callerTokens []string, depth int) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	candidates := []string{trimmed}
	addCandidate := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		for _, existing := range candidates {
			if existing == s {
				return
			}
		}
		candidates = append(candidates, s)
	}
	if unesc, err := url.QueryUnescape(trimmed); err == nil {
		addCandidate(unesc)
	}
	if unesc, err := url.PathUnescape(trimmed); err == nil {
		addCandidate(unesc)
	}
	for _, cand := range candidates {
		if candidateCarriesCallerTokenDepth(cand, callerTokens, depth) {
			return true
		}
	}
	return false
}

func jsonCarriesCallerToken(raw string, callerTokens []string, depth int) bool {
	if depth <= 0 || len(raw) < 2 {
		return false
	}
	switch raw[0] {
	case '{', '[', '"':
	default:
		return false
	}
	var decoded any
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		return false
	}
	var walk func(v any) bool
	walk = func(v any) bool {
		switch x := v.(type) {
		case string:
			if len(x) < len(raw) && valueCarriesCallerTokenDepth(x, callerTokens, depth-1) {
				return true
			}
		case []any:
			for _, elem := range x {
				if walk(elem) {
					return true
				}
			}
		case map[string]any:
			for k, val := range x {
				if len(k) < len(raw) && valueCarriesCallerTokenDepth(k, callerTokens, depth-1) {
					return true
				}
				if walk(val) {
					return true
				}
			}
		}
		return false
	}
	return walk(decoded)
}

func candidateCarriesCallerToken(trimmed string, callerTokens []string) bool {
	return candidateCarriesCallerTokenDepth(trimmed, callerTokens, maxCallerTokenDecodeDepth)
}

func candidateCarriesCallerTokenDepth(trimmed string, callerTokens []string, depth int) bool {
	if constantTimeTokenMatch(trimmed, callerTokens) || constantTimeTokenMatch(strings.Trim(trimmed, "\""), callerTokens) {
		return true
	}
	if jsonCarriesCallerToken(trimmed, callerTokens, depth) {
		return true
	}
	for _, part := range strings.Split(trimmed, ",") {
		if tok := extractIngestBearerToken(part); constantTimeTokenMatch(tok, callerTokens) {
			return true
		}
	}
	fields := strings.FieldsFunc(trimmed, func(r rune) bool {
		return unicode.IsSpace(r) || r == ';' || r == ',' || r == '&'
	})
	for _, field := range fields {
		clean := strings.Trim(field, "\",;")
		if constantTimeTokenMatch(clean, callerTokens) {
			return true
		}
		if _, rhs, ok := strings.Cut(strings.Trim(field, ",;"), "="); ok {
			rhsClean := strings.Trim(rhs, "\"")
			if constantTimeTokenMatch(rhsClean, callerTokens) {
				return true
			}
			if len(rhs) < len(trimmed) && jsonCarriesCallerToken(strings.TrimSpace(rhs), callerTokens, depth-1) {
				return true
			}
			if unesc, err := url.QueryUnescape(rhsClean); err == nil && unesc != rhsClean {
				if constantTimeTokenMatch(strings.Trim(unesc, "\""), callerTokens) {
					return true
				}
				if len(unesc) < len(trimmed) && jsonCarriesCallerToken(strings.TrimSpace(unesc), callerTokens, depth-1) {
					return true
				}
			}
			if unesc, err := url.PathUnescape(rhsClean); err == nil && unesc != rhsClean {
				if constantTimeTokenMatch(strings.Trim(unesc, "\""), callerTokens) {
					return true
				}
				if len(unesc) < len(trimmed) && jsonCarriesCallerToken(strings.TrimSpace(unesc), callerTokens, depth-1) {
					return true
				}
			}
		}
	}
	return false
}
