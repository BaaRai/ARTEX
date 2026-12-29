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

const (
	maxCallerTokenUnwrapSteps    = 64
	maxCallerTokenRecursionDepth = 64
)

func valueCarriesCallerToken(raw string, callerTokens []string) bool {
	return valueCarriesCallerTokenDepth(raw, callerTokens, 0)
}

func valueCarriesCallerTokenDepth(raw string, callerTokens []string, depth int) bool {
	if depth > maxCallerTokenRecursionDepth {
		return false
	}
	cur := strings.TrimSpace(raw)
	for step := 0; step < maxCallerTokenUnwrapSteps && cur != ""; step++ {
		if directCarriesCallerToken(cur, callerTokens, depth) {
			return true
		}
		if len(cur) >= 2 && (cur[0] == '{' || cur[0] == '[') {
			if jsonContainerCarriesCallerToken(cur, callerTokens, depth) {
				return true
			}
		}
		if len(cur) >= 2 && cur[0] == '"' {
			var unwrapped string
			if err := json.Unmarshal([]byte(cur), &unwrapped); err == nil && len(unwrapped) < len(cur) {
				cur = strings.TrimSpace(unwrapped)
				continue
			}
			if cur[len(cur)-1] == '"' {
				if stripped := strings.TrimSpace(cur[1 : len(cur)-1]); len(stripped) < len(cur) {
					cur = stripped
					continue
				}
			}
		}
		if unesc, err := url.PathUnescape(cur); err == nil && len(unesc) < len(cur) {
			cur = strings.TrimSpace(unesc)
			continue
		}
		if unesc, err := url.QueryUnescape(cur); err == nil && unesc != cur && len(unesc) <= len(cur) {
			cur = strings.TrimSpace(unesc)
			continue
		}
		break
	}
	return false
}

func jsonContainerCarriesCallerToken(raw string, callerTokens []string, depth int) bool {
	if depth >= maxCallerTokenRecursionDepth || len(raw) < 2 {
		return false
	}
	var decoded any
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		return false
	}
	stack := []any{decoded}
	for len(stack) > 0 {
		n := len(stack) - 1
		node := stack[n]
		stack = stack[:n]
		switch x := node.(type) {
		case string:
			if len(x) < len(raw) && valueCarriesCallerTokenDepth(x, callerTokens, depth+1) {
				return true
			}
		case []any:
			for _, elem := range x {
				stack = append(stack, elem)
			}
		case map[string]any:
			for k, val := range x {
				if len(k) < len(raw) && valueCarriesCallerTokenDepth(k, callerTokens, depth+1) {
					return true
				}
				stack = append(stack, val)
			}
		}
	}
	return false
}

func directCarriesCallerToken(trimmed string, callerTokens []string, depth int) bool {
	if constantTimeTokenMatch(trimmed, callerTokens) || constantTimeTokenMatch(strings.Trim(trimmed, "\""), callerTokens) {
		return true
	}
	for _, part := range strings.Split(trimmed, ",") {
		if tok := extractIngestBearerToken(part); constantTimeTokenMatch(tok, callerTokens) {
			return true
		}
		if tok := extractIngestBearerToken(strings.Trim(strings.TrimSpace(part), "\"")); constantTimeTokenMatch(tok, callerTokens) {
			return true
		}
	}
	var seenRHS map[string]struct{}
	checkRHS := func(rhs string) bool {
		rhs = strings.TrimSpace(rhs)
		if rhs == "" || len(rhs) >= len(trimmed) {
			return false
		}
		if constantTimeTokenMatch(strings.Trim(rhs, "\""), callerTokens) {
			return true
		}
		if depth >= maxCallerTokenRecursionDepth {
			return false
		}
		if seenRHS == nil {
			seenRHS = make(map[string]struct{}, 4)
		}
		if _, dup := seenRHS[rhs]; dup {
			return false
		}
		seenRHS[rhs] = struct{}{}
		return valueCarriesCallerTokenDepth(rhs, callerTokens, depth+1)
	}
	// Check ';'- and '&'-delimited k=v pairs first so spaces inside JSON values stay intact.
	for _, part := range strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == ';' || r == '&'
	}) {
		if _, rhs, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
			if checkRHS(rhs) {
				return true
			}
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
			if checkRHS(rhs) {
				return true
			}
		}
	}
	return false
}
