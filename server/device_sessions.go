package server

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

var deviceSessionRef = regexp.MustCompile(`^[0-9a-f]{64}$`)

// GET /api/me/sessions and DELETE /api/me/sessions/{ref} require a
// row-backed login. Old tokens without a session cannot manage other logins.
func (s *Server) deviceSessions(w http.ResponseWriter, r *http.Request) {
	p, ok := requestPrincipal(r)
	if !ok || p.SessionID == "" || p.Method != AuthPassword {
		writeErr(w, 403, "sign in again to manage devices")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	// Only an empty result is ambiguous. A remote logout may have happened
	// while this server still trusted its cached login.
	checkCaller := func() bool {
		active, err := pg.DeviceCallerActive(ctx, p.UserID, p.SessionID)
		if err != nil {
			logSessionStoreError("checking device login", err)
			writeErr(w, 503, errDataSourceUnavailable)
			return false
		}
		if !active {
			s.sessCache.revoked(p.SessionID)
			writeErr(w, 401, "Unauthorized")
		}
		return active
	}
	if r.Method == http.MethodDelete {
		ref := r.PathValue("ref")
		if !deviceSessionRef.MatchString(ref) {
			writeErr(w, 400, "invalid device reference")
			return
		}
		id, err := pg.RevokeOtherSession(ctx, p.UserID, p.SessionID, ref)
		if err != nil {
			logSessionStoreError("revoking a device session", err)
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		if id == "" {
			if checkCaller() {
				writeErr(w, 404, "device session not found")
			}
			return
		}
		s.sessCache.revoked(id)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	after := q.Get("after")
	if err != nil || len(q["after"]) > 1 || (q.Has("after") && !deviceSessionRef.MatchString(after)) {
		writeErr(w, 400, "invalid device cursor")
		return
	}
	const pageSize = 100
	items, err := pg.DeviceSessions(ctx, p.UserID, p.SessionID, after, pageSize+1)
	if err != nil {
		logSessionStoreError("listing device sessions", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if len(items) == 0 && !checkCaller() {
		return
	}
	next := ""
	if len(items) > pageSize {
		items = items[:pageSize]
		next = items[pageSize-1].Ref
	}
	writeJSON(w, 200, map[string]any{"items": items, "next": next})
}
