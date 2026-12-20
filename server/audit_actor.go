package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/netip"
)

// actorAttrs returns the slog attributes that name who made request r: the
// principal requireAuth resolved (user id, user name, sign-in method), a
// fingerprint of its session and the client address. They let a server_logs
// row of an operator action be traced to a user and a user_sessions row.
//
// The session is logged as actorSessionTag, never as the raw jti: the jti
// identifies a live session, and server_logs is readable by every operator.
// actor_ip is clientIP, so X-Forwarded-For counts only behind a trusted proxy.
// Without a principal (a handler called outside requireAuth) the actor is
// "unauthenticated".
func actorAttrs(r *http.Request, trusted []netip.Prefix) []any {
	ip := clientIP(r, trusted)
	p, ok := requestPrincipal(r)
	if !ok {
		return []any{"actor", "unauthenticated", "actor_ip", ip}
	}
	return []any{
		"actor", "user",
		"actor_user_id", p.UserID,
		"actor_username", p.Username,
		"actor_session", actorSessionTag(p.SessionID),
		"actor_method", string(p.Method),
		"actor_ip", ip,
	}
}

// actorSessionTag is the first 12 hex digits of sha256(sessionID): enough to
// match a user_sessions row by hashing its id, and useless as a credential.
// A token without a session row (AuthLegacyToken) has none and gets "".
func actorSessionTag(sessionID string) string {
	if sessionID == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(sessionID))
	return hex.EncodeToString(sum[:])[:12]
}

// systemActor returns the attributes of an action the server takes on its
// own: source names the component (orchestrator, sandbox).
func systemActor(source string) []any {
	return []any{"actor", "system", "source", source}
}

// sourcedActor prefixes the request's actor attributes with the route kind
// that made the change (user_http, user_batch).
func sourcedActor(source string, r *http.Request, trusted []netip.Prefix) []any {
	return append([]any{"source", source}, actorAttrs(r, trusted)...)
}

// patternDigest is the first 16 hex digits of sha256(pattern). Rule logs carry
// it instead of the pattern, which may hold a target, a token or a path.
func patternDigest(pattern string) string {
	sum := sha256.Sum256([]byte(pattern))
	return hex.EncodeToString(sum[:])[:16]
}
