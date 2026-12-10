package server

import (
	"net/http"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

// apiMux is the /api/ mux plus the permission recorded for each pattern.
// Routes are added with Server.handle. requirePerm applies the recorded
// permission and denies a pattern that has none, so a route added with a
// plain HandleFunc call answers 403 instead of being served.
type apiMux struct {
	*http.ServeMux
	perms map[string]perm.Perm
}

func newAPIMux() *apiMux {
	return &apiMux{ServeMux: http.NewServeMux(), perms: map[string]perm.Perm{}}
}

// handle registers h for pattern and records the permission it needs.
// Panics when p is unset or when perm.ReadOnly is paired with a non-GET pattern.
func (s *Server) handle(mux *apiMux, pattern string, p perm.Perm, h http.HandlerFunc) {
	if p == 0 {
		panic("server: route " + pattern + " registered without a permission")
	}
	if p == perm.ReadOnly && !strings.HasPrefix(pattern, "GET ") {
		panic("server: readonly route must be GET, got " + pattern)
	}
	mux.perms[pattern] = p
	mux.HandleFunc(pattern, h)
}

func roleAllowedForPerm(role string, p perm.Perm) bool {
	switch p {
	case perm.Public:
		return true
	case perm.Authenticated, perm.ReadOnly:
		return role == db.RoleAdmin || role == db.RoleReadOnly
	case perm.Admin:
		return role == db.RoleAdmin
	default:
		return false
	}
}

// authenticateForPerm validates a bearer token against the live session store
// and checks that the caller's current role satisfies p. Used by long-lived
// SSE handlers on connect and on every event/heartbeat tick so demoting,
// disabling, or revoking a user terminates open streams promptly.
func (s *Server) authenticateForPerm(token string, p perm.Perm) (Principal, int, bool) {
	claims, pr, err := s.checkSessionPrincipal(token)
	if err != nil {
		return Principal{}, http.StatusServiceUnavailable, false
	}
	if claims == nil {
		return Principal{}, http.StatusUnauthorized, false
	}
	if !roleAllowedForPerm(pr.Role, p) {
		return pr, http.StatusForbidden, false
	}
	return pr, http.StatusOK, true
}

// defaultMaxSSEPerUser caps concurrent SSE streams per user ID across all SSE
// endpoints (logs, activity, side-questions, shared browser) so a single user
// cannot exhaust goroutines or broadcast buffers.
const defaultMaxSSEPerUser = 16

func (s *Server) sseCap() int {
	if s.maxSSEPerUser > 0 {
		return s.maxSSEPerUser
	}
	return defaultMaxSSEPerUser
}

// acquireSSESlot reserves one concurrent SSE connection slot for uid.
// Returns (release, true) when under the per-UID cap, or (nil, false) if full.
func (s *Server) acquireSSESlot(uid int64) (func(), bool) {
	s.sseMu.Lock()
	defer s.sseMu.Unlock()
	if s.sseActive == nil {
		s.sseActive = make(map[int64]int)
	}
	if s.sseActive[uid] >= s.sseCap() {
		return nil, false
	}
	s.sseActive[uid]++
	var once sync.Once
	return func() {
		once.Do(func() {
			s.sseMu.Lock()
			defer s.sseMu.Unlock()
			if s.sseActive[uid] <= 1 {
				delete(s.sseActive, uid)
			} else {
				s.sseActive[uid]--
			}
		})
	}, true
}

// requirePerm runs after requireAuth and applies the permission recorded for
// the pattern that would serve the request:
//   - no recorded permission: 403, so a route added with a plain HandleFunc
//     call is denied instead of served;
//   - perm.Authenticated: 401 without a valid session (any valid role).
//     requireAuth exempts paths by prefix (/api/auth/...), and a wildcard
//     pattern such as "GET /api/{kind}/items" also matches /api/auth/items;
//     this check keeps such a route behind a session;
//   - perm.ReadOnly: 401 without a valid session, allowed for admin or readonly
//     (GET only, enforced at registration);
//   - perm.Admin: 401 without a valid session, 403 {"error":"admin role required"}
//     when the caller is not an admin.
//
// Requests that match no pattern (404, 405) go to the mux unchanged.
func (s *Server) requirePerm(mux *apiMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := mux.Handler(r); pattern != "" {
			switch p := mux.perms[pattern]; p {
			case perm.Public:
			case perm.Authenticated, perm.ReadOnly:
				pr, ok, err := s.requestPrincipal(r)
				if err != nil {
					writeErr(w, 503, errDataSourceUnavailable)
					return
				}
				if !ok {
					writeErr(w, 401, "Unauthorized")
					return
				}
				if !roleAllowedForPerm(pr.Role, p) {
					writeErr(w, 403, "forbidden")
					return
				}
				r = withPrincipal(r, pr)
			case perm.Admin:
				pr, ok, err := s.requestPrincipal(r)
				if err != nil {
					writeErr(w, 503, errDataSourceUnavailable)
					return
				}
				if !ok {
					writeErr(w, 401, "Unauthorized")
					return
				}
				if !roleAllowedForPerm(pr.Role, p) {
					writeErr(w, 403, "admin role required")
					return
				}
				r = withPrincipal(r, pr)
			default:
				writeErr(w, 403, "Forbidden")
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}
