package server

import (
	"net/http"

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
//
// The mux serves HEAD with a GET pattern, so HEAD gets the GET route's
// permission, but r.Method stays "HEAD". h gets a copy of the request with
// the method GET instead, so a handler that branches on the method cannot
// take HEAD for a write: it serves HEAD exactly as GET. net/http still drops
// the response body, because it reads the method from its own request.
func (s *Server) handle(mux *apiMux, pattern string, p perm.Perm, h http.HandlerFunc) {
	if p == 0 {
		panic("server: route " + pattern + " registered without a permission")
	}
	mux.perms[pattern] = p
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			r = r.WithContext(r.Context()) // a shallow copy
			r.Method = http.MethodGet
		}
		h(w, r)
	})
}

// The permissions of the event streams. Each is used for the stream's route
// and for its recheck on every event (streamAllowed), so the two cannot
// differ.
const (
	logStreamPerm      = perm.Admin
	activityStreamPerm = perm.View
	sideEventsPerm     = perm.View
	browserStreamPerm  = perm.Operate
)

// requirePerm runs after requireAuth and applies the permission recorded for
// the pattern that would serve the request:
//   - no recorded permission: 403, so a route added with a plain HandleFunc
//     call is denied instead of served;
//   - perm.Public: served as it is;
//   - any other permission needs the principal requireAuth resolved. The
//     session is not checked a second time: a second store read could fail
//     after the first passed. requireAuth exempts paths by prefix
//     (/api/auth/...), and a wildcard pattern such as "GET /api/{kind}/items"
//     also matches /api/auth/items; such a request has no principal yet, so
//     it is resolved here, with the same 401 and 503 answers;
//   - perm.Authenticated needs nothing more. Every other permission needs one
//     of the user's roles to grant it (principalRoles, one store read): 403
//     when none does, 503 when the roles cannot be read.
//
// Requests that match no pattern (404, 405) go to the mux unchanged.
func (s *Server) requirePerm(mux *apiMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := mux.Handler(r); pattern != "" {
			p := mux.perms[pattern]
			switch p {
			case 0:
				writeErr(w, 403, "Forbidden")
				return
			case perm.Public:
				mux.ServeHTTP(w, r)
				return
			}
			pr, ok := requestPrincipal(r)
			if !ok {
				var err error
				if pr, err = s.authenticate(r); err != nil {
					writeAuthError(w, err)
					return
				}
				r = withPrincipal(r, pr)
			}
			if p != perm.Authenticated {
				roles, err := s.principalRoles(pr)
				if err != nil {
					writeAuthError(w, err)
					return
				}
				if !roles.Allows(p) {
					writeForbidden(w, p)
					return
				}
			}
		}
		mux.ServeHTTP(w, r)
	})
}

// writeForbidden answers a request whose user has no role that grants p. The
// body names the permission and the roles that grant it.
func writeForbidden(w http.ResponseWriter, p perm.Perm) {
	writeJSON(w, 403, map[string]any{
		"error":      "Forbidden: this needs the " + p.String() + " permission (roles: " + perm.Granting(p) + ")",
		"permission": p.String(),
	})
}
