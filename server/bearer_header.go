package server

import (
	"context"
	"net/http"
	"strings"
)

// requireBearerHeader wraps h with header-only bearer authentication. The token is read from the
// Authorization header and nowhere else: a cookie or a ?token= query parameter is not a credential
// here, so the route cannot be used as a plain link and the token never lands in a URL log. The token
// is verified, a token without a subject is refused, and the response carries Cache-Control: no-store
// whatever the outcome. The verified subject is passed on in the request context.
func (s *Server) requireBearerHeader(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			writeErr(w, http.StatusUnauthorized, "Unauthorized")
			return
		}
		sub, ok := verifyJWTSubject(strings.TrimPrefix(auth, "Bearer "), s.jwtKey)
		if !ok || sub == "" {
			writeErr(w, http.StatusUnauthorized, "Unauthorized")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), operatorSubjectKey, sub)))
	}
}
