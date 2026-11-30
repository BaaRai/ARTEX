package server

import "net/http"

// requireBearerHeader is a stub; the real helper follows with the implementation.
func (s *Server) requireBearerHeader(h http.HandlerFunc) http.HandlerFunc { return h }
