package server

import (
	"testing"

	"github.com/Autumn-27/artex/server/perm"
)

func TestKnowledgeRoutesRequireAuthentication(t *testing.T) {
	mux := (&Server{}).apiRoutes()
	for _, route := range []string{"GET /api/knowledge/sources", "PATCH /api/knowledge/sources/{name}", "POST /api/knowledge/sources/{name}/sync", "POST /api/knowledge/sync", "GET /api/knowledge/search", "GET /api/knowledge/graph"} {
		if got := mux.perms[route]; got != perm.Authenticated {
			t.Errorf("%s permission = %v, want authenticated", route, got)
		}
	}
}
