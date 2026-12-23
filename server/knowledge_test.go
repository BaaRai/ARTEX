package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/server/perm"
)

func TestKnowledgeRoutesRequireAuthentication(t *testing.T) {
	mux := (&Server{}).apiRoutes()
	for _, route := range []string{"GET /api/knowledge/sources", "PATCH /api/knowledge/sources/{name}", "POST /api/knowledge/sources/{name}/sync", "POST /api/knowledge/sync", "GET /api/knowledge/search", "GET /api/knowledge/graph", "GET /api/knowledge/embedding", "PATCH /api/knowledge/embedding", "POST /api/knowledge/embedding/test", "POST /api/knowledge/embedding/backfill"} {
		if got := mux.perms[route]; got != perm.Authenticated {
			t.Errorf("%s permission = %v, want authenticated", route, got)
		}
	}
}

func TestKnowledgeSyncBatchRejectsOverlap(t *testing.T) {
	knowledgeSyncQueue.Lock()
	defer knowledgeSyncQueue.Unlock()
	if (&Server{}).syncKnowledgeSources(context.Background(), []string{"kev"}) {
		t.Fatal("sync batch queued while another batch held the queue")
	}
}
