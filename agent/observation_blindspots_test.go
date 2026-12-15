package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestObservationBlindspotsSurfacesUntestedDimensions(t *testing.T) {
	ts := guardTaskStore(t)
	scope := map[string]any{
		"host":                "api.alpha.test",
		"path":                "/admin",
		"method":              "GET",
		"actor":               "anon",
		"status_code":         403,
		"untested_dimensions": []string{"admin_role", "POST_method"},
	}
	factID, err := ts.AddNode(db.KindFact, map[string]any{
		"summary":           "anonymous GET /admin returned 403",
		"outcome":           "negative",
		"observation_scope": scope,
	}, 0, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}

	items := observationBlindspots(ts, 10)
	if len(items) != 1 || items[0].FactID != factID {
		t.Fatalf("blindspots = %+v, want fact #%d", items, factID)
	}
	if len(items[0].Untested) != 2 || items[0].Untested[0] != "admin_role" {
		t.Fatalf("untested dimensions = %v", items[0].Untested)
	}

	env := newDataEnvelope()
	block := observationBlindspotBlock(ts, env)
	if !strings.Contains(block, "field=observation_blindspots") || !strings.Contains(block, "admin_role") || !strings.Contains(block, "api.alpha.test") {
		t.Fatalf("blindspot block missing typed data or frame: %s", block)
	}
}

func TestObservationBlindspotsDedupesScopeAndSkipsResolvedFacts(t *testing.T) {
	ts := guardTaskStore(t)
	older, err := ts.AddNode(db.KindFact, map[string]any{
		"outcome": "negative",
		"observation_scope": map[string]any{
			"host":                "api.alpha.test",
			"path":                "/orders",
			"method":              "GET",
			"actor":               "user_a",
			"untested_dimensions": []string{"other_roles"},
		},
	}, 0, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	newer, err := ts.AddNode(db.KindFact, map[string]any{
		"outcome": "negative",
		"observation_scope": map[string]any{
			"host":                "api.alpha.test",
			"path":                "/orders",
			"method":              "GET",
			"actor":               "user_a",
			"untested_dimensions": []string{"other_methods"},
		},
	}, 0, "confirmed", "worker-2", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.AddNode(db.KindFact, map[string]any{
		"outcome": "verified",
		"observation_scope": map[string]any{
			"host":   "api.alpha.test",
			"path":   "/health",
			"method": "GET",
		},
	}, 0, "confirmed", "worker-3", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.AddNode(db.KindFact, map[string]any{
		"outcome": "negative",
		"observation_scope": map[string]any{
			"host":                "api.alpha.test",
			"path":                "/profile",
			"method":              "GET",
			"actor":               "user_a",
			"untested_dimensions": []string{"other_roles"},
		},
	}, 0, "confirmed", "worker-4", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.AddNode(db.KindFact, map[string]any{
		"outcome": "verified",
		"observation_scope": map[string]any{
			"host":   "api.alpha.test",
			"path":   "/profile",
			"method": "GET",
			"actor":  "user_a",
		},
	}, 0, "confirmed", "worker-5", nil); err != nil {
		t.Fatal(err)
	}

	items := observationBlindspots(ts, 10)
	if len(items) != 1 {
		t.Fatalf("blindspots = %+v, want only the newest scoped entry", items)
	}
	if items[0].FactID != newer || items[0].FactID == older {
		t.Fatalf("blindspot fact = %d, want newest #%d", items[0].FactID, newer)
	}
	if len(items[0].Untested) != 1 || items[0].Untested[0] != "other_methods" {
		t.Fatalf("untested dimensions = %v", items[0].Untested)
	}
}
