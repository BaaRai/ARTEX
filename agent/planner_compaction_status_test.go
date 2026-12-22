package agent

import "testing"

// Digits that belong to the request target (path, query, port, IP) are not the
// HTTP status of a summary.
func TestCompactHeaderRouteFromTextStatus(t *testing.T) {
	tests := []struct {
		text string
		want int
	}{
		{"GET https://a.test/users/123 returned 403", 403},
		{"GET /api/orders/500 returned 200", 200},
		{"GET https://a.test:443/x returned 404", 404},
		{"GET https://a.test/x?id=404 returned 200", 200},
		{"GET /x?ids=100,500 returned 200", 200},
		{"https://a.test/a/301 and https://b.test/b/500 returned 401", 401},
		{`path="/users/500" returned 200`, 200},
		{"GET /users/123 was not probed", 0},
		{"GET https://a.test/orders/500", 0},

		{"403 on GET /admin", 403},
		{"HTTP/1.1 200", 200},
		{"GET /x status=302", 302},
		{"GET /x -> 401", 401},
		{"GET /x->401", 401},
		{"GET /admin (403)", 403},
		{"GET /admin [403]", 403},
		{"GET /admin:403", 403},
		{"GET https://a.test/admin:403", 403},
		{"GET /admin, 403", 403},
		{"GET /admin returned 200/403", 200},
		{"GET /admin返回403", 403},
	}
	for _, tt := range tests {
		if _, _, _, got := compactHeaderRouteFromText(tt.text); got != tt.want {
			t.Errorf("status of %q = %d, want %d", tt.text, got, tt.want)
		}
	}
}

// A claim about /api/orders/500 that returned 403 matches the 403 observation.
func TestMatchDebriefClaimScopesNumericPath(t *testing.T) {
	scopes := []VerifiedScope{
		{Principal: "anon", Mode: VerifiedModeSequential, Method: "GET", Status: 403, RouteTemplate: canonicalRouteTemplate("/api/orders/500")},
	}
	if got := matchDebriefClaimScopes("GET /api/orders/500 returned 403", "denied", scopes, false); len(got) != 1 {
		t.Fatalf("matched scopes = %v, want the 403 observation", got)
	}
}
