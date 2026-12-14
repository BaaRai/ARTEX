package traffic

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func accessGaps(t *testing.T, tr *Traffic, host string) map[string]PassiveSignal {
	t.Helper()
	rep, err := tr.Signals(context.Background(), host, 100)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]PassiveSignal{}
	for _, s := range rep.Signals {
		if s.Kind == "access_gap" {
			got[s.Context+" "+s.Method+" "+s.Template] = s
		}
	}
	return got
}

func TestTrafficSignalsAccessGaps(t *testing.T) {
	tr, _ := openTraffic(t)
	jsonCT := map[string]string{"Content-Type": "application/json"}
	alice := map[string]string{"Authorization": "Bearer alice-token"}
	bob := map[string]string{"Authorization": "Bearer bob-token"}
	carol := map[string]string{"Cookie": "consent=yes; sessionid=carol-cookie"}
	const host = "https://app.example.test"
	for _, e := range []ExternalExchange{
		// Refused without credentials; alice and bob never tried it (carol's
		// session cookie does not count as a recorded identity).
		{Method: "GET", URL: host + "/api/admin/users", Status: 403, ResponseHeaders: jsonCT, ResponseBody: `{"error":"forbidden"}`},
		// Object route answered to alice only.
		{Method: "GET", URL: host + "/api/orders/1001", Status: 200, RequestHeaders: alice, ResponseHeaders: jsonCT, ResponseBody: `{"id":1001}`},
		{Method: "GET", URL: host + "/api/orders/1002", Status: 200, RequestHeaders: alice, ResponseHeaders: jsonCT, ResponseBody: `{"id":1002}`},
		// Protected object route: refused without credentials, answered to alice, bob never tried.
		{Method: "GET", URL: host + "/api/payments/3", Status: 401, ResponseHeaders: jsonCT, ResponseBody: `{"error":"unauthorized"}`},
		{Method: "GET", URL: host + "/api/payments/3", Status: 200, RequestHeaders: alice, ResponseHeaders: jsonCT, ResponseBody: `{"id":3}`},
		// Public object route: answered without credentials too.
		{Method: "GET", URL: host + "/api/products/6", Status: 200, ResponseHeaders: jsonCT, ResponseBody: `{"id":6}`},
		{Method: "GET", URL: host + "/api/products/6", Status: 200, RequestHeaders: alice, ResponseHeaders: jsonCT, ResponseBody: `{"id":6}`},
		// Not an object route.
		{Method: "GET", URL: host + "/api/profile", Status: 200, RequestHeaders: alice, ResponseHeaders: jsonCT, ResponseBody: `{"name":"a"}`},
		// Object routes already requested by two identities.
		{Method: "GET", URL: host + "/api/items/5", Status: 200, RequestHeaders: alice, ResponseHeaders: jsonCT, ResponseBody: `{"id":5}`},
		{Method: "GET", URL: host + "/api/items/5", Status: 200, RequestHeaders: bob, ResponseHeaders: jsonCT, ResponseBody: `{"id":5}`},
		{Method: "GET", URL: host + "/api/invoices/7", Status: 200, RequestHeaders: alice, ResponseHeaders: jsonCT, ResponseBody: `{"id":7}`},
		{Method: "GET", URL: host + "/api/invoices/7", Status: 403, RequestHeaders: bob, ResponseHeaders: jsonCT, ResponseBody: `{"error":"forbidden"}`},
		// Refused to every recorded identity: nothing left to try.
		{Method: "GET", URL: host + "/api/secret", Status: 403, ResponseHeaders: jsonCT, ResponseBody: `{"error":"forbidden"}`},
		{Method: "GET", URL: host + "/api/secret", Status: 403, RequestHeaders: alice, ResponseHeaders: jsonCT, ResponseBody: `{"error":"forbidden"}`},
		{Method: "GET", URL: host + "/api/secret", Status: 403, RequestHeaders: bob, ResponseHeaders: jsonCT, ResponseBody: `{"error":"forbidden"}`},
		{Method: "GET", URL: host + "/api/secret", Status: 403, RequestHeaders: carol, ResponseHeaders: jsonCT, ResponseBody: `{"error":"forbidden"}`},
		// Static asset.
		{Method: "GET", URL: host + "/static/img/9", Status: 200, RequestHeaders: alice, ResponseHeaders: map[string]string{"Content-Type": "image/png"}, ResponseBody: "PNG"},
		// A cookie that is not a session cookie is not an identity.
		{Method: "GET", URL: host + "/api/public/4", Status: 200, RequestHeaders: map[string]string{"Cookie": "consent=yes"}, ResponseHeaders: jsonCT, ResponseBody: `{"id":4}`},
		// A session cookie alone may be a visitor who never logged in: no lead.
		{Method: "GET", URL: host + "/api/carts/8", Status: 200, RequestHeaders: carol, ResponseHeaders: jsonCT, ResponseBody: `{"id":8}`},
		// Another host with no credentialed identity: a refusal there leaves nothing recorded to try.
		{Method: "GET", URL: "https://solo.example.test/admin", Status: 403, ResponseHeaders: jsonCT, ResponseBody: `{"error":"forbidden"}`},
	} {
		if err := tr.RecordExternal(e); err != nil {
			t.Fatal(err)
		}
	}

	got := accessGaps(t, tr, "app.example.test")
	want := []string{
		"refused_only GET /api/admin/users",
		"single_identity GET /api/orders/{id}",
		"single_identity GET /api/payments/{id}",
	}
	if len(got) != len(want) {
		t.Fatalf("access gaps = %v, want exactly %v", got, want)
	}
	for _, k := range want {
		s, ok := got[k]
		if !ok {
			t.Fatalf("missing access gap %q in %v", k, got)
		}
		if s.Severity != "medium" || s.SampleID == "" {
			t.Fatalf("%s = %+v, want a medium lead with a sample exchange", k, s)
		}
		for _, secret := range []string{"alice-token", "bob-token", "carol-cookie"} {
			if strings.Contains(s.Detail, secret) {
				t.Fatalf("%s leaks a credential value: %q", k, s.Detail)
			}
		}
	}
	if s := got["refused_only GET /api/admin/users"]; !strings.Contains(s.Detail, "anon") || !strings.Contains(s.Detail, "2 other recorded identities") {
		t.Fatalf("refused route detail = %q, want it to name anon and the 2 identities that never tried", s.Detail)
	}
	if s := got["single_identity GET /api/orders/{id}"]; s.Count != 2 {
		t.Fatalf("orders route count = %d, want 2", s.Count)
	}
	if solo := accessGaps(t, tr, "solo.example.test"); len(solo) != 0 {
		t.Fatalf("host without a credentialed identity reported %v", solo)
	}
}

func TestTrafficSignalsAccessGapsAreBounded(t *testing.T) {
	tr, _ := openTraffic(t)
	for i := 0; i < accessGapMaxPerKind+5; i++ {
		if err := tr.RecordExternal(ExternalExchange{
			Method: "GET", URL: fmt.Sprintf("https://app.example.test/api/kind-%c/1", 'a'+i), Status: 200,
			RequestHeaders:  map[string]string{"Authorization": "Bearer alice-token"},
			ResponseHeaders: map[string]string{"Content-Type": "application/json"}, ResponseBody: `{"id":1}`,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if got := accessGaps(t, tr, "app.example.test"); len(got) != accessGapMaxPerKind {
		t.Fatalf("reported %d access gaps, want the cap of %d", len(got), accessGapMaxPerKind)
	}
}
