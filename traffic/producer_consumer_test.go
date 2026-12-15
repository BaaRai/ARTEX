package traffic

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func seedFlowExchange(t *testing.T, tr *Traffic, method, rawURL string, reqHdr http.Header, reqBody []byte, status int, respHdr http.Header, respBody []byte, durationMs int64) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	if reqHdr == nil {
		reqHdr = http.Header{}
	}
	if respHdr == nil {
		respHdr = http.Header{"Content-Type": {"application/json"}}
	}
	tr.recordViews(
		requestView{method: method, url: u, proto: "HTTP/1.1", header: reqHdr, body: reqBody},
		responseView{status: status, header: respHdr, body: respBody},
		nil, "1", durationMs,
	)
	var id string
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges ORDER BY rowid DESC LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestObjectFlowDetectsCrossActorOverlapAndUntestedBOLA(t *testing.T) {
	tr, _ := openTraffic(t)
	aliceHdr := http.Header{"Authorization": {"Bearer alice-secret-jwt-token"}}
	bobHdr := http.Header{"Authorization": {"Bearer bob-secret-jwt-token"}}

	// 1. Alice creates order ord_88421 (Producer P-API).
	prodOrderID := seedFlowExchange(t, tr, "POST", "https://api.shop.test/v1/orders",
		aliceHdr, []byte(`{"item":"laptop"}`),
		201, nil, []byte(`{"order_id":"ord_88421","status":"created","password":"SUPER_SECRET_PASSWORD","access_token":"tok_99999"}`), 25)

	// 2. Alice reads her order (Consumer C-API, same actor).
	seedFlowExchange(t, tr, "GET", "https://api.shop.test/v1/orders/ord_88421",
		aliceHdr, nil, 200, nil, []byte(`{"order_id":"ord_88421","owner":"alice"}`), 20)

	// 3. Bob accesses Alice's order and receives 200 -> cross_actor_2xx_overlap!
	bobOrderID := seedFlowExchange(t, tr, "GET", "https://api.shop.test/v1/orders/ord_88421",
		bobHdr, nil, 200, nil, []byte(`{"order_id":"ord_88421","owner":"alice"}`), 22)

	// 4. Alice creates an invoice UUID via Location header + JSON, reads it herself,
	//    but Bob has NEVER tried it -> cross_actor_untested!
	invUUID := "550e8400-e29b-41d4-a716-446655440000"
	prodInvID := seedFlowExchange(t, tr, "POST", "https://api.shop.test/v1/invoices",
		aliceHdr, []byte(`{"amount":42}`),
		201, http.Header{"Content-Type": {"application/json"}, "Location": {"/v1/invoices/" + invUUID}},
		[]byte(`{"invoice_id":"`+invUUID+`"}`), 30)
	consInvID := seedFlowExchange(t, tr, "GET", "https://api.shop.test/v1/invoices/"+invUUID,
		aliceHdr, nil, 200, nil, []byte(`{"invoice_id":"`+invUUID+`","amount":42}`), 18)

	// Query by root domain "shop.test" to verify subdomain matching too.
	rep, err := tr.ObjectFlow(context.Background(), "shop.test", 20)
	if err != nil {
		t.Fatalf("ObjectFlow failed: %v", err)
	}
	if rep.Scanned != 5 {
		t.Fatalf("scanned=%d, want 5", rep.Scanned)
	}
	if len(rep.ObservedActors) != 2 {
		t.Fatalf("observed_actors=%v, want 2 distinct actor hashes", rep.ObservedActors)
	}
	raw, _ := json.Marshal(rep)
	s := string(raw)
	for _, secret := range []string{"alice-secret-jwt-token", "bob-secret-jwt-token", "SUPER_SECRET_PASSWORD", "tok_99999"} {
		if strings.Contains(s, secret) {
			t.Fatalf("secret %q leaked into ObjectFlow report: %s", secret, s)
		}
	}

	var sawOverlap, sawUntested bool
	for _, c := range rep.Candidates {
		if c.Kind == "cross_actor_2xx_overlap" && c.ProducerSampleID == prodOrderID && c.ConsumerSampleID == bobOrderID {
			sawOverlap = true
			if c.IDField != "order_id" || c.ConsumerLocation != "path" {
				t.Errorf("unexpected overlap fields: %+v", c)
			}
		}
		if c.Kind == "cross_actor_untested" && c.ProducerSampleID == prodInvID && c.ConsumerSampleID == consInvID {
			sawUntested = true
			if len(c.UntestedActors) != 1 {
				t.Errorf("expected 1 untested actor (bob), got %v", c.UntestedActors)
			}
		}
	}
	if !sawOverlap {
		t.Fatalf("missing cross_actor_2xx_overlap candidate: %+v", rep.Candidates)
	}
	if !sawUntested {
		t.Fatalf("missing cross_actor_untested candidate: %+v", rep.Candidates)
	}
	// Deterministic ranking: cross_actor_2xx_overlap must precede cross_actor_untested.
	if rep.Candidates[0].Kind != "cross_actor_2xx_overlap" {
		t.Fatalf("expected overlap ranked first, got %s", rep.Candidates[0].Kind)
	}
}

func TestObjectFlowToolContract(t *testing.T) {
	tr, _ := openTraffic(t)
	var found bool
	for _, tool := range tr.Tools() {
		if tool.Name() == "traffic_object_flow" {
			found = true
			if !tool.IsReadOnly(nil) {
				t.Fatal("traffic_object_flow must be read-only")
			}
		}
	}
	if !found {
		t.Fatal("traffic_object_flow missing from Traffic.Tools()")
	}
}
