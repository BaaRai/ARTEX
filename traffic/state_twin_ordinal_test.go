package traffic

import (
	"net/http"
	"testing"
)

func TestStateTwinOrdersSameSecondByOrdinal(t *testing.T) {
	tr, _ := openTraffic(t)
	idLater := seedStateExchange(t, tr, "1", "PATCH", "https://app.example/v1/orders/ord_9",
		http.Header{"Content-Type": {"application/json"}}, []byte(`{"status":"shipped"}`),
		200, http.Header{"Content-Type": {"application/json"}}, []byte(`{"id":"ord_9","status":"shipped"}`))
	idFirst := seedStateExchange(t, tr, "1", "POST", "https://app.example/v1/orders",
		http.Header{"Content-Type": {"application/json"}}, []byte(`{"status":"draft"}`),
		201, http.Header{"Content-Type": {"application/json"}}, []byte(`{"id":"ord_9","status":"draft"}`))
	if _, err := tr.db.Exec(`UPDATE exchanges SET ts=1700000000, ordinal=2000 WHERE id=?`, idLater); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`UPDATE exchanges SET ts=1700000000, ordinal=1000 WHERE id=?`, idFirst); err != nil {
		t.Fatal(err)
	}
	rep, err := tr.StateTwin(t.Context(), StateTwinOptions{Host: "app.example", TaskIDs: []int64{1}})
	if err != nil || len(rep.Objects) != 1 {
		t.Fatalf("got objects=%d err=%v, want 1", len(rep.Objects), err)
	}
	obj := rep.Objects[0]
	if obj.CurrentState["status"] != "shipped" || len(obj.Transitions) != 2 || obj.Transitions[0].ExchangeID != idFirst {
		t.Fatalf("got status=%q transitions=%v, want status=shipped first=%q", obj.CurrentState["status"], obj.Transitions, idFirst)
	}
}
