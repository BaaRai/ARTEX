package traffic

import (
	"slices"
	"testing"
)

func TestStateTwinUnwrapEnvelopePrefersEnvelopeKey(t *testing.T) {
	input := map[string]any{
		"audit": map[string]any{"actor": "sys"},
		"order": map[string]any{"id": "ord_42", "status": "paid"},
	}
	got, segs := stUnwrapResourceEnvelope(input, nil)
	if !slices.Equal(segs, []string{"order"}) || got["id"] != "ord_42" || got["status"] != "paid" {
		t.Fatalf("got segs=%v obj=%v, want segs=[order] id=ord_42 status=paid", segs, got)
	}
}
