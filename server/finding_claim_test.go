package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestProofsAreReceipt(t *testing.T) {
	one := []db.FindingTrafficBinding{{Snapshot: db.TrafficEvidenceSnapshot{Status: 201}}}
	if status, ok := proofsAreReceipt(one); !ok || status != "201" {
		t.Fatalf("201 = %q %v", status, ok)
	}
	head := []db.FindingTrafficBinding{{Snapshot: db.TrafficEvidenceSnapshot{RespHead: "HTTP/1.1 204 No Content"}}}
	if status, ok := proofsAreReceipt(head); !ok || status != "204" {
		t.Fatalf("204 head = %q %v", status, ok)
	}
	accepted := []db.FindingTrafficBinding{{Snapshot: db.TrafficEvidenceSnapshot{Status: 202}}}
	if status, ok := proofsAreReceipt(accepted); !ok || status != "202" {
		t.Fatalf("202 = %q %v", status, ok)
	}
	ok200 := []db.FindingTrafficBinding{{Snapshot: db.TrafficEvidenceSnapshot{Status: 200}}}
	if _, ok := proofsAreReceipt(ok200); ok {
		t.Fatal("200 was treated as a receipt")
	}
	mixed := []db.FindingTrafficBinding{
		{Snapshot: db.TrafficEvidenceSnapshot{Status: 201}},
		{Snapshot: db.TrafficEvidenceSnapshot{Status: 200}},
	}
	if _, ok := proofsAreReceipt(mixed); ok {
		t.Fatal("a 200 next to a 201 was treated as a receipt")
	}
}

func TestBodiesAreBeacon(t *testing.T) {
	beacon := []boundBody{{text: `{"hostname":"box","user":"exec","cwd":"/workspace","env_names":["PATH"],"parents":["git checkout"]}`}}
	if !bodiesAreBeacon(beacon) {
		t.Fatal("beacon body was not recognized")
	}
	exploit := []boundBody{{text: `{"hostname":"box","output":"uid=0"}`}}
	if bodiesAreBeacon(exploit) {
		t.Fatal("a body with an extra key was treated as a beacon")
	}
	plain := []boundBody{{text: "user admin x7"}}
	if bodiesAreBeacon(plain) {
		t.Fatal("plain evidence was treated as a beacon")
	}
	empty := []boundBody{{text: ""}}
	if bodiesAreBeacon(empty) {
		t.Fatal("an empty body was treated as a beacon")
	}
}
