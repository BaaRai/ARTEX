package traffic

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
)

// The list sorted by time must keep the order of exchanges inside one second,
// oldest first for "asc" and newest first for "desc", as the HAR export does.
func TestPageKeepsOrderWithinOneSecond(t *testing.T) {
	tr, _ := openTraffic(t)
	var entries []HAREntry
	var want []string
	for i := range 6 {
		u := fmt.Sprintf("https://a.example/step%d", i)
		want = append(want, u)
		entries = append(entries, HAREntry{
			StartedDateTime: fmt.Sprintf("2026-01-02T03:04:05.%d00Z", i),
			Request:         HARRequest{Method: "GET", URL: u, HTTPVersion: "HTTP/1.1"},
			Response:        HARResponse{Status: 200, HTTPVersion: "HTTP/1.1"},
		})
	}
	raw, err := json.Marshal(HAR{Log: &HARLog{Version: HARVersion, Entries: entries}})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := tr.ImportHAR(raw, HARImportOptions{}); err != nil || res.Imported != 6 {
		t.Fatalf("ImportHAR = %+v, %v", res, err)
	}
	for _, order := range []string{"asc", "desc"} {
		rows, _, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1, Sort: "ts", Order: order}, 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range rows {
			got = append(got, r.URL)
		}
		if order == "desc" {
			slices.Reverse(got)
		}
		if !slices.Equal(got, want) {
			t.Errorf("order=%s (shown oldest first):\n got %v\nwant %v", order, got, want)
		}
	}
}

// The same for recorded traffic, whose ids are "<second>-<sequence>".
func TestPageAscendingRecordedOrder(t *testing.T) {
	tr, _ := openTraffic(t)
	var want []string
	for i := range 4 {
		p := fmt.Sprintf("/login/step%d", i)
		want = append(want, "http://a.example"+p)
		tr.record(newFlow("a.example", "GET", p, nil, nil))
	}
	if _, err := tr.DB().Exec(`UPDATE exchanges SET ts=100`); err != nil {
		t.Fatal(err)
	}
	rows, _, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1, Sort: "ts", Order: "asc"}, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rows {
		got = append(got, r.URL)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("oldest first:\n got %v\nwant %v", got, want)
	}
}
