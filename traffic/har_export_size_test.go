package traffic

import (
	"bytes"
	"runtime"
	"testing"
)

func TestExportHARSkipsOversizedBlobBeforeReading(t *testing.T) {
	tr, _ := openTraffic(t)
	big := bytes.Repeat([]byte("A"), 16<<20)
	tr.record(newFlow("big.example.test", "GET", "/blob", nil, big, withRespType("text/plain")))

	var blobCount int
	if err := tr.db.QueryRow(`SELECT count(*) FROM exchange_bodies WHERE COALESCE(resp_blob,'') <> ''`).Scan(&blobCount); err != nil || blobCount != 1 {
		t.Fatalf("expected 1 spilled resp_blob, got count=%d err=%v", blobCount, err)
	}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	doc, meta, err := tr.ExportHAR(PageQuery{Host: "big.example.test", RespMin: -1, RespMax: -1}, HARExportOptions{
		MaxEntries:    10,
		MaxTotalBytes: 1024,
	})
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Log.Entries) != 0 || !meta.Truncated || meta.TruncatedReason != "max_bytes" {
		t.Fatalf("ExportHAR got entries=%d meta=%+v, want 0 entries truncated max_bytes", len(doc.Log.Entries), meta)
	}
	if delta := after.TotalAlloc - before.TotalAlloc; delta > 4<<20 {
		t.Fatalf("ExportHAR allocated %d bytes for a 16 MiB blob beyond MaxTotalBytes=1024", delta)
	}
}
