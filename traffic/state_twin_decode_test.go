package traffic

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"testing"
)

func TestStateTwinIngestDechunksAndReadsAllContentEncoding(t *testing.T) {
	payload := []byte(`{"id":"ord_77","status":"draft"}`)
	chunked := []byte(fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(payload), payload))

	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(payload)
	_ = zw.Close()

	tr, _ := openTraffic(t)
	seedStateExchange(t, tr, "1", "POST", "https://app.example/v1/orders", http.Header{"Content-Type": {"application/json"}}, []byte(`{}`), 201,
		http.Header{"Content-Type": {"application/json"}, "Transfer-Encoding": {"chunked"}}, chunked)
	repChunk, err := tr.StateTwin(t.Context(), StateTwinOptions{Host: "app.example", TaskIDs: []int64{1}})
	if err != nil || repChunk.TrackedObjects != 1 {
		t.Fatalf("chunked StateTwin got tracked=%d err=%v, want 1", repChunk.TrackedObjects, err)
	}

	seedStateExchange(t, tr, "2", "POST", "https://app.example/v1/orders", http.Header{"Content-Type": {"application/json"}}, []byte(`{}`), 201,
		http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {"identity", "gzip"}}, gz.Bytes())
	repCE, err := tr.StateTwin(t.Context(), StateTwinOptions{Host: "app.example", TaskIDs: []int64{2}})
	if err != nil || repCE.TrackedObjects != 1 {
		t.Fatalf("multi-line Content-Encoding StateTwin got tracked=%d err=%v, want 1", repCE.TrackedObjects, err)
	}
}
