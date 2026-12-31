package traffic

import (
	"net/http"
	"testing"
)

func TestAccessDechunkReadsAllTransferEncodingLines(t *testing.T) {
	headers := []HARHeader{
		{Name: "Transfer-Encoding", Value: "identity"},
		{Name: "Transfer-Encoding", Value: "chunked"},
	}
	got := accessDechunk(headers, []byte("5\r\nhello\r\n0\r\n\r\n"))
	if string(got) != "hello" {
		t.Fatalf("multi-line TE accessDechunk = %q, want %q", got, "hello")
	}

	// Token matching must not treat non-chunked coding names as chunked.
	notChunked := []HARHeader{{Name: "Transfer-Encoding", Value: "x-chunked"}}
	raw := []byte("5\r\nhello\r\n0\r\n\r\n")
	if got := accessDechunk(notChunked, raw); string(got) != string(raw) {
		t.Fatalf("non-chunked TE accessDechunk = %q, want raw %q", got, raw)
	}

	// Terminating zero-length chunk with chunk extension (RFC 9112 §7.1.1).
	if got := accessDechunk([]HARHeader{{Name: "Transfer-Encoding", Value: "chunked"}}, []byte("0;ext=1\r\n\r\n")); len(got) != 0 {
		t.Fatalf("zero chunk with ext accessDechunk = %q, want empty", got)
	}

	tr, _ := openTraffic(t)
	seedStateExchange(t, tr, "1", "POST", "https://app.example/v1/orders",
		http.Header{"Content-Type": {"application/json"}}, []byte(`{}`), 201,
		http.Header{"Content-Type": {"application/json"}, "Transfer-Encoding": {"identity", "chunked"}},
		[]byte(`20`+"\r\n"+`{"id":"ord_88","status":"draft"}`+"\r\n0\r\n\r\n"))
	rep, err := tr.StateTwin(t.Context(), StateTwinOptions{Host: "app.example", TaskIDs: []int64{1}})
	if err != nil || rep.TrackedObjects != 1 {
		t.Fatalf("multi-line TE StateTwin got tracked=%d err=%v, want 1", rep.TrackedObjects, err)
	}
}
