package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"testing"
)

type wireFraming struct {
	name, head string
	body       []byte
}

// wireFramings frames one JSON payload the ways a raw_http recording can hold it.
func wireFramings(payload string) []wireFraming {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(payload))
	_ = zw.Close()
	chunk := func(b []byte) []byte { return []byte(fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(b), b)) }
	return []wireFraming{
		{"plain", "", []byte(payload)},
		{"gzip", "Content-Encoding: gzip\r\n", gz.Bytes()},
		{"chunked", "Transfer-Encoding: chunked\r\n", chunk([]byte(payload))},
		{"chunked_gzip", "Transfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n", chunk(gz.Bytes())},
		{"chunked_head_plain_body", "Transfer-Encoding: chunked\r\n", []byte(payload)},
		{"two_content_encoding_lines", "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n", gz.Bytes()},
	}
}

func seedWireFramed(t *testing.T, tr *Traffic, method, rawURL, token, reqBody, respHead string, respBody []byte) {
	t.Helper()
	if _, err := tr.RecordWireExchange(WireExchange{
		TaskID: "1", Method: method, URL: rawURL,
		RequestHead:  []byte(method + " / HTTP/1.1\r\nAuthorization: Bearer " + token + "\r\n\r\n"),
		RequestBody:  []byte(reqBody),
		ResponseHead: []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" + respHead + "\r\n"),
		ResponseBody: respBody,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestObjectFlowDecodesWireResponse(t *testing.T) {
	for _, f := range wireFramings(`{"order_id":"ord_88421","status":"created"}`) {
		t.Run(f.name, func(t *testing.T) {
			tr, _ := openTraffic(t)
			seedWireFramed(t, tr, "POST", "https://api.shop.test/v1/orders", "alice", `{"item":"laptop"}`, f.head, f.body)
			seedWireFramed(t, tr, "GET", "https://api.shop.test/v1/orders/ord_88421", "bob", "", "", []byte(`{"ok":true}`))
			rep, err := tr.ObjectFlow(context.Background(), "shop.test", 20)
			if err != nil {
				t.Fatal(err)
			}
			if len(rep.Candidates) != 1 || rep.Candidates[0].IDField != "order_id" {
				t.Fatalf("tracked=%d candidates=%+v, want one for order_id", rep.TrackedObjectIDs, rep.Candidates)
			}
		})
	}
}

func TestAISurfaceDecodesWireResponse(t *testing.T) {
	for _, f := range wireFramings(`{"choices":[{"message":{"role":"assistant","content":"hi"}}]}`) {
		t.Run(f.name, func(t *testing.T) {
			tr, _ := openTraffic(t)
			seedWireFramed(t, tr, "POST", "https://app.test/v1/run", "alice", `{"q":"hi"}`, f.head, f.body)
			rep, err := tr.AISurface(context.Background(), "app.test", 20)
			if err != nil {
				t.Fatal(err)
			}
			if len(rep.Endpoints) != 1 {
				t.Fatalf("scanned=%d endpoints=%+v, want /v1/run", rep.Scanned, rep.Endpoints)
			}
		})
	}
}
