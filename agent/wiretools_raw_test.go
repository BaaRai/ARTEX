package agent

import (
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

func TestRawHTTPToolRawWireSequenceRecordsEveryResponse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		var buf []byte
		tmp := make([]byte, 4096)
		for !strings.Contains(string(buf), "/two") {
			n, err := conn.Read(tmp)
			if n > 0 {
				buf = append(buf, tmp[:n]...)
			}
			if err != nil {
				break
			}
		}
		got <- buf
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none"+
			"HTTP/1.1 201 Created\r\nContent-Length: 3\r\n\r\ntwo")
		<-time.After(150 * time.Millisecond)
	}()

	rec := &fakeWireRecorder{}
	ctx := wireTestContext("7", []string{"127.0.0.1/32"}, rec)
	base := "http://" + ln.Addr().String()
	rawOne := "GET /one HTTP/1.1\r\nHost: internal.router\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"
	rawTwo := "GET /two HTTP/1.1\r\nHost: internal.router\r\n\r\n"
	in, _ := json.Marshal(map[string]any{
		"requests": []map[string]any{
			{"url": base + "/one", "raw_wire": rawOne},
			{"url": base + "/two", "raw_wire": rawTwo},
		},
	})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, in, &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("RawHTTP sequence failed: err=%v res=%s", err, res.Flatten())
	}
	var out struct {
		Count     int `json:"count"`
		Responses []struct {
			Status     int    `json:"status"`
			Body       string `json:"body"`
			ExchangeID string `json:"exchange_id"`
		} `json:"responses"`
		ExchangeIDs []string `json:"exchange_ids"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("output not JSON: %q (%v)", res.Flatten(), err)
	}
	if out.Count != 2 || len(out.Responses) != 2 || len(out.ExchangeIDs) != 2 {
		t.Fatalf("summary = %+v", out)
	}
	if out.Responses[0].Status != 200 || out.Responses[0].Body != "one" || out.Responses[1].Status != 201 || out.Responses[1].Body != "two" {
		t.Fatalf("responses = %+v", out.Responses)
	}
	if len(rec.exchanges) != 2 || rec.exchanges[0].URL != base+"/one" || rec.exchanges[1].URL != base+"/two" {
		t.Fatalf("recorded = %+v", rec.exchanges)
	}
	if !strings.Contains(string(rec.exchanges[0].RequestHead), "Host: internal.router\r\n") || rec.exchanges[0].Method != "GET" {
		t.Fatalf("recorded first request = %+v head=%q", rec.exchanges[0], rec.exchanges[0].RequestHead)
	}
	if gotBytes := string(<-got); gotBytes != rawOne+rawTwo {
		t.Fatalf("server received %q, want %q", gotBytes, rawOne+rawTwo)
	}
}

func TestRawHTTPToolRawWireSendsObfuscatedPathVerbatim(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	received := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		data, _ := io.ReadAll(conn)
		received <- data
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	}()
	rec := &fakeWireRecorder{}
	ctx := wireTestContext("7", []string{"127.0.0.1/32"}, rec)
	raw := "GET /weird%%32%65 HTTP/1.1\nHost: internal.router\nTransfer-Encoding\t: chunked\n\n"
	in, _ := json.Marshal(map[string]any{
		"url":      "http://" + ln.Addr().String() + "/weird",
		"raw_wire": raw,
	})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, in, &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("RawHTTP raw_wire failed: err=%v res=%s", err, res.Flatten())
	}
	if got := string(<-received); got != raw {
		t.Fatalf("server received %q, want %q", got, raw)
	}
	if len(rec.exchanges) != 1 || rec.exchanges[0].Method != "GET" {
		t.Fatalf("recorded = %+v", rec.exchanges)
	}
}

func TestRawHTTPToolRejectsOversizedSequence(t *testing.T) {
	rec := &fakeWireRecorder{}
	ctx := wireTestContext("7", []string{"127.0.0.1/32"}, rec)
	requests := make([]map[string]any, 5)
	for i := range requests {
		requests[i] = map[string]any{"url": "http://127.0.0.1:1/x", "method": "GET"}
	}
	in, _ := json.Marshal(map[string]any{"requests": requests})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, in, &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "1..4") || len(rec.exchanges) != 0 {
		t.Fatalf("result = isError=%v %s rec=%d", res.IsError, res.Flatten(), len(rec.exchanges))
	}
}
