package wire

import (
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBuildRequestRawWirePreservesEveryByte(t *testing.T) {
	raw := "POST /one HTTP/1.1\n" +
		"Host: internal.router\n" +
		"Content-Length: 4\n" +
		"Content-Length: 9\n" +
		"Transfer-Encoding\t: chunked\n" +
		"X-Obf: a\x0bb\x0cc\n" +
		"\n" +
		"body"
	req := RawHTTPRequest{URL: "http://127.0.0.1:8080/ignored", RawWire: []byte(raw)}
	head, body, ti, err := req.BuildRequest()
	if err != nil {
		t.Fatal(err)
	}
	if string(head)+string(body) != raw {
		t.Fatalf("wire bytes changed:\n got %q\nwant %q", string(head)+string(body), raw)
	}
	if ti.host != "127.0.0.1" || ti.port != 8080 {
		t.Fatalf("target = %+v", ti)
	}
	if got := requestMethodForWire(req, head); got != "POST" {
		t.Fatalf("method = %q, want POST", got)
	}
}

func TestBuildRequestAmbiguousFramingStructured(t *testing.T) {
	req := RawHTTPRequest{
		Method: "POST", URL: "http://app.example.test:8080/x",
		AllowAmbiguousFraming: true,
		Headers: []Header{
			{Name: "Content-Length", Value: "4"},
			{Name: "Content-Length", Value: "9"},
			{Name: "Transfer-Encoding\t", Value: "chunked"},
			{Name: "X-Space ", Value: "keep"},
		},
		Body: []byte("body"),
	}
	head, body, _, err := req.BuildRequest()
	if err != nil {
		t.Fatal(err)
	}
	want := "POST /x HTTP/1.1\r\n" +
		"Content-Length: 4\r\n" +
		"Content-Length: 9\r\n" +
		"Transfer-Encoding\t: chunked\r\n" +
		"X-Space : keep\r\n" +
		"Host: app.example.test:8080\r\n" +
		"\r\n"
	if string(head) != want || string(body) != "body" {
		t.Fatalf("head=%q body=%q", head, body)
	}
}

func TestDoRawHTTPRawWireSendsExactBytesAndAllowsVHost(t *testing.T) {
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
	raw := "POST /x HTTP/1.1\nHost: internal.router\nTransfer-Encoding\t: chunked\nContent-Length: 3\nContent-Length: 9\n\nabc"
	req := RawHTTPRequest{
		URL:     "http://" + ln.Addr().String() + "/x",
		RawWire: []byte(raw),
	}
	res, err := DoRawHTTP(context.Background(), req, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 200 || string(res.Body) != "ok" {
		t.Fatalf("response = %+v", res)
	}
	if got := string(<-received); got != raw {
		t.Fatalf("server received %q, want exact raw_wire %q", got, raw)
	}
}

func TestDoRawHTTPSequencePipelinedOnOneConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	conns := 0
	base := "http://" + ln.Addr().String()
	reqs := []RawHTTPRequest{
		{URL: base + "/one", RawWire: []byte("GET /one HTTP/1.1\r\nHost: internal.router\r\n\r\n")},
		{URL: base + "/two", Method: "GET", Headers: []Header{{Name: "Connection", Value: "keep-alive"}}},
	}
	want := "GET /one HTTP/1.1\r\nHost: internal.router\r\n\r\n" +
		"GET /two HTTP/1.1\r\nConnection: keep-alive\r\nHost: " + ln.Addr().String() + "\r\n\r\n"
	type wireRead struct {
		data []byte
		err  error
	}
	got := make(chan wireRead, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		mu.Lock()
		conns++
		mu.Unlock()
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, len(want))
		_, rerr := io.ReadFull(conn, buf)
		got <- wireRead{data: buf, err: rerr}
		// Both responses arrive in one write; the second is chunked.
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none"+
			"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n3\r\ntwo\r\n0\r\n\r\n")
		<-time.After(200 * time.Millisecond)
	}()
	results, err := DoRawHTTPSequence(context.Background(), reqs, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("results = %+v", results)
	}
	if results[0].StatusCode != 200 || string(results[0].Body) != "one" {
		t.Fatalf("response 0 = %+v body=%q", results[0], results[0].Body)
	}
	if results[1].StatusCode != 201 || string(results[1].Body) != "3\r\ntwo\r\n0\r\n\r\n" {
		t.Fatalf("response 1 = %+v body=%q", results[1], results[1].Body)
	}
	read := <-got
	if read.err != nil {
		t.Fatalf("server read sequence: %v", read.err)
	}
	if all := string(read.data); all != want {
		t.Fatalf("server received %q, want %q", all, want)
	}
	mu.Lock()
	defer mu.Unlock()
	if conns != 1 {
		t.Fatalf("connections = %d, want 1", conns)
	}
}

func TestDoRawHTTPSequenceRejectsDifferentTargets(t *testing.T) {
	calls := 0
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls++
		return nil, io.EOF
	}
	reqs := []RawHTTPRequest{
		{URL: "http://a.example.test:8080/one"},
		{URL: "http://b.example.test:8080/two"},
	}
	if _, err := DoRawHTTPSequence(context.Background(), reqs, dial); err == nil || !strings.Contains(err.Error(), "pinned to") {
		t.Fatalf("err = %v", err)
	}
	if err := ValidateRawSequence(reqs); err == nil || !strings.Contains(err.Error(), "pinned to") {
		t.Fatalf("ValidateRawSequence err = %v", err)
	}
	if calls != 0 {
		t.Fatalf("dialed %d times before target check", calls)
	}
	if _, err := DoRawHTTPSequence(context.Background(), make([]RawHTTPRequest, MaxRawSequence+1), dial); err == nil {
		t.Fatal("accepted a sequence longer than MaxRawSequence")
	}
}

func TestDoRawHTTPTimeoutOnCloseDelimitedResponseIsTruncated(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		tmp := make([]byte, 4096)
		_, _ = conn.Read(tmp)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\npartial")
		<-time.After(400 * time.Millisecond)
		_ = conn.Close()
	}()
	req := RawHTTPRequest{URL: "http://" + ln.Addr().String() + "/", TimeoutMS: 100}
	res, err := DoRawHTTP(context.Background(), req, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatalf("DoRawHTTP err = %v", err)
	}
	if res.StatusCode != 200 || !res.Truncated || string(res.Body) != "partial" {
		t.Fatalf("timeout close-delimited response = %+v body=%q", res, res.Body)
	}
}
