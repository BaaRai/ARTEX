package wire

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBuildRequestIPv6HostHeader(t *testing.T) {
	head, _, _, err := (RawHTTPRequest{URL: "http://[::1]:8080/a"}).BuildRequest()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(head), "Host: [::1]:8080\r\n") {
		t.Fatalf("head = %q", head)
	}
	head, _, _, err = (RawHTTPRequest{URL: "http://[::1]/"}).BuildRequest()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(head), "Host: [::1]\r\n") {
		t.Fatalf("head = %q", head)
	}
}

func TestRawHTTPInterimResponseAndFraming(t *testing.T) {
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
		defer conn.Close()
		_, _ = io.ReadAll(conn)
		_, _ = io.WriteString(conn, "HTTP/1.1 103 Early Hints\r\nLink: </style.css>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	}()
	res, err := DoRawHTTP(context.Background(), RawHTTPRequest{URL: "http://" + ln.Addr().String() + "/"}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 200 || string(res.Body) != "ok" || strings.Contains(string(res.ResponseHead), "Early Hints") {
		t.Fatalf("response = %+v head=%q", res, res.ResponseHead)
	}

	if _, sep := findHeadEnd([]byte("HTTP/1.1 200 OK\nContent-Length: 6\n\nok\r\n\r\n")); sep != 2 {
		t.Fatalf("findHeadEnd chose sep=%d, want earliest LF delimiter", sep)
	}
	res, err = parseRawResponse([]byte("HTTP/1.1 200 OK\nContent-Length: 6\n\nok\r\n\r\n"), "GET")
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Body) != "ok\r\n\r\n" || res.Truncated {
		t.Fatalf("LF response = %+v body=%q", res, res.Body)
	}

	conflict := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nok")
	res, err = parseRawResponse(conflict, "GET")
	if err == nil || !strings.Contains(err.Error(), "conflicting Content-Length") || len(res.ResponseHead) == 0 {
		t.Fatalf("conflicting CL: res=%+v err=%v", res, err)
	}
	if fr := framingForResponse("GET", 200, []Header{{Name: "Transfer-Encoding", Value: "gzip"}, {Name: "Content-Length", Value: "1"}}); fr.kind != framingEOF || fr.err != nil {
		t.Fatalf("TE precedence framing = %+v", fr)
	}
	if fr := framingForResponse("GET", 200, []Header{{Name: "Transfer-Encoding", Value: "gzip, chunked"}}); fr.kind != framingChunked {
		t.Fatalf("final chunked framing = %+v", fr)
	}
	if chunkedComplete([]byte("-1\r\nx\r\n")) || chunkedComplete([]byte("7fffffffffffffff\r\n")) {
		t.Fatal("malformed chunk sizes accepted")
	}
	if !chunkedComplete([]byte("5\r\nhello\r\n0\r\n\r\n")) {
		t.Fatal("valid chunked body rejected")
	}
	substringOnly := []byte("8\r\n0\r\n\r\nabc")
	if chunkedComplete(substringOnly) {
		t.Fatal("last-chunk marker inside chunk data accepted as complete")
	}
	res, err = parseRawResponse(append([]byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"), substringOnly...), "GET")
	if err != nil || !res.Truncated {
		t.Fatalf("incomplete chunk framing = %+v err=%v", res, err)
	}
}

func TestRawHTTPTimeoutBeforeDialAndCancelInterrupts(t *testing.T) {
	if _, err := DoRawHTTP(context.Background(), RawHTTPRequest{URL: "http://app.example.test/", TimeoutMS: 25}, func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("dial timeout error = %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); _, _ = io.Copy(io.Discard, c); time.Sleep(5 * time.Second) }(conn)
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	start := time.Now()
	_, err = DoRawHTTP(ctx, RawHTTPRequest{URL: "http://" + ln.Addr().String() + "/", TimeoutMS: 5000}, (&net.Dialer{}).DialContext)
	if err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("canceled RawHTTP err=%v elapsed=%s", err, time.Since(start))
	}
}

func TestRaceLastByteRejectsInvalidShapeBeforeDial(t *testing.T) {
	var calls atomic.Int32
	dial := func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("unexpected dial")
	}
	if _, err := RaceHTTP(context.Background(), RaceHTTPRequest{}, dial); err == nil || calls.Load() != 0 {
		t.Fatalf("empty race err=%v calls=%d", err, calls.Load())
	}
	single := RawHTTPRequest{URL: "http://127.0.0.1:1/"}
	_, err := RaceHTTP(context.Background(), RaceHTTPRequest{Single: &single, Count: 1}, dial)
	if err == nil || !strings.Contains(err.Error(), "count must be 2..32") || calls.Load() != 0 {
		t.Fatalf("count 1 err=%v calls=%d", err, calls.Load())
	}
}

func TestRaceH2RejectsFlowWindowAndTLSOptionsBeforeDial(t *testing.T) {
	var calls atomic.Int32
	dial := func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("unexpected dial")
	}
	big := strings.Repeat("x", 40000)
	over := RaceHTTPRequest{Mode: ModeH2SinglePacket, Requests: []RawHTTPRequest{
		{Method: "POST", URL: "https://app.example.test/a", Body: []byte(big)},
		{Method: "POST", URL: "https://app.example.test/b", Body: []byte(big)},
	}}
	if _, err := RaceHTTP(context.Background(), over, dial); err == nil || !strings.Contains(err.Error(), "last_byte_h1") || calls.Load() != 0 {
		t.Fatalf("flow window err=%v calls=%d", err, calls.Load())
	}
	roots := x509.NewCertPool()
	mismatch := RaceHTTPRequest{Mode: ModeH2SinglePacket, Requests: []RawHTTPRequest{
		{Method: "GET", URL: "https://app.example.test/a", TLSRootCAs: roots},
		{Method: "GET", URL: "https://app.example.test/b", TLSRootCAs: x509.NewCertPool()},
	}}
	if _, err := RaceHTTP(context.Background(), mismatch, dial); err == nil || !strings.Contains(err.Error(), "TLS") || calls.Load() != 0 {
		t.Fatalf("TLS mismatch err=%v calls=%d", err, calls.Load())
	}
}

func TestRaceH2LargeResponsesReceiveFlowControlCredit(t *testing.T) {
	body := strings.Repeat("z", 200000)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	reqs := []RawHTTPRequest{
		{Method: "GET", URL: srv.URL + "/one", TLSRootCAs: roots, TimeoutMS: 5000},
		{Method: "GET", URL: srv.URL + "/two", TLSRootCAs: roots, TimeoutMS: 5000},
	}
	res, err := RaceHTTP(context.Background(), RaceHTTPRequest{Requests: reqs, Mode: ModeH2SinglePacket}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Attempts) != 2 {
		t.Fatalf("attempts = %d", len(res.Attempts))
	}
	for i, a := range res.Attempts {
		if a.StatusCode != 200 || a.Error != "" || len(a.Body) != len(body) {
			t.Fatalf("attempt %d status=%d err=%q body=%d want=%d", i, a.StatusCode, a.Error, len(a.Body), len(body))
		}
	}
	if fmt.Sprint(res.StatusDistribution[200]) != "2" {
		t.Fatalf("summary = %+v", res)
	}
}
