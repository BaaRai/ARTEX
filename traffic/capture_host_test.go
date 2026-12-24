package traffic

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// TestCaptureChainPlainHTTPPreservesHostOverride exercises the full production
// capture chain (EgressProxy leg 1 -> real Traffic/go-mitmproxy recorder ->
// EgressProxy direct leg -> origin) with a plain-HTTP IP URL and a Host header
// override (#2115).
func TestCaptureChainPlainHTTPPreservesHostOverride(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if len(body) > 0 {
			_, _ = fmt.Fprintf(w, "origin-host=%s path=%s body=%s", r.Host, r.URL.RequestURI(), body)
			return
		}
		_, _ = fmt.Fprintf(w, "origin-host=%s path=%s", r.Host, r.URL.RequestURI())
	}))
	defer origin.Close()
	originHostPort := strings.TrimPrefix(origin.URL, "http://")

	tr, _, proxyURL := startProxy(t)
	recorderAddr := strings.TrimPrefix(proxyURL, "http://")

	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	logger := sandbox.NewEgressLogger("42", logFile, io.Discard)
	t.Cleanup(func() { logger.Close() })
	pol, err := sandbox.NewEgressPolicy("42", nil, []string{"127.0.0.1/32"}, logger)
	if err != nil {
		t.Fatal(err)
	}

	startEP := func(ep *sandbox.EgressProxy) string {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- ep.ListenAndServe(ctx, addr, "") }()
		t.Cleanup(func() {
			cancel()
			_ = ep.Close()
			<-errCh
		})
		deadline := time.Now().Add(3 * time.Second)
		for {
			c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
			if err == nil {
				_ = c.Close()
				return addr
			}
			if time.Now().After(deadline) {
				t.Fatalf("egress proxy %s did not listen: %v", addr, err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	direct := sandbox.NewEgressProxy(pol)
	direct.LogPrefix = "capture-"
	directAddr := startEP(direct)
	_, directPortStr, _ := net.SplitHostPort(directAddr)
	directPort, _ := strconv.Atoi(directPortStr)

	leg1 := sandbox.NewEgressProxy(pol)
	leg1.Capture = &sandbox.CaptureChain{
		Upstream:   recorderAddr,
		DirectPort: directPort,
		Token:      tr.CaptureToken(),
		TaskID:     "42",
	}
	leg1Addr := startEP(leg1)

	c, err := net.DialTimeout("tcp", leg1Addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(c, "GET http://%s/vhost-probe HTTP/1.1\r\nHost: app.example.test\r\nConnection: close\r\n\r\n", originHostPort); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("GET via capture chain: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "origin-host=app.example.test path=/vhost-probe" {
		t.Fatalf("response = %d %q, want 200 origin-host=app.example.test path=/vhost-probe", resp.StatusCode, body)
	}

	// Verify the recorder stored the exchange with task attribution and the overridden Host header.
	var recordedID, reqHead string
	waitFor(t, "recorded vhost exchange", func() bool {
		err := tr.DB().QueryRow(`
			SELECT e.id, b.req_head
			FROM exchanges e
			JOIN exchange_bodies b ON b.id = e.id
			WHERE e.task_id = '42' AND e.url LIKE '%/vhost-probe%'
		`).Scan(&recordedID, &reqHead)
		return err == nil && recordedID != ""
	})
	if !strings.Contains(reqHead, "Host: app.example.test\n") {
		t.Fatalf("recorded req_head missing overridden Host:\n%s", reqHead)
	}

	// POST with a request body and Host override also preserves both Host and body.
	cPost, err := net.DialTimeout("tcp", leg1Addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cPost.Close()
	_ = cPost.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(cPost, "POST http://%s/vhost-post HTTP/1.1\r\nHost: api.example.test\r\nContent-Length: 9\r\nConnection: close\r\n\r\nkey=value", originHostPort); err != nil {
		t.Fatal(err)
	}
	postResp, err := http.ReadResponse(bufio.NewReader(cPost), nil)
	if err != nil {
		t.Fatalf("POST via capture chain: %v", err)
	}
	postBody, _ := io.ReadAll(postResp.Body)
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK || string(postBody) != "origin-host=api.example.test path=/vhost-post body=key=value" {
		t.Fatalf("POST response = %d %q", postResp.StatusCode, postBody)
	}
	var postHead string
	waitFor(t, "recorded vhost POST exchange", func() bool {
		err := tr.DB().QueryRow(`
			SELECT b.req_head
			FROM exchanges e
			JOIN exchange_bodies b ON b.id = e.id
			WHERE e.task_id = '42' AND e.url LIKE '%/vhost-post%'
		`).Scan(&postHead)
		return err == nil && postHead != ""
	})
	if !strings.Contains(postHead, "Host: api.example.test\n") {
		t.Fatalf("recorded POST req_head missing overridden Host:\n%s", postHead)
	}
}
