package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// policySHA256AExample is sha256 of {"domains":["a.example"],"cidrs":[],"deny":[]}.
const policySHA256AExample = "2a913e9556e39687bc2c5d140f54908764d234533ab69ab74bd642f2ff63d26a"

var proxyIDRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

// freePort returns a TCP port nothing listens on right now.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// holdPort listens on a port for the rest of the test and returns it.
func holdPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().(*net.TCPAddr).Port
}

func envFrom(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// lifecycleLines decodes every line of the audit file as a generic object
// after checking its ts is RFC 3339, and drops ts so the rest compares exactly.
func lifecycleLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("decode %q: %v", l, err)
		}
		ts, _ := m["ts"].(string)
		if _, err := time.Parse(time.RFC3339Nano, ts); err != nil {
			t.Fatalf("ts %q: %v", ts, err)
		}
		delete(m, "ts")
		out = append(out, m)
	}
	return out
}

func sameRecord(got, want map[string]any) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

// wantStart is the proxy_start record the test environments produce.
func wantStart(proxy string) map[string]any {
	return map[string]any{
		"task_id": "t-main", "event": "proxy_start", "proxy": proxy, "seq": float64(1),
		"domains": float64(1), "cidrs": float64(0), "never": float64(1), "deny": float64(0),
		"policy_sha256": policySHA256AExample,
	}
}

func baseEnv(logPath string, httpPort, socksPort int) map[string]string {
	return map[string]string{
		"ARTEX_TASK_ID":         "t-main",
		"ARTEX_SCOPE_DOMAINS":   "a.example",
		"ARTEX_NEVER_CIDRS":     "127.0.0.0/8",
		"ARTEX_PROXY_PORT":      strconv.Itoa(httpPort),
		"ARTEX_SOCKS_PORT":      strconv.Itoa(socksPort),
		"ARTEX_EGRESS_LOG_PATH": logPath,
	}
}

// TestRunShutdownWritesStartAndStop: a proxy that serves and is then asked to
// stop writes proxy_start (counts and fingerprint, no names) and then
// proxy_stop with reason shutdown, under one proxy id, seq 1 and 2.
func TestRunShutdownWritesStartAndStop(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "egress.jsonl")
	httpPort, socksPort := freePort(t), freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, envFrom(baseEnv(logPath, httpPort, socksPort)), io.Discard) }()

	deadline := time.Now().Add(10 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), time.Second)
		if err == nil {
			_ = c.Close()
			break
		}
		select {
		case err := <-done:
			t.Fatalf("run returned %v before serving", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("socks5 port %d never accepted: %v", socksPort, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run after shutdown = %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not return after shutdown")
	}

	recs := lifecycleLines(t, logPath)
	if len(recs) != 2 {
		t.Fatalf("records = %d, want 2: %v", len(recs), recs)
	}
	proxy, _ := recs[0]["proxy"].(string)
	if !proxyIDRe.MatchString(proxy) {
		t.Fatalf("proxy id %q, want 16 hex digits", proxy)
	}
	if !sameRecord(recs[0], wantStart(proxy)) {
		t.Fatalf("start = %v, want %v", recs[0], wantStart(proxy))
	}
	wantStop := map[string]any{"task_id": "t-main", "event": "proxy_stop", "proxy": proxy, "seq": float64(2), "reason": "shutdown"}
	if !sameRecord(recs[1], wantStop) {
		t.Fatalf("stop = %v, want %v", recs[1], wantStop)
	}
}

// TestRunListenerErrorWritesStop is the failure twin: the HTTP port is taken,
// so run returns the listen error, and the audit log still closes the
// proxy_start with a proxy_stop whose reason is listener_error.
func TestRunListenerErrorWritesStop(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "egress.jsonl")
	httpPort := holdPort(t)
	err := run(context.Background(), envFrom(baseEnv(logPath, httpPort, freePort(t))), io.Discard)
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("run err = %v, want EADDRINUSE", err)
	}
	if want := fmt.Sprintf("failed: listen http proxy :%d: listen tcp :%d: bind: address already in use", httpPort, httpPort); err.Error() != want {
		t.Fatalf("run err = %q, want %q", err.Error(), want)
	}
	recs := lifecycleLines(t, logPath)
	if len(recs) != 2 {
		t.Fatalf("records = %d, want 2: %v", len(recs), recs)
	}
	proxy, _ := recs[0]["proxy"].(string)
	if !sameRecord(recs[0], wantStart(proxy)) {
		t.Fatalf("start = %v, want %v", recs[0], wantStart(proxy))
	}
	wantStop := map[string]any{"task_id": "t-main", "event": "proxy_stop", "proxy": proxy, "seq": float64(2), "reason": "listener_error"}
	if !sameRecord(recs[1], wantStop) {
		t.Fatalf("stop = %v, want %v", recs[1], wantStop)
	}
}

// TestRunCaptureDirectLegErrorWritesStop: the capture direct leg's port is
// taken; run used to exit from that goroutine without a stop record. It now
// returns the direct leg's error and writes proxy_stop listener_error.
func TestRunCaptureDirectLegErrorWritesStop(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "egress.jsonl")
	directPort := holdPort(t)
	env := baseEnv(logPath, freePort(t), freePort(t))
	env[sandbox.EnvCaptureUpstream] = "127.0.0.1:9"
	env[sandbox.EnvCaptureToken] = "TESTCAPTURETOKEN"
	env["ARTEX_CAPTURE_DIRECT_PORT"] = strconv.Itoa(directPort)
	done := make(chan error, 1)
	go func() { done <- run(context.Background(), envFrom(env), io.Discard) }()
	var err error
	select {
	case err = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("run did not return after the direct leg failed")
	}
	if want := fmt.Sprintf("capture direct leg failed: listen http proxy :%d: listen tcp :%d: bind: address already in use", directPort, directPort); err == nil || err.Error() != want {
		t.Fatalf("run err = %v, want %q", err, want)
	}
	recs := lifecycleLines(t, logPath)
	if len(recs) != 2 {
		t.Fatalf("records = %d, want 2: %v", len(recs), recs)
	}
	proxy, _ := recs[0]["proxy"].(string)
	if !sameRecord(recs[0], wantStart(proxy)) {
		t.Fatalf("start = %v, want %v", recs[0], wantStart(proxy))
	}
	wantStop := map[string]any{"task_id": "t-main", "event": "proxy_stop", "proxy": proxy, "seq": float64(2), "reason": "listener_error"}
	if !sameRecord(recs[1], wantStop) {
		t.Fatalf("stop = %v, want %v", recs[1], wantStop)
	}
}
