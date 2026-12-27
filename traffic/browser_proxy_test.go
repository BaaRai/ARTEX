package traffic

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestBrowserProxyRequestPreservesUpgradeConnectionHeader(t *testing.T) {
	head := "GET http://app.example.test/ws HTTP/1.1\r\nHost: app.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nProxy-Authorization: Basic x\r\n\r\n"
	req, err := readBrowserProxyRequest(bufio.NewReader(strings.NewReader(head)))
	if err != nil {
		t.Fatal(err)
	}
	got := string(req.head)
	for _, want := range []string{"Connection: Upgrade\r\n", "Upgrade: websocket\r\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("upgrade head missing %q: %q", want, got)
		}
	}
	if strings.Contains(got, "Proxy-Authorization") || strings.Contains(got, "Connection: close") {
		t.Fatalf("upgrade head leaked or forced close: %q", got)
	}
	plain := "GET http://app.example.test/ HTTP/1.1\r\nHost: app.example.test\r\nConnection: keep-alive\r\n\r\n"
	req, err = readBrowserProxyRequest(bufio.NewReader(strings.NewReader(plain)))
	if err != nil {
		t.Fatal(err)
	}
	got = string(req.head)
	if strings.Contains(got, "Connection: keep-alive") || !strings.Contains(got, "Connection: close\r\n") {
		t.Fatalf("plain HTTP connection header = %q, want close", got)
	}
}

func TestBrowserProxyRequestBareUpgradeInjectsConnectionClose(t *testing.T) {
	bareUpgrade := "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nConnection: keep-alive\r\nUpgrade: foo\r\nProxy-Authorization: Basic secret\r\n\r\n"
	req, err := readBrowserProxyRequest(bufio.NewReader(strings.NewReader(bareUpgrade)))
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"head", "originHead"} {
		got := string(req.head)
		if label == "originHead" {
			got = string(req.originHead)
		}
		if !strings.Contains(got, "Connection: close\r\n") {
			t.Fatalf("%s missing Connection: close: %q", label, got)
		}
		if strings.Contains(strings.ToLower(got), "keep-alive") {
			t.Fatalf("%s retained keep-alive: %q", label, got)
		}
		if strings.Contains(strings.ToLower(got), "upgrade:") {
			t.Fatalf("%s retained bare Upgrade header: %q", label, got)
		}
		if strings.Contains(strings.ToLower(got), "proxy-authorization") {
			t.Fatalf("%s leaked Proxy-Authorization: %q", label, got)
		}
	}

	// Mixed Connection: keep-alive, Upgrade with valid Upgrade strips keep-alive
	// and emits only Connection: Upgrade without forcing Connection: close.
	mixed := "GET http://allowed.example/ws HTTP/1.1\r\nHost: allowed.example\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nProxy-Authorization: Basic secret\r\n\r\n"
	req, err = readBrowserProxyRequest(bufio.NewReader(strings.NewReader(mixed)))
	if err != nil {
		t.Fatal(err)
	}
	got := string(req.head)
	if !strings.Contains(got, "Connection: Upgrade\r\n") || !strings.Contains(got, "Upgrade: websocket\r\n") {
		t.Fatalf("mixed upgrade missing canonical headers: %q", got)
	}
	if strings.Contains(strings.ToLower(got), "keep-alive") || strings.Contains(got, "Connection: close") || strings.Contains(got, "Proxy-Authorization") {
		t.Fatalf("mixed upgrade leaked keep-alive/close/auth: %q", got)
	}

	// Empty Upgrade header value must not count as a real upgrade request.
	emptyUpgrade := "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nConnection: Upgrade\r\nUpgrade:   \r\n\r\n"
	req, err = readBrowserProxyRequest(bufio.NewReader(strings.NewReader(emptyUpgrade)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(req.head), "Connection: close\r\n") || strings.Contains(string(req.head), "Connection: Upgrade") {
		t.Fatalf("empty Upgrade value did not fall back to Connection: close: %q", string(req.head))
	}

	// Duplicate Proxy-Authorization or Host headers are rejected, including
	// when the first occurrence has an empty value.
	for _, bad := range []string{
		"GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nProxy-Authorization: Basic a\r\nProxy-Authorization: Basic b\r\n\r\n",
		"GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nProxy-Authorization:\r\nProxy-Authorization: Basic b\r\n\r\n",
		"GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nHost: evil.example\r\n\r\n",
		"GET http://allowed.example/ HTTP/1.1\r\nHost:\r\nHost: evil.example\r\n\r\n",
		"CONNECT allowed.example:443 HTTP/1.1\r\nHost:\r\nHost: evil.example:443\r\n\r\n",
	} {
		if _, err := readBrowserProxyRequest(bufio.NewReader(strings.NewReader(bad))); err == nil {
			t.Fatalf("expected error for malformed request %q", bad)
		}
	}
}

func TestBrowserProxyRequestHostRewriteAndOriginTargets(t *testing.T) {
	// Absolute-form request with a mismatched Host header must forward the
	// approved URI authority as Host in originHead, not the mismatched header.
	mismatched := "GET http://allowed.example:8080/a?x=1 HTTP/1.1\r\nHost: other.example\r\nX-Trace: 1\r\n\r\n"
	req, err := readBrowserProxyRequest(bufio.NewReader(strings.NewReader(mismatched)))
	if err != nil {
		t.Fatal(err)
	}
	origin := string(req.originHead)
	if !strings.HasPrefix(origin, "GET /a?x=1 HTTP/1.1\r\nHost: allowed.example:8080\r\n") {
		t.Fatalf("mismatched absolute-form originHead = %q", origin)
	}
	if strings.Contains(origin, "other.example") {
		t.Fatalf("originHead retained mismatched Host header: %q", origin)
	}
	if !strings.Contains(origin, "X-Trace: 1\r\n") {
		t.Fatalf("originHead dropped non-Host header: %q", origin)
	}

	// Absolute-form request with an empty supplied Host header must emit only
	// a single Host header carrying the URI authority.
	emptyHost := "GET http://allowed.example/a HTTP/1.1\r\nHost:\r\n\r\n"
	req, err = readBrowserProxyRequest(bufio.NewReader(strings.NewReader(emptyHost)))
	if err != nil {
		t.Fatal(err)
	}
	origin = string(req.originHead)
	if strings.Count(strings.ToLower(origin), "\nhost:") != 1 || !strings.Contains(origin, "Host: allowed.example\r\n") {
		t.Fatalf("empty-Host absolute-form originHead = %q", origin)
	}

	// Origin-form request containing "://" in its query string must remain
	// accepted and preserve both its path/query and supplied Host header.
	originQuery := "GET /redirect?url=https://example.test/next HTTP/1.1\r\nHost: allowed.example:8080\r\n\r\n"
	req, err = readBrowserProxyRequest(bufio.NewReader(strings.NewReader(originQuery)))
	if err != nil {
		t.Fatalf("origin-form with URL in query failed: %v", err)
	}
	if req.host != "allowed.example" || req.port != 8080 || req.path != "/redirect?url=https://example.test/next" {
		t.Fatalf("unexpected origin-form parse: host=%q port=%d path=%q", req.host, req.port, req.path)
	}
	origin = string(req.originHead)
	if !strings.HasPrefix(origin, "GET /redirect?url=https://example.test/next HTTP/1.1\r\nHost: allowed.example:8080\r\n") {
		t.Fatalf("origin-form originHead = %q", origin)
	}

	// Asterisk-form OPTIONS request preserves "*" and supplied Host header.
	asterisk := "OPTIONS * HTTP/1.1\r\nHost: allowed.example\r\n\r\n"
	req, err = readBrowserProxyRequest(bufio.NewReader(strings.NewReader(asterisk)))
	if err != nil {
		t.Fatalf("asterisk-form failed: %v", err)
	}
	if req.host != "allowed.example" || req.port != 80 || req.path != "*" {
		t.Fatalf("unexpected asterisk-form parse: host=%q port=%d path=%q", req.host, req.port, req.path)
	}
	if !strings.HasPrefix(string(req.originHead), "OPTIONS * HTTP/1.1\r\nHost: allowed.example\r\n") {
		t.Fatalf("asterisk-form originHead = %q", string(req.originHead))
	}

	// Targets with unsupported schemes are still rejected.
	for _, bad := range []string{
		"GET ftp://allowed.example/file HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
		"GET file:///etc/passwd HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
		"GET ws://allowed.example/ws HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
		"GET javascript:alert(1) HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
	} {
		if _, err := readBrowserProxyRequest(bufio.NewReader(strings.NewReader(bad))); err == nil {
			t.Fatalf("expected error for unsupported scheme request %q", bad)
		}
	}

	// Policy-only proxy rejects an explicit empty Proxy-Authorization even when
	// AllowUnauthenticated is true, and rewrites mismatched absolute-form Host
	// headers before forwarding to the origin.
	var seenHost atomic.Value
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHost.Store(r.Host)
		_, _ = io.WriteString(w, "ok")
	}))
	defer originSrv.Close()
	originAddr := strings.TrimPrefix(originSrv.URL, "http://")

	bp, err := StartBrowserProxy(BrowserProxyConfig{
		TaskID:               "405",
		AllowUnauthenticated: true,
		Dial: func(ctx context.Context, network, target string, open DialFunc) (net.Conn, error) {
			if target == "allowed.example:80" {
				return open(ctx, network, originAddr)
			}
			return nil, fmt.Errorf("denied: %s", target)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer bp.Close()

	// Empty Proxy-Authorization must return 407 even with AllowUnauthenticated.
	conn, err := net.Dial("tcp", bp.Addr())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "GET http://allowed.example/a HTTP/1.1\r\nHost: allowed.example\r\nProxy-Authorization:\r\n\r\n")
	status, _ := bufio.NewReader(conn).ReadString('\n')
	_ = conn.Close()
	if !strings.Contains(status, " 407 ") {
		t.Fatalf("empty Proxy-Authorization status = %q, want 407", status)
	}

	// Mismatched Host on absolute-form request delivers Host: allowed.example to origin.
	conn, err = net.Dial("tcp", bp.Addr())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "GET http://allowed.example/a HTTP/1.1\r\nHost: other.example\r\n\r\n")
	status, _ = bufio.NewReader(conn).ReadString('\n')
	_, _ = io.Copy(io.Discard, conn)
	_ = conn.Close()
	if !strings.Contains(status, " 200 ") {
		t.Fatalf("mismatched Host request status = %q, want 200", status)
	}
	if got, _ := seenHost.Load().(string); got != "allowed.example" {
		t.Fatalf("origin saw Host %q, want allowed.example", got)
	}
}

func TestChromiumBackgroundNoiseFilter(t *testing.T) {
	cases := []struct {
		host, path string
		noise      bool
	}{
		{"clients2.google.com", "/time/1/current?cup2key=x", true},
		{"redirector.gvt1.com", "", true},
		{"www.google.com", "", true},
		{"www.google.com", "/gen_204?x=1", true},
		{"accounts.google.com", "/o/oauth2/v2/auth", false},
		{"app.example.test", "/api/items", false},
		{"www.google.com", "/search?q=target", false},
	}
	for _, tc := range cases {
		if got := IsChromiumBackgroundNoise(tc.host, tc.path); got != tc.noise {
			t.Errorf("IsChromiumBackgroundNoise(%q,%q) = %v, want %v", tc.host, tc.path, got, tc.noise)
		}
	}
}

func TestBrowserProxyTaskScopedCaptureIsolationAndNoiseFilter(t *testing.T) {
	tr, _, _ := startProxy(t)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "ok %s", r.URL.Path)
	}))
	defer target.Close()
	targetAddr := strings.TrimPrefix(target.URL, "https://")

	var mu sync.Mutex
	dialed := []string{}
	makeProxy := func(taskID string) *BrowserProxy {
		t.Helper()
		bp, err := StartBrowserProxy(BrowserProxyConfig{
			Traffic: tr,
			TaskID:  taskID,
			Dial: func(ctx context.Context, network, target string, open DialFunc) (net.Conn, error) {
				mu.Lock()
				dialed = append(dialed, target)
				mu.Unlock()
				if strings.HasPrefix(target, "blocked.example:") {
					return nil, errors.New("egress denied: blocked.example")
				}
				if taskID == "101" && strings.HasPrefix(target, "other-task-only.example:") {
					return nil, errors.New("egress denied: task 101")
				}
				if taskID == "202" && strings.HasPrefix(target, "task101-only.example:") {
					return nil, errors.New("egress denied: task 202")
				}
				if target == "browser-target.test:443" {
					target = targetAddr
				}
				return open(ctx, network, target)
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = bp.Close() })
		return bp
	}
	bp101 := makeProxy("101")
	bp202 := makeProxy("202")
	if !strings.HasPrefix(bp101.AuthURL(), "http://artex-task:") || bp101.URL() == bp101.AuthURL() {
		t.Fatalf("browser proxy auth URL = %q, bare = %q", bp101.AuthURL(), bp101.URL())
	}

	const perTask = 8
	var wg sync.WaitGroup
	errCh := make(chan error, perTask*2)
	for i := 0; i < perTask; i++ {
		for _, tc := range []struct {
			task string
			bp   *BrowserProxy
		}{{"101", bp101}, {"202", bp202}} {
			wg.Add(1)
			go func(i int, taskID string, bp *BrowserProxy) {
				defer wg.Done()
				client := proxyClient(t, tr, bp.AuthURL())
				client.CloseIdleConnections()
				resp, err := client.Get("https://browser-target.test/" + taskID + "/" + fmt.Sprint(i))
				if err != nil {
					errCh <- fmt.Errorf("task %s GET: %w", taskID, err)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != 200 {
					errCh <- fmt.Errorf("task %s status %d", taskID, resp.StatusCode)
				}
			}(i, tc.task, tc.bp)
		}
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	rows, err := tr.DB().Query(`SELECT task_id, url, req_head FROM exchanges e JOIN exchange_bodies b ON b.id=e.id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]int{}
	for rows.Next() {
		var taskID, rawURL, reqHead string
		if err := rows.Scan(&taskID, &rawURL, &reqHead); err != nil {
			t.Fatal(err)
		}
		seen[taskID]++
		u, _ := url.Parse(rawURL)
		if !strings.HasPrefix(u.Path, "/"+taskID+"/") {
			t.Fatalf("cross-talk: task %s got URL %q", taskID, rawURL)
		}
		if strings.Contains(strings.ToLower(reqHead), "proxy-authorization") || strings.Contains(reqHead, "artex-task") {
			t.Fatalf("internal proxy credentials leaked into recorded request: %s", reqHead)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if seen["101"] != perTask || seen["202"] != perTask {
		t.Fatalf("task exchange counts = %v, want 101:%d 202:%d", seen, perTask, perTask)
	}

	// Plain HTTP keep-alive attempts must still never record Proxy-Authorization
	// on any follow-up request.
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "plain-ok")
	}))
	defer plain.Close()
	plainClient := proxyClient(t, tr, bp101.AuthURL())
	for i := 0; i < 3; i++ {
		resp, err := plainClient.Get(fmt.Sprintf("%s/plain/%d", plain.URL, i))
		if err != nil {
			t.Fatalf("plain browser request %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	var leaked int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchange_bodies b JOIN exchanges e ON e.id=b.id
WHERE e.task_id='101' AND e.url LIKE '%/plain/%' AND (lower(b.req_head) LIKE '%proxy-authorization%' OR b.req_head LIKE '%artex-task%')`).Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked != 0 {
		t.Fatalf("%d plain browser exchanges leaked proxy credentials", leaked)
	}
	var plainRows int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE task_id='101' AND url LIKE '%/plain/%'`).Scan(&plainRows); err != nil || plainRows != 3 {
		t.Fatalf("plain browser rows = %d err=%v, want 3", plainRows, err)
	}

	// Background Chromium requests are filtered before dialing/recording.
	before := len(dialed)
	noiseClient := proxyClient(t, tr, bp101.AuthURL())
	resp, err := noiseClient.Get("http://clients2.google.com/time/1/current?cup2key=x")
	if err != nil {
		t.Fatalf("noise request error: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("noise status = %d, want 403", resp.StatusCode)
	}
	mu.Lock()
	afterNoise := len(dialed)
	mu.Unlock()
	if afterNoise != before {
		t.Fatalf("noise request reached policy dial: %v", dialed[before:afterNoise])
	}
	var noiseRows int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE host='clients2.google.com'`).Scan(&noiseRows); err != nil || noiseRows != 0 {
		t.Fatalf("noise exchanges = %d err=%v", noiseRows, err)
	}

	// Without explicit AllowUnauthenticated, a bare URL request is refused.
	bare := proxyClient(t, tr, bp101.URL())
	resp, err = bare.Get("http://example.test/101/bare")
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatal("unauthenticated browser proxy request was accepted by default")
		}
	}

	// A task-scoped proxy rejects another task's signed credentials.
	wrongURL, _ := url.Parse(bp101.URL())
	authURL, _ := url.Parse(bp202.AuthURL())
	wrongURL.User = authURL.User
	wrong := proxyClient(t, tr, wrongURL.String())
	resp, err = wrong.Get("https://browser-target.test/101/wrong-auth")
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatal("task 202 credentials were accepted by task 101 browser proxy")
		}
	}

	// Policy-dial refusal stops the upstream connection before the target.
	var blockedDialed atomic.Bool
	bpBlocked, err := StartBrowserProxy(BrowserProxyConfig{
		Traffic: tr, TaskID: "303",
		Dial: func(ctx context.Context, network, target string, open DialFunc) (net.Conn, error) {
			if strings.HasPrefix(target, "blocked.example:") {
				blockedDialed.Store(true)
				return nil, errors.New("egress denied: blocked.example")
			}
			if target == "browser-target.test:443" {
				target = targetAddr
			}
			return open(ctx, network, target)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer bpBlocked.Close()
	blockedClient := proxyClient(t, tr, bpBlocked.AuthURL())
	resp, err = blockedClient.Get("http://blocked.example/denied")
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatal("policy-denied target returned 200")
		}
	}
	if !blockedDialed.Load() {
		t.Fatal("policy dial was not consulted for blocked.example")
	}
}

func TestBrowserProxyPolicyOnlyModeBlocksRedirectsAndRebinding(t *testing.T) {
	if _, err := StartBrowserProxy(BrowserProxyConfig{TaskID: "404"}); err == nil {
		t.Fatal("StartBrowserProxy without Traffic or Dial must fail")
	}

	var sawAuthHeader atomic.Bool
	plainOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Proxy-Connection") != "" {
			sawAuthHeader.Store(true)
		}
		switch r.URL.Path {
		case "/redir":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/echo":
			body, _ := io.ReadAll(r.Body)
			_, _ = fmt.Fprintf(w, "%s:%s", r.Method, string(body))
		default:
			_, _ = io.WriteString(w, "plain-policy-ok")
		}
	}))
	defer plainOrigin.Close()
	plainAddr := strings.TrimPrefix(plainOrigin.URL, "http://")

	tlsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tls-policy-ok")
	}))
	defer tlsOrigin.Close()
	tlsAddr := strings.TrimPrefix(tlsOrigin.URL, "https://")

	var mu sync.Mutex
	dialTargets := []string{}
	var upstreamOpenCalled atomic.Bool

	bp, err := StartBrowserProxy(BrowserProxyConfig{
		Traffic: nil,
		TaskID:  "404",
		Dial: func(ctx context.Context, network, target string, open DialFunc) (net.Conn, error) {
			mu.Lock()
			dialTargets = append(dialTargets, target)
			mu.Unlock()
			host, _, _ := net.SplitHostPort(target)
			switch host {
			case "100.64.0.1", "fd7a:115c:a1e0::1", "169.254.169.254", "127.0.0.1", "::1":
				return nil, fmt.Errorf("egress denied: %s", host)
			case "unreachable.example":
				return open(ctx, network, "127.0.0.1:1")
			case "allowed.example.com":
				if strings.HasSuffix(target, ":443") {
					return open(ctx, network, tlsAddr)
				}
				return open(ctx, network, plainAddr)
			default:
				return nil, fmt.Errorf("egress denied: unexpected host %s", host)
			}
		},
		UpstreamOpen: func(ctx context.Context, network, addr string) (net.Conn, error) {
			upstreamOpenCalled.Store(true)
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer bp.Close()

	if bp.Recording() {
		t.Fatal("policy-only BrowserProxy reported Recording() == true")
	}
	if !strings.HasPrefix(bp.AuthURL(), "http://artex-task:") || bp.URL() == bp.AuthURL() {
		t.Fatalf("unexpected policy-only URLs: auth=%q bare=%q", bp.AuthURL(), bp.URL())
	}

	makeClient := func(rawProxy string) *http.Client {
		u, err := url.Parse(rawProxy)
		if err != nil {
			t.Fatal(err)
		}
		tr := tlsOrigin.Client().Transport.(*http.Transport).Clone()
		tr.Proxy = http.ProxyURL(u)
		return &http.Client{Transport: tr}
	}

	// Unauthenticated and forged requests are refused with 407 when AllowUnauthenticated is false.
	unauthResp, err := makeClient(bp.URL()).Get("http://allowed.example.com/unauth")
	if err == nil {
		_, _ = io.Copy(io.Discard, unauthResp.Body)
		unauthResp.Body.Close()
		if unauthResp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("unauthenticated status = %d, want 407", unauthResp.StatusCode)
		}
	}
	wrongURL, _ := url.Parse(bp.URL())
	wrongURL.User = url.UserPassword(TaskMarkerUser, "404.wrongsecret")
	wrongResp, err := makeClient(wrongURL.String()).Get("http://allowed.example.com/wrong")
	if err == nil {
		_, _ = io.Copy(io.Discard, wrongResp.Body)
		wrongResp.Body.Close()
		if wrongResp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("wrong-auth status = %d, want 407", wrongResp.StatusCode)
		}
	}

	client := makeClient(bp.AuthURL())

	// Plain HTTP GET and POST to allowed target succeed and strip Proxy-Authorization.
	resp, err := client.Get("http://allowed.example.com/ok")
	if err != nil {
		t.Fatalf("policy-only plain GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "plain-policy-ok" {
		t.Fatalf("plain GET = (%d, %q), want (200, plain-policy-ok)", resp.StatusCode, string(body))
	}
	postResp, err := client.Post("http://allowed.example.com/echo", "text/plain", strings.NewReader("payload"))
	if err != nil {
		t.Fatalf("policy-only POST: %v", err)
	}
	postBody, _ := io.ReadAll(postResp.Body)
	postResp.Body.Close()
	if postResp.StatusCode != 200 || string(postBody) != "POST:payload" {
		t.Fatalf("plain POST = (%d, %q), want (200, POST:payload)", postResp.StatusCode, string(postBody))
	}
	if sawAuthHeader.Load() {
		t.Fatal("policy-only proxy leaked Proxy-Authorization or Proxy-Connection to origin")
	}
	if !upstreamOpenCalled.Load() {
		t.Fatal("policy-only proxy did not invoke configured UpstreamOpen")
	}

	// HTTPS via CONNECT to allowed target succeeds.
	tlsResp, err := client.Get("https://allowed.example.com/tls")
	if err != nil {
		t.Fatalf("policy-only HTTPS GET: %v", err)
	}
	tlsBody, _ := io.ReadAll(tlsResp.Body)
	tlsResp.Body.Close()
	if tlsResp.StatusCode != 200 || string(tlsBody) != "tls-policy-ok" {
		t.Fatalf("HTTPS GET = (%d, %q), want (200, tls-policy-ok)", tlsResp.StatusCode, string(tlsBody))
	}

	// Non-CONNECT https:// absolute-URI request is rejected in policy-only mode.
	rawConn, err := net.Dial("tcp", bp.Addr())
	if err != nil {
		t.Fatal(err)
	}
	authU, _ := url.Parse(bp.AuthURL())
	pass, _ := authU.User.Password()
	_, _ = fmt.Fprintf(rawConn, "GET https://allowed.example.com/raw HTTP/1.1\r\nHost: allowed.example.com\r\nProxy-Authorization: Basic %s\r\n\r\n",
		basicAuthHeader(authU.User.Username(), pass))
	rawStatus, _ := bufio.NewReader(rawConn).ReadString('\n')
	_ = rawConn.Close()
	if !strings.Contains(rawStatus, " 400 ") {
		t.Fatalf("non-CONNECT https:// status line = %q, want 400", rawStatus)
	}

	// Denied targets (management ranges, IMDS, loopback) are refused on both plain HTTP and CONNECT.
	for _, rawTarget := range []string{
		"http://100.64.0.1/secret",
		"http://[fd7a:115c:a1e0::1]/secret",
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:8787/api",
	} {
		r, err := client.Get(rawTarget)
		if err != nil {
			t.Fatalf("plain denied %s transport err: %v", rawTarget, err)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("plain denied %s status = %d, want 403", rawTarget, r.StatusCode)
		}
	}
	for _, rawTarget := range []string{
		"https://100.64.0.1/secret",
		"https://[fd7a:115c:a1e0::1]/secret",
		"https://169.254.169.254/latest/meta-data/",
		"https://127.0.0.1:8787/api",
	} {
		r, err := client.Get(rawTarget)
		if err == nil {
			_, _ = io.Copy(io.Discard, r.Body)
			r.Body.Close()
			t.Fatalf("CONNECT denied %s unexpectedly succeeded with status %d", rawTarget, r.StatusCode)
		}
	}

	// HTTP 302 redirect from an allowed target to IMDS is blocked on the redirect hop.
	redirResp, err := client.Get("http://allowed.example.com/redir")
	if err != nil {
		t.Fatalf("redirect test transport err: %v", err)
	}
	_, _ = io.Copy(io.Discard, redirResp.Body)
	redirResp.Body.Close()
	if redirResp.StatusCode != http.StatusForbidden {
		t.Fatalf("redirect to IMDS status = %d, want 403", redirResp.StatusCode)
	}

	// Policy-allowed target whose upstream TCP connect fails returns 502 Bad Gateway.
	badGW, err := client.Get("http://unreachable.example/down")
	if err != nil {
		t.Fatalf("unreachable target transport err: %v", err)
	}
	_, _ = io.Copy(io.Discard, badGW.Body)
	badGW.Body.Close()
	if badGW.StatusCode != http.StatusBadGateway {
		t.Fatalf("upstream dial error status = %d, want 502", badGW.StatusCode)
	}

	// Background Chromium noise is blocked before Dial is consulted.
	mu.Lock()
	beforeNoise := len(dialTargets)
	mu.Unlock()
	noiseResp, err := client.Get("http://clients2.google.com/time/1/current?cup2key=x")
	if err != nil {
		t.Fatalf("noise request error: %v", err)
	}
	_, _ = io.Copy(io.Discard, noiseResp.Body)
	noiseResp.Body.Close()
	if noiseResp.StatusCode != http.StatusForbidden {
		t.Fatalf("noise status = %d, want 403", noiseResp.StatusCode)
	}
	mu.Lock()
	afterNoise := len(dialTargets)
	mu.Unlock()
	if afterNoise != beforeNoise {
		t.Fatalf("noise request reached policy dial: %v", dialTargets[beforeNoise:afterNoise])
	}
}

func basicAuthHeader(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}
