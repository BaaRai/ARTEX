package traffic

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// fakeDirectLeg stands in for a sandbox egress proxy's direct leg: it accepts
// CONNECT only, records the target, and opens it through routes (name:port ->
// the test server's real address). An unknown target is refused, as the
// policy refuses one.
type fakeDirectLeg struct {
	ln     net.Listener
	routes map[string]string
	mu     sync.Mutex
	seen   []string
}

func startDirectLeg(t *testing.T, routes map[string]string) *fakeDirectLeg {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &fakeDirectLeg{ln: ln, routes: routes}
	srv := &http.Server{Handler: d}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return d
}

func (d *fakeDirectLeg) port() int {
	return d.ln.Addr().(*net.TCPAddr).Port
}

func (d *fakeDirectLeg) targets() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.seen...)
}

func (d *fakeDirectLeg) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	d.seen = append(d.seen, r.Method+" "+r.Host)
	d.mu.Unlock()
	addr, ok := d.routes[r.Host]
	if r.Method != http.MethodConnect || !ok {
		http.Error(w, "egress denied", http.StatusForbidden)
		return
	}
	up, err := net.Dial("tcp", addr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer up.Close()
	c, buf, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	go func() { _, _ = io.Copy(up, buf); up.(*net.TCPConn).CloseWrite() }()
	_, _ = io.Copy(c, up)
}

// markerURL is the proxy URL a sandbox egress proxy uses: the capture marker
// naming its direct leg's port, with tr's capture token.
func markerURL(tr *Traffic, proxyURL string, port int) string {
	u, _ := url.Parse(proxyURL)
	u.User = url.UserPassword(CaptureMarkerUser, strconv.Itoa(port)+":"+tr.CaptureToken())
	return u.String()
}

func TestCaptureMarkerMatchesSandbox(t *testing.T) {
	if CaptureMarkerUser != sandbox.CaptureMarkerUser {
		t.Fatalf("traffic marker %q, sandbox marker %q", CaptureMarkerUser, sandbox.CaptureMarkerUser)
	}
}

func TestCaptureDirectLeg(t *testing.T) {
	const peer = "172.30.0.7:40000"
	tr := &Traffic{captureToken: "tok"}
	basic := func(s string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(s)) }
	if got := tr.captureDirectLeg(basic("artex-capture:3129:tok"), peer); got == nil || got.String() != "http://172.30.0.7:3129" {
		t.Fatalf("marker from 172.30.0.7: %v, want its direct leg", got)
	}
	if got := tr.captureDirectLeg(basic("artex-capture:3129:tok"), "[::ffff:172.30.0.7]:40000"); got == nil || got.String() != "http://172.30.0.7:3129" {
		t.Fatalf("marker from the mapped form of 172.30.0.7: %v, want its direct leg", got)
	}
	for _, auth := range []string{
		"", basic("artex-pace:artex-pace"), basic("artex-capture::tok"), basic("artex-capture:0:tok"),
		basic("artex-capture:70000:tok"), basic("artex-capture:x:tok"), basic("other:3129:tok"),
		"Bearer " + basic("artex-capture:3129:tok")[6:], "Basic !!!",
		// No token, another token, a prefix or an extension of the token.
		basic("artex-capture:3129"), basic("artex-capture:3129:"), basic("artex-capture:3129:nope"),
		basic("artex-capture:3129:to"), basic("artex-capture:3129:tok:tok"), basic("artex-capture:tok:3129"),
	} {
		if got := tr.captureDirectLeg(auth, peer); got != nil {
			t.Errorf("%q: direct leg %v, want none", auth, got)
		}
	}
	for _, bad := range []string{"x", "172.30.0.7", "0.0.0.0:40000", "[::]:40000"} {
		if got := tr.captureDirectLeg(basic("artex-capture:3129:tok"), bad); got != nil {
			t.Fatalf("peer %q: %v, want none", bad, got)
		}
	}
	// A recording proxy without a token opens no chain, whatever the marker.
	for _, auth := range []string{basic("artex-capture:3129"), basic("artex-capture:3129:")} {
		if got := (&Traffic{}).captureDirectLeg(auth, peer); got != nil {
			t.Fatalf("no token, %q: %v, want none", auth, got)
		}
	}
}

// A connection carrying the capture marker is recorded, and every upstream
// connection of it goes through the direct leg at the marking peer's address:
// the recording proxy dials no target for it. An unmarked connection is not
// sent there.
func TestCaptureChainedConnectionUsesDirectLeg(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "plain %s %s", r.Host, r.URL.Path)
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "secure %s %s", r.Host, r.URL.Path)
	}))
	defer secure.Close()
	leg := startDirectLeg(t, map[string]string{
		"plain.example:80":   strings.TrimPrefix(plain.URL, "http://"),
		"secure.example:443": strings.TrimPrefix(secure.URL, "https://"),
	})
	tr, _, proxyURL := startProxy(t)
	client := proxyClient(t, tr, markerURL(tr, proxyURL, leg.port()))
	client.Transport.(*http.Transport).DisableKeepAlives = true

	for _, tc := range []struct{ url, want string }{
		{"http://plain.example/p", "plain plain.example /p"},
		{"https://secure.example/s", "secure secure.example /s"},
	} {
		resp, err := client.Get(tc.url)
		if err != nil {
			t.Fatalf("%s: %v", tc.url, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != tc.want {
			t.Fatalf("%s: %d %q, want %q", tc.url, resp.StatusCode, body, tc.want)
		}
	}
	got := leg.targets()
	if len(got) != 2 || got[0] != "CONNECT plain.example:80" || got[1] != "CONNECT secure.example:443" {
		t.Fatalf("direct leg saw %q, want the two targets", got)
	}
	for _, host := range []string{"plain.example", "secure.example"} {
		waitFor(t, "recorded "+host, func() bool {
			ex, err := tr.Search(host, 0, 10)
			return err == nil && len(ex) == 1
		})
	}

	// A target the direct leg refuses is not reached around it.
	resp, err := client.Get("http://refused.example/")
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatal("refused target answered 200")
		}
	}
	if got := leg.targets(); got[len(got)-1] != "CONNECT refused.example:80" {
		t.Fatalf("direct leg saw %q, want the refused target last", got)
	}

	// Unmarked: the direct leg is not used.
	before := len(leg.targets())
	plainClient := proxyClient(t, tr, proxyURL)
	resp, err = plainClient.Get(plain.URL + "/direct")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if n := len(leg.targets()); n != before {
		t.Fatalf("unmarked connection went through the direct leg: %q", leg.targets()[before:])
	}
}

// The marker is consumed by the recording proxy: the target never sees it.
func TestCaptureMarkerNotForwarded(t *testing.T) {
	var gotAuth string
	var mu sync.Mutex
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = r.Header.Get("Proxy-Authorization")
		mu.Unlock()
	}))
	defer plain.Close()
	leg := startDirectLeg(t, map[string]string{"plain.example:80": strings.TrimPrefix(plain.URL, "http://")})
	tr, _, proxyURL := startProxy(t)
	u, _ := url.Parse(proxyURL)
	c, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	auth := base64.StdEncoding.EncodeToString([]byte(CaptureMarkerUser + ":" + strconv.Itoa(leg.port()) + ":" + tr.CaptureToken()))
	fmt.Fprintf(c, "GET http://plain.example/ HTTP/1.1\r\nHost: plain.example\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n", auth)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if resp.StatusCode != 200 || gotAuth != "" {
		t.Fatalf("status %d, target saw Proxy-Authorization %q", resp.StatusCode, gotAuth)
	}
}
