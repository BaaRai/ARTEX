package netproxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestParseSupportsSocks5hAndDefaultPorts(t *testing.T) {
	for raw, wantHost := range map[string]string{
		"http://proxy.example":        "proxy.example:80",
		"https://proxy.example":       "proxy.example:443",
		"socks5://proxy.example":      "proxy.example:1080",
		"socks5h://proxy.example":     "proxy.example:1080",
		"socks5h://u:p@proxy.example": "proxy.example:1080",
	} {
		u, err := Parse(raw)
		if err != nil {
			t.Fatalf("Parse(%q): %v", raw, err)
		}
		if u.Host != wantHost {
			t.Errorf("Parse(%q).Host = %q, want %q", raw, u.Host, wantHost)
		}
	}
}

func TestParseErrorsOmitCredentials(t *testing.T) {
	for _, raw := range []string{
		"http://user:pw-secret@",
		"user:pw-secret@proxy.example:3128",
		"http://user:pw-secret@bad host:3128",
		"ftp://user:pw-secret@proxy.example:21",
	} {
		_, err := Parse(raw)
		if err == nil {
			t.Fatalf("Parse(%q) expected error", raw)
		}
		if strings.Contains(err.Error(), "pw-secret") || strings.Contains(err.Error(), "user") {
			t.Errorf("Parse(%q) error leaks address: %v", raw, err)
		}
	}
}

func TestGlobalProxyFuncFailsClosedOnInvalidValue(t *testing.T) {
	t.Cleanup(func() { SetGlobal("") })
	SetGlobal("http://127.0.0.1:8888")
	u, err := ProxyFunc(nil)
	if err != nil || u == nil || u.String() != "http://127.0.0.1:8888" {
		t.Fatalf("ProxyFunc = %v, %v", u, err)
	}
	SetGlobal("ftp://bad:21")
	if _, err := ProxyFunc(nil); err == nil {
		t.Fatal("invalid stored proxy must return an error, not direct")
	}
	SetGlobal("")
	if u, err := ProxyFunc(nil); err != nil || u != nil {
		t.Fatalf("empty proxy = %v, %v; want nil, nil", u, err)
	}
}

func TestHTTPConnectDialer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	seen := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		seen <- req.Method + " " + req.Host
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		// Echo one byte so the caller knows the tunnel is usable.
		_, _ = c.Write([]byte("x"))
	}()
	u, _ := Parse("http://" + ln.Addr().String())
	conn, err := Dialer(u)(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := <-seen; got != "CONNECT example.com:443" {
		t.Fatalf("proxy saw %q", got)
	}
	b, _ := io.ReadAll(io.LimitReader(conn, 1))
	if string(b) != "x" {
		t.Fatalf("tunnel read %q", b)
	}
}

func TestIsProxyAddress(t *testing.T) {
	t.Cleanup(func() { SetGlobal("") })
	SetGlobal("http://127.0.0.1:8888")
	if !IsProxyAddress("127.0.0.1:8888") || IsProxyAddress("127.0.0.1:9999") {
		t.Fatal("IsProxyAddress mismatch")
	}
	SetGlobal("")
	if IsProxyAddress("127.0.0.1:8888") {
		t.Fatal("empty proxy matched an address")
	}
}

func TestTransportUsesGlobalProxyAndIgnoresEnv(t *testing.T) {
	t.Cleanup(func() { SetGlobal("") })
	t.Setenv("HTTP_PROXY", "http://env-proxy.invalid:3128")
	SetGlobal("")
	tr := Transport(nil, false)
	req, _ := http.NewRequest(http.MethodGet, "http://example.com/", nil)
	if u, err := tr.Proxy(req); err != nil || u != nil {
		t.Fatalf("direct transport Proxy = %v, %v", u, err)
	}
	SetGlobal("http://global-proxy.example:8888")
	tr = Transport(nil, false)
	if u, err := tr.Proxy(req); err != nil || u == nil || u.Host != "global-proxy.example:8888" {
		t.Fatalf("global transport Proxy = %v, %v", u, err)
	}
}

func TestLookupHostViaProxyDoH(t *testing.T) {
	t.Cleanup(func() { SetGlobal("") })
	// Fake HTTP proxy serving DNS-over-HTTPS for a plain-HTTP DoH URL (the
	// request reaches the proxy as an absolute-URL POST).
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Host != "doh.example" {
			t.Errorf("proxy saw %s %s", r.Method, r.URL.String())
			return
		}
		body, _ := io.ReadAll(r.Body)
		var q dns.Msg
		if q.Unpack(body) != nil {
			return
		}
		reply := new(dns.Msg)
		reply.SetReply(&q)
		if len(q.Question) > 0 && q.Question[0].Qtype == dns.TypeA {
			reply.Answer = append(reply.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("203.0.113.7").To4(),
			})
		}
		out, _ := reply.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Header().Set("Content-Length", strconv.Itoa(len(out)))
		_, _ = w.Write(out)
	}))
	defer proxy.Close()
	SetGlobal(proxy.URL)
	t.Setenv(EnvDNSDoHURL, "http://doh.example/dns-query")
	ips, err := LookupHostViaProxy(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("LookupHostViaProxy: %v", err)
	}
	if len(ips) != 1 || ips[0].String() != "203.0.113.7" {
		t.Fatalf("ips = %v", ips)
	}
}

func TestProxyFuncBypassesGlobalForLLMPrivateEndpoints(t *testing.T) {
	t.Cleanup(func() { SetGlobal(""); t.Setenv(EnvLLMPrivateEndpoints, "") })
	SetGlobal("http://127.0.0.1:8888")
	t.Setenv(EnvLLMPrivateEndpoints, "192.168.1.2:8788, 10.0.0.5:443")
	for _, raw := range []string{"http://192.168.1.2:8788/v1/chat/completions", "https://10.0.0.5/v1/models"} {
		req, err := http.NewRequest(http.MethodPost, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		u, err := ProxyFunc(req)
		if err != nil || u != nil {
			t.Fatalf("ProxyFunc(%s) = %v, %v; want nil, nil", raw, u, err)
		}
	}
	req, _ := http.NewRequest(http.MethodGet, "https://api.openai.com/v1/models", nil)
	u, err := ProxyFunc(req)
	if err != nil || u == nil || u.String() != "http://127.0.0.1:8888" {
		t.Fatalf("ProxyFunc(public) = %v, %v; want global proxy", u, err)
	}
}
