package vpnapi

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"github.com/miekg/dns"
)

const testToken = "test-token-0123456789-0123456789-abcdef"

func testContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestCheckToken(t *testing.T) {
	for name, token := range map[string]string{"minimum": strings.Repeat("a", 32), "typical": testToken} {
		if err := CheckToken(token); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, token := range map[string]string{
		"empty":    "",
		"short":    strings.Repeat("s", 31),
		"space":    strings.Repeat("s", 31) + " x",
		"newline":  strings.Repeat("s", 40) + "\n",
		"control":  strings.Repeat("s", 40) + "\x00",
		"too long": strings.Repeat("s", 256),
	} {
		err := CheckToken(token)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if token != "" && strings.Contains(err.Error(), strings.TrimSpace(token)) {
			t.Errorf("%s: error echoes the token", name)
		}
	}
}

func TestClientSendsBearer(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	var got ConnectRequest
	since := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/v1/connect":
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
				t.Error(err)
			}
		case "/v1/status":
			io.WriteString(w, `{"instance":"abc","state":"connected","profile_id":7,"since":"2026-01-02T03:04:05Z",`+
				`"tunnel_ips":["10.0.0.2"],"server":"vpn.example:51820","dns":["10.0.0.1"],"rx_bytes":5,"tx_bytes":6,`+
				`"log":[{"at":"2026-01-02T03:04:05Z","text":"up"}]}`)
		}
	}))
	defer srv.Close()

	c := NewClient(srv.URL+"/", testToken)
	ctx := testContext(t)
	sent := ConnectRequest{ProfileID: 7, Config: "cfg", Username: "u", Password: "p", DNS: []netip.Addr{netip.MustParseAddr("10.0.0.1")}}
	if err := c.Connect(ctx, sent); err != nil {
		t.Fatal(err)
	}
	st, err := c.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	want := []string{
		"POST /v1/connect Bearer " + testToken,
		"GET /v1/status Bearer " + testToken,
		"POST /v1/disconnect Bearer " + testToken,
	}
	if !slices.Equal(seen, want) {
		t.Errorf("requests = %q", seen)
	}
	if got.ProfileID != 7 || got.Config != "cfg" || got.Username != "u" || got.Password != "p" || !slices.Equal(got.DNS, sent.DNS) {
		t.Errorf("connect body = %+v", got)
	}
	if st.Instance != "abc" || st.State != StateConnected || st.ProfileID != 7 || st.Since == nil || !st.Since.Equal(since) ||
		len(st.TunnelIPs) != 1 || st.Server != "vpn.example:51820" || len(st.DNS) != 1 || st.RxBytes != 5 || st.TxBytes != 6 ||
		len(st.Log) != 1 || st.Log[0].Text != "up" {
		t.Errorf("status = %+v", st)
	}
}

func TestJSONOmitsEmptyOptionalFields(t *testing.T) {
	raw, err := json.Marshal(Status{Instance: "i", State: StateDisconnected})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"instance":"i","state":"disconnected","rx_bytes":0,"tx_bytes":0}`; string(raw) != want {
		t.Errorf("status = %s", raw)
	}
	raw, err = json.Marshal(ConnectRequest{ProfileID: 1, Config: "c"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"profile_id":1,"config":"c"}`; string(raw) != want {
		t.Errorf("connect request = %s", raw)
	}
}

func TestClientErrorsHideToken(t *testing.T) {
	request := ConnectRequest{ProfileID: 1, Config: "secret-config-body", Password: "secret-password"}
	check := func(t *testing.T, err error) {
		t.Helper()
		if err == nil {
			t.Fatal("no error")
		}
		for _, secret := range []string{testToken, "secret-config-body", "secret-password", "hunter2", "urluser"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error leaks %q: %v", secret, err)
			}
		}
		if strings.IndexFunc(err.Error(), unicode.IsControl) >= 0 {
			t.Errorf("control character in %q", err)
		}
	}

	t.Run("server text is cleaned and bounded", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusConflict)
			json.NewEncoder(w).Encode(map[string]string{"error": "tunnel busy\r\n\x1b " + testToken + strings.Repeat("z", 500)})
		}))
		defer srv.Close()
		err := NewClient(srv.URL, testToken).Connect(testContext(t), request)
		check(t, err)
		var answer *AnswerError
		if !errors.As(err, &answer) || answer.Status != http.StatusConflict || !strings.HasPrefix(answer.Text, "tunnel busy") {
			t.Errorf("answer = %+v", answer)
		}
		if !strings.Contains(err.Error(), "tunnel busy") || !strings.Contains(err.Error(), "409") {
			t.Errorf("error = %v", err)
		}
		if n := strings.Count(err.Error(), "z"); n == 0 || n > 200 || len(err.Error()) > 260 {
			t.Errorf("unbounded error (%d bytes)", len(err.Error()))
		}
	})
	t.Run("the request is not quoted", func(t *testing.T) {
		request := ConnectRequest{ProfileID: 1, Username: "vpn-user@example", Password: "secret-password",
			Config: "client\r\nremote vpn.example 1194\n<key>\n-----BEGIN PRIVATE KEY-----\nc2VjcmV0LWNvbmZpZw==\n</key>\nping 1\n"}
		for name, text := range map[string]string{
			"login":       "refused vpn-user@example secret-password",
			"split":       "refused secret\x00-pass\u200bword vpn-\ruser@example",
			"split token": "refused " + testToken[:9] + "\n" + testToken[9:],
			"line":        "refused: bad line c2VjcmV0LWNvbmZpZw==",
			"server":      "refused: remote vpn.example 1194",
			"whole file":  "refused " + request.Config,
		} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
				json.NewEncoder(w).Encode(map[string]string{"error": text})
			}))
			err := NewClient(srv.URL, testToken).Connect(testContext(t), request)
			srv.Close()
			check(t, err)
			for _, secret := range []string{"vpn-user@example", "c2VjcmV0LWNvbmZpZw==", "vpn.example"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("%s: the error quotes %q: %v", name, secret, err)
				}
			}
			if !strings.Contains(err.Error(), "refused") {
				t.Errorf("%s: %v", name, err)
			}
		}
		// Words of a short login or line stay readable.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"error":"The client is not valid."}`)
		}))
		defer srv.Close()
		request.Username = "a"
		var answer *AnswerError
		if err := NewClient(srv.URL, testToken).Connect(testContext(t), request); !errors.As(err, &answer) || answer.Text != "The client is not valid." {
			t.Errorf("answer = %+v", answer)
		}
	})
	t.Run("non JSON error body is not surfaced", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "secret-config-body", http.StatusInternalServerError)
		}))
		defer srv.Close()
		check(t, NewClient(srv.URL, testToken).Disconnect(testContext(t)))
	})
	t.Run("unreachable with userinfo", func(t *testing.T) {
		u := "http://urluser:hunter2@" + closedAddr(t)
		check(t, NewClient(u, testToken).Connect(testContext(t), request))
	})
	t.Run("unparsable URL", func(t *testing.T) {
		check(t, NewClient("http://urluser:hunter2@bad host:%zz", testToken).Connect(testContext(t), request))
	})
	t.Run("bad status payload", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"tunnel_ips":["`+testToken+`"]}`)
		}))
		defer srv.Close()
		_, err := NewClient(srv.URL, testToken).Status(testContext(t))
		check(t, err)
	})
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	var followed bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed = true }))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer srv.Close()
	if err := NewClient(srv.URL, testToken).Connect(testContext(t), ConnectRequest{}); err == nil {
		t.Error("redirect reported as success")
	}
	if followed {
		t.Error("redirect followed")
	}
}

func TestClientBoundsResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"instance":"`+strings.Repeat("a", 1<<20)+`"}`)
	}))
	defer srv.Close()
	if _, err := NewClient(srv.URL, testToken).Status(testContext(t)); err == nil {
		t.Error("oversized response accepted")
	}
}

func TestClientHonoursContext(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := NewClient(srv.URL, testToken).Status(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v", err)
	}
}

func TestClientIgnoresProxy(t *testing.T) {
	tr, ok := NewClient("http://artex-vpn:8790", testToken).http.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Error("transport may use an ambient proxy")
	}
}

func TestSocksURL(t *testing.T) {
	u := SocksURL("artex-vpn:1080", testToken)
	if want := "socks5://artex:" + testToken + "@artex-vpn:1080"; u.String() != want {
		t.Errorf("url = %s", u.Redacted())
	}
}

func closedAddr(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

// fakeSocks is a SOCKS5 server with password auth that serves DNS over TCP on
// every CONNECT and records what it was asked for.
type fakeSocks struct {
	mu      sync.Mutex
	targets []string
	creds   []string
}

func (f *fakeSocks) serve(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	read := func(n int) []byte {
		b := make([]byte, n)
		if _, err := io.ReadFull(c, b); err != nil {
			return nil
		}
		return b
	}
	field := func() string {
		n := read(1)
		if n == nil {
			return ""
		}
		return string(read(int(n[0])))
	}
	hello := read(2)
	if hello == nil || read(int(hello[1])) == nil {
		return
	}
	c.Write([]byte{5, 2})
	if read(1) == nil {
		return
	}
	user, pass := field(), field()
	c.Write([]byte{1, 0})
	head := read(4)
	if head == nil || head[3] != 3 {
		return
	}
	host, port := field(), read(2)
	if port == nil {
		return
	}
	f.mu.Lock()
	f.creds = append(f.creds, user+":"+pass)
	f.targets = append(f.targets, net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port)))))
	f.mu.Unlock()
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	conn := &dns.Conn{Conn: c}
	for {
		q, err := conn.ReadMsg()
		if err != nil {
			return
		}
		r := new(dns.Msg).SetReply(q)
		if q.Question[0].Qtype == dns.TypeA {
			rr, err := dns.NewRR(q.Question[0].Name + " 60 IN A 192.0.2.7")
			if err != nil {
				return
			}
			r.Answer = []dns.RR{rr}
		}
		if conn.WriteMsg(r) != nil {
			return
		}
	}
}

func TestResolverUsesSocksOnly(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	f := &fakeSocks{}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()

	r := Resolver(SocksURL(l.Addr().String(), testToken))
	if !r.PreferGo {
		t.Error("PreferGo is false")
	}
	addrs, err := r.LookupHost(testContext(t), "only-through-vpn.example.")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(addrs, []string{"192.0.2.7"}) {
		t.Errorf("addrs = %v", addrs)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.targets) == 0 {
		t.Fatal("SOCKS server was not used")
	}
	for i := range f.targets {
		if f.targets[i] != "dns.artex-vpn.internal:53" {
			t.Errorf("target = %q", f.targets[i])
		}
		if f.creds[i] != "artex:"+testToken {
			t.Error("wrong SOCKS credentials")
		}
	}
}

func TestResolverFailsWithoutSocks(t *testing.T) {
	for name, r := range map[string]*net.Resolver{
		"unreachable": Resolver(SocksURL(closedAddr(t), testToken)),
		"nil URL":     Resolver(nil),
	} {
		// A public name: any fallback to the local resolver would answer it.
		if addrs, err := r.LookupHost(testContext(t), "example.com."); err == nil {
			t.Errorf("%s: resolved to %v", name, addrs)
		}
	}
}
