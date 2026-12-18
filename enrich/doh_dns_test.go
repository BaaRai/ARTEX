package enrich

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/netproxy"
	"github.com/miekg/dns"
)

// With a Global Proxy configured and no explicit ARTEX_DNS_RESOLVERS, DNS
// enrichment resolves through DoH over the Global Proxy instead of a direct
// local UDP query.
func TestDoDNSUsesProxyDoHWhenGlobalProxySet(t *testing.T) {
	t.Cleanup(func() { netproxy.SetGlobal("") })
	hits := make(chan struct{}, 4)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case hits <- struct{}{}:
		default:
		}
		body, _ := io.ReadAll(r.Body)
		var q dns.Msg
		if q.Unpack(body) != nil {
			w.WriteHeader(http.StatusBadRequest)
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
		_, _ = w.Write(out)
	}))
	defer proxy.Close()
	netproxy.SetGlobal(proxy.URL)
	t.Setenv(netproxy.EnvDNSDoHURL, "http://doh.example/dns-query")
	t.Setenv(dnsResolversEnv, "")

	e := &Engine{as: deadAssetStore(t)}
	e.doDNS(1, "example.com")
	if len(hits) == 0 {
		t.Fatal("DNS enrichment did not query the DoH endpoint through the Global Proxy")
	}
}
