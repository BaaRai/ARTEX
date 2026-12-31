package enrich

import (
	"context"
	"net"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"github.com/Autumn-27/artex/internal/egressroute/routetest"
	"github.com/Autumn-27/artex/internal/vpnapi"
)

func TestEnrichUsesVPNDNS(t *testing.T) {
	local := routetest.LocalDNS(t)
	vpn := routetest.Start(t)
	vpn.Host("four.example", "192.0.2.7")
	vpn.Host("six.example", "2001:db8::7")
	vpn.Use(false, false)
	// The configured resolver must not be asked: it is only reachable directly.
	t.Setenv(dnsResolversEnv, "127.0.0.1:9")
	e := New(nil, nil, 1)
	defer e.Close()
	if a, aaaa, cname := e.lookup(context.Background(), "four.example"); !slices.Equal(a, []string{"192.0.2.7"}) || aaaa != nil || cname != nil {
		t.Errorf("four.example: %v %v %v", a, aaaa, cname)
	}
	if a, aaaa, cname := e.lookup(context.Background(), "six.example"); a != nil || !slices.Equal(aaaa, []string{"2001:db8::7"}) || cname != nil {
		t.Errorf("six.example: %v %v %v", a, aaaa, cname)
	}
	asked := len(vpn.Lookups())
	if asked == 0 {
		t.Error("the DNS of the VPN was not asked")
	}
	for _, setting := range []string{"off", "tcp:invalid"} {
		t.Setenv(dnsResolversEnv, setting)
		off := New(nil, nil, 1)
		defer off.Close()
		if a, aaaa, _ := off.lookup(context.Background(), "four.example"); a != nil || aaaa != nil {
			t.Errorf("setting %q: got %v %v", setting, a, aaaa)
		}
	}
	if len(vpn.Lookups()) != asked {
		t.Error("a name was looked up although DNS enrichment is off")
	}
	if n := local.Load(); n != 0 {
		t.Errorf("the local DNS was asked %d times", n)
	}
}

func TestEnrichStopsAskingDirectlyWhenTheVPNComesOn(t *testing.T) {
	t.Setenv(vpnapi.EnvToken, routetest.Token)
	vpn := routetest.Start(t)
	vpn.Host("four.example", "192.0.2.7")
	resolver, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	var asked atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, err := resolver.ReadFrom(buf); err != nil {
				return
			}
			asked.Add(1) // and no answer, so the client tries again
			vpn.Use(false, false)
		}
	}()
	t.Setenv(dnsResolversEnv, resolver.LocalAddr().String())
	e := New(nil, nil, 1)
	defer e.Close()
	if a, _, _ := e.lookup(context.Background(), "four.example"); !slices.Equal(a, []string{"192.0.2.7"}) {
		t.Errorf("got %v, want the answer of the VPN", a)
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("the direct resolver was asked %d times, want only the query before the change", n)
	}
}

func TestEnrichAsksDirectlyWithATokenAsWithout(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg).SetReply(q)
		name := q.Question[0].Name
		add := func(record string) {
			rr, _ := dns.NewRR(name + record)
			r.Answer = append(r.Answer, rr)
		}
		switch {
		case name != "four.example.":
			r.Rcode = dns.RcodeNameError
		case q.Question[0].Qtype == dns.TypeA:
			add(" 60 IN A 192.0.2.7")
			add(" 60 IN A 192.0.2.8")
		case q.Question[0].Qtype == dns.TypeCNAME:
			add(" 60 IN CNAME alias.example.")
		}
		_ = w.WriteMsg(r)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown()
	t.Setenv(dnsResolversEnv, conn.LocalAddr().String())
	e := New(nil, nil, 1)
	defer e.Close()
	for _, token := range []string{"", routetest.Token} {
		t.Setenv(vpnapi.EnvToken, token)
		a, aaaa, cname := e.lookup(context.Background(), "four.example")
		if !slices.Equal(a, []string{"192.0.2.7", "192.0.2.8"}) || len(aaaa) != 0 || !slices.Equal(cname, []string{"alias.example"}) {
			t.Errorf("token %q: got %v %v %v", token, a, aaaa, cname)
		}
		if a, aaaa, cname := e.lookup(context.Background(), "none.example"); len(a)+len(aaaa)+len(cname) != 0 {
			t.Errorf("token %q, no such name: got %v %v %v", token, a, aaaa, cname)
		}
	}
}
