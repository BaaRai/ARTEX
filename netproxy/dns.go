package netproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// EnvDNSDoHURL selects the DNS-over-HTTPS endpoint used for proxy-side DNS when
// the Global Proxy is set. When unset, a public DoH resolver is used through the
// proxy so target names are never resolved by the panel/task host resolver.
const EnvDNSDoHURL = "ARTEX_DNS_DOH_URL"

const defaultDoHURL = "https://cloudflare-dns.com/dns-query"

// DoHURL returns the configured DNS-over-HTTPS endpoint.
func DoHURL() string {
	if v := strings.TrimSpace(os.Getenv(EnvDNSDoHURL)); v != "" {
		return v
	}
	return defaultDoHURL
}

// Records is the result of a proxy-side DNS lookup.
type Records struct {
	A     []string
	AAAA  []string
	CNAME []string
}

// LookupHost resolves host without leaking a local DNS query when the Global
// Proxy is set: the DoH request goes through the Global Proxy. With no Global
// Proxy it uses the system resolver.
func LookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	if HasGlobal() {
		return LookupHostViaProxy(ctx, host)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.Unmap())
	}
	return out, nil
}

// LookupHostViaProxy resolves host through DNS-over-HTTPS over the Global Proxy.
// It fails closed: an invalid Global Proxy or an unreachable DoH endpoint is an
// error, never a direct local lookup.
func LookupHostViaProxy(ctx context.Context, host string) ([]netip.Addr, error) {
	rec, err := LookupRecordsViaProxy(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(rec.A)+len(rec.AAAA))
	seen := map[netip.Addr]struct{}{}
	for _, raw := range append(append([]string{}, rec.A...), rec.AAAA...) {
		ip, perr := netip.ParseAddr(raw)
		if perr != nil {
			continue
		}
		ip = ip.Unmap()
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	return out, nil
}

// LookupRecordsViaProxy resolves A, AAAA and CNAME records through
// DNS-over-HTTPS over the Global Proxy. It fails closed: an invalid Global
// Proxy or an unreachable DoH endpoint is an error.
func LookupRecordsViaProxy(ctx context.Context, host string) (Records, error) {
	if _, err := GlobalURL(); err != nil {
		return Records{}, fmt.Errorf("dns over global proxy: %w", err)
	}
	tr := Transport(nil, false)
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	var out Records
	var lastErr error
	notFound := 0
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME} {
		rrs, nx, err := dohQuery(ctx, client, host, qtype)
		if err != nil {
			lastErr = err
			continue
		}
		if nx {
			notFound++
		}
		for _, ans := range rrs {
			switch rr := ans.(type) {
			case *dns.A:
				out.A = append(out.A, rr.A.String())
			case *dns.AAAA:
				out.AAAA = append(out.AAAA, rr.AAAA.String())
			case *dns.CNAME:
				out.CNAME = append(out.CNAME, rr.Target)
			}
		}
	}
	if len(out.A)+len(out.AAAA)+len(out.CNAME) > 0 {
		return out, nil
	}
	if lastErr != nil {
		return out, lastErr
	}
	if notFound > 0 {
		return out, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return out, nil
}

func dohQuery(ctx context.Context, client *http.Client, host string, qtype uint16) ([]dns.RR, bool, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(host), qtype)
	msg.RecursionDesired = true
	packed, err := msg.Pack()
	if err != nil {
		return nil, false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, DoHURL(), bytes.NewReader(packed))
	if err != nil {
		return nil, false, errors.New("invalid DoH resolver URL")
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, errors.New("DoH resolver request failed")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return nil, false, errors.New("DoH resolver response unreadable")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("DoH resolver returned HTTP %d", resp.StatusCode)
	}
	var reply dns.Msg
	if err := reply.Unpack(body); err != nil {
		return nil, false, errors.New("DoH resolver returned an invalid DNS message")
	}
	if reply.Rcode == dns.RcodeNameError {
		return nil, true, nil
	}
	if reply.Rcode != dns.RcodeSuccess {
		return nil, false, fmt.Errorf("DoH resolver returned DNS rcode %d", reply.Rcode)
	}
	return reply.Answer, false, nil
}
