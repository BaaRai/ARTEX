package notify

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/egressroute/routetest"
)

func TestNotifyThroughVPNPassesDialGuard(t *testing.T) {
	local := routetest.LocalDNS(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "delivered") }))
	defer srv.Close()
	vpn := routetest.Start(t)
	vpn.Host("hooks.example", "93.184.216.34")
	vpn.Host("metadata.example", "169.254.169.254")
	vpn.Open("93.184.216.34:80", srv.Listener.Addr().String())
	vpn.Use(false, true)
	resp, err := httpClient.Get("http://hooks.example/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "delivered" {
		t.Errorf("body = %q", body)
	}
	// The guard still sees where a name leads.
	if _, err := httpClient.Get("http://metadata.example/"); err == nil || !strings.Contains(err.Error(), "metadata") {
		t.Errorf("err = %v, want the refusal of the guard", err)
	}
	if got := vpn.Targets(); !slices.Equal(got, []string{"93.184.216.34:80"}) {
		t.Errorf("the VPN was asked for %q", got)
	}
	if local.Load() != 0 {
		t.Error("the local DNS was asked")
	}
	// With the switch off nothing of a notification touches the VPN.
	vpn.Use(true, false)
	asked := len(vpn.Lookups())
	if _, err := httpClient.Get("http://other.example/"); err == nil {
		t.Error("connected without a DNS answer")
	}
	if local.Load() == 0 || len(vpn.Lookups()) != asked || len(vpn.Targets()) != 1 {
		t.Error("a notification used the VPN although the switch is off")
	}
}

// smtpGreeter answers one client with the greeting of an SMTP server.
func smtpGreeter(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				fmt.Fprint(c, "220 mail.example ESMTP\r\n")
				_, _ = bufio.NewReader(c).ReadString('\n')
			}()
		}
	}()
	return l.Addr().String()
}

func TestEmailFollowsServiceSwitch(t *testing.T) {
	local := routetest.LocalDNS(t)
	addr := smtpGreeter(t)
	vpn := routetest.Start(t)
	vpn.Host("mail.example", "93.184.216.34")
	vpn.Open("93.184.216.34:587", addr)
	vpn.Open("93.184.216.34:465", addr)
	vpn.Use(false, true)
	client, closeSession, err := emailDial(context.Background(), "mail.example:587", "mail.example", false)
	if err != nil {
		t.Fatal(err)
	}
	closeSession()
	_ = client
	// The peer speaks no TLS, so an implicit TLS session has to fail.
	if _, _, err := emailDial(context.Background(), "mail.example:465", "mail.example", true); err == nil {
		t.Error("implicit TLS: no error from a plaintext server")
	}
	if got := vpn.Targets(); !slices.Equal(got, []string{"93.184.216.34:587", "93.184.216.34:465"}) {
		t.Errorf("the VPN was asked for %q", got)
	}
	if local.Load() != 0 {
		t.Error("the local DNS was asked")
	}
	vpn.Use(true, false)
	if _, _, err := emailDial(context.Background(), "mail.example:587", "mail.example", false); err == nil {
		t.Error("connected without a DNS answer")
	}
	if local.Load() == 0 || len(vpn.Targets()) != 2 {
		t.Error("email used the VPN although the switch is off")
	}
}
