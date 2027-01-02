package server

import (
	"context"
	"net"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// stallingProxy accepts every connection and never answers, which is what a
// dead or hung proxy looks like to a probe.
func stallingProxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		ln.Close()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Hold the connection open and silent until the test ends.
			go func() {
				<-done
				c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

// A proxy that stalls until the probe deadline is a failed check, not an
// unknown result: discarding it would keep an unresponsive entry active while a
// healthy replacement waits for its turn.
func TestProxyPoolCheckStalledProbeCountsAsFailure(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	clean := func() {
		pg.Exec(`DELETE FROM proxy_pool WHERE label LIKE 't-ppstall-%'`)
		pg.Exec(`DELETE FROM settings WHERE key=$1`, settingProxyCheckURL)
	}
	clean()
	t.Cleanup(clean)

	addr := stallingProxy(t)
	resp := request("POST", "/api/proxy-pool", `{"label":"t-ppstall-a","address":"socks5://`+addr+`"}`)
	if resp.Code != 200 {
		t.Fatalf("create: HTTP %d %s", resp.Code, resp.Body.String())
	}
	entry := decodeProxyPoolDTO(t, resp.Body.Bytes())

	// The check has to wait out the probe deadline, so give it a context that
	// outlives it: the server context is not what ends here.
	ctx, cancel := context.WithTimeout(context.Background(), 2*proxyCheckTimeout)
	defer cancel()
	stored, passed, recorded := s.checkPoolEntry(ctx, db.ProxyPoolEntry{
		ID: entry.ID, Address: "socks5://" + addr, Enabled: true,
	})
	if !recorded {
		t.Fatal("the check was not recorded: a stalled probe must count as a failed check")
	}
	if passed {
		t.Error("a proxy that never answers was reported as passing")
	}
	if stored.LastCheckOK == nil || *stored.LastCheckOK {
		t.Errorf("the stored result is not a failure: %+v", stored.LastCheckOK)
	}
	if e, err := pg.GetProxyPoolEntry(entry.ID); err == nil {
		if e.LastCheckOK == nil || *e.LastCheckOK {
			t.Errorf("the database does not hold the failure: %+v", e.LastCheckOK)
		}
	}
}

// A probe abandoned because the server itself is shutting down says nothing
// about the entry, so it must not overwrite the stored health result.
func TestProxyPoolCheckCancelledByServerKeepsPreviousResult(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	clean := func() {
		pg.Exec(`DELETE FROM proxy_pool WHERE label LIKE 't-ppcanc-%'`)
		pg.Exec(`DELETE FROM settings WHERE key=$1`, settingProxyCheckURL)
	}
	clean()
	t.Cleanup(clean)

	addr := stallingProxy(t)
	resp := request("POST", "/api/proxy-pool", `{"label":"t-ppcanc-a","address":"socks5://`+addr+`"}`)
	if resp.Code != 200 {
		t.Fatalf("create: HTTP %d %s", resp.Code, resp.Body.String())
	}
	entry := decodeProxyPoolDTO(t, resp.Body.Bytes())

	// Seed a healthy previous result.
	ip := "198.51.100.9"
	if _, err := pg.RecordProxyPoolCheck(entry.ID, "socks5://"+addr, entry.UpdatedAt, true, &ip); err != nil {
		t.Fatalf("seed the previous result: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // shutdown before the probe can answer
	_, _, recorded := s.checkPoolEntry(ctx, db.ProxyPoolEntry{
		ID: entry.ID, Address: "socks5://" + addr, Enabled: true,
	})
	if recorded {
		t.Error("a check cancelled by the server was recorded anyway")
	}
	if e, err := pg.GetProxyPoolEntry(entry.ID); err == nil {
		if e.LastCheckOK == nil || !*e.LastCheckOK {
			t.Errorf("the previous healthy result was overwritten: %+v", e.LastCheckOK)
		}
	}
}
