package llmreplay

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// stallFixture is a shared lane of n stall faults: each request that matches it is
// held until the server is closed.
func stallFixture(n int) string {
	steps := make([]string, n)
	for i := range steps {
		steps[i] = `{"fault":{"kind":"stall","ms":5000}}`
	}
	return fixtureDoc(`"openai-chat"`, "absent", laneDoc("l", `{"session_role":"worker"}`, false, "fail", steps...))
}

// waitFor polls cond until it holds or the time is up.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRequestsBeyondTheInFlightLimitAreAnswered503AndCounted(t *testing.T) {
	s := newServer(t, stallFixture(InFlightLimit+2))
	var wg sync.WaitGroup
	for i := 0; i < InFlightLimit; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			do(t, s, pathOpenAI, oaBody(false, "s", "u"), session(fmt.Sprintf("exp1-worker-i%d", i)))
		}()
	}
	waitFor(t, "the held requests", func() bool { return len(s.Exchanges()) == InFlightLimit })
	if got := s.PeakInFlight(); got != InFlightLimit {
		t.Errorf("PeakInFlight() = %d, want %d", got, InFlightLimit)
	}

	rec := do(t, s, pathOpenAI, oaBody(false, "s", canary), session("exp1-worker-i99"))
	if rec.Code != http.StatusServiceUnavailable || strings.Contains(respBody(t, rec), canary) {
		t.Fatalf("a request over the limit: status %d", rec.Code)
	}
	if c := s.Counts(); c.Overloaded != 1 || len(s.Exchanges()) != InFlightLimit {
		t.Fatalf("counts = %+v, exchanges %d: the refused request must be counted and take no step", c, len(s.Exchanges()))
	}
	var tb recTB
	s.CheckClean(&tb)
	if len(tb.msgs) != 1 || !strings.Contains(tb.msgs[0], "in-flight limit") {
		t.Fatalf("CheckClean = %q", tb.msgs)
	}

	// A slot is free again once a held request has ended.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	rec = do(t, s, pathOpenAI, oaBody(false, "s", "u"), session("exp1-worker-i100"))
	if rec.Code == http.StatusServiceUnavailable {
		t.Errorf("a request after the held ones ended was still refused")
	}
}

func TestPeakInFlightStaysOneForSequentialRequests(t *testing.T) {
	s := newServer(t, peerFixture())
	for i := 0; i < 3; i++ {
		do(t, s, pathOpenAI, oaBody(false, "s", "u"), session("exp1-worker-i1"))
	}
	if got := s.PeakInFlight(); got != 1 {
		t.Errorf("PeakInFlight() = %d, want 1", got)
	}
}

func TestExchangesAreBoundedAndTheOverflowIsCounted(t *testing.T) {
	s := newServer(t, peerFixture())
	s.maxExchanges = 2
	for i := 0; i < 4; i++ {
		do(t, s, pathOpenAI, oaBody(false, "s", "u"), session("exp1-worker-i1"))
	}
	ex := s.Exchanges()
	if len(ex) != 2 || ex[0].Seq != 0 || ex[1].Seq != 1 {
		t.Fatalf("kept %d exchanges: %+v", len(ex), ex)
	}
	c := s.Counts()
	if c.ExchangesDropped != 2 || c.Matched != 4 {
		t.Fatalf("counts = %+v", c)
	}
	var tb recTB
	s.CheckClean(&tb)
	if len(tb.msgs) != 1 || !strings.Contains(tb.msgs[0], "exchange") {
		t.Fatalf("CheckClean = %q", tb.msgs)
	}
}

func TestListenSetsReadAndIdleTimeouts(t *testing.T) {
	s := newServer(t, peerFixture())
	s.readTimeout, s.idleTimeout = 300*time.Millisecond, 300*time.Millisecond
	addr, err := s.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedWithin := func(conn net.Conn, limit time.Duration) bool {
		conn.SetReadDeadline(time.Now().Add(limit))
		// The server may answer before it closes; the connection is closed when the
		// stream ends, not when the time is up.
		_, err := io.Copy(io.Discard, conn)
		ne, isNet := err.(net.Error)
		return !(isNet && ne.Timeout())
	}

	// A body that never arrives.
	conn, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\npartial", pathOpenAI)
	if !closedWithin(conn, 3*time.Second) {
		t.Error("the server kept a connection whose body never arrived")
	}

	// A connection that sends nothing after its first request.
	idle, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	body := oaBody(false, "s", "u")
	fmt.Fprintf(idle, "POST %s HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Session: exp1-worker-i1\r\nContent-Length: %d\r\n\r\n%s", pathOpenAI, len(body), body)
	br := bufio.NewReader(idle)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	idle.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Error("unexpected data on an idle connection")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Error("the server kept an idle connection open")
	}
}

func TestAllowPeerNeedsAMinimumPrefixLength(t *testing.T) {
	for _, bad := range []string{"10.0.0.0/8", "10.0.0.0/15", "128.0.0.0/1", "2001:db8::/47", "2001::/16", "::/1"} {
		if _, err := ParseAllowPeer(bad); err == nil {
			t.Errorf("ParseAllowPeer(%q) accepted a range wider than the minimum", bad)
		}
		p := netip.MustParsePrefix(bad)
		if _, err := New(Config{Fixture: loadFixture(t, peerFixture()), AllowPeer: &p}); err == nil {
			t.Errorf("New accepted the allow-peer range %s", bad)
		}
	}
	for _, good := range []string{"10.4.0.0/16", "10.4.5.0/24", "10.4.5.6/32", "2001:db8:5::/48", "2001:db8:5:1::/64", "::1/128"} {
		if _, err := ParseAllowPeer(good); err != nil {
			t.Errorf("ParseAllowPeer(%q): %v", good, err)
		}
	}
}

func TestNewRefusesAWorkdirOutsideThePathClass(t *testing.T) {
	doc := fixtureDoc(`"openai-chat"`, "absent", laneDoc("l", `{"session_role":"worker"}`, true, "fail", textStep("x", "")))
	for _, bad := range []string{"", "/tmp/a b", "/tmp/a;rm", "/tmp/$(id)", "/tmp/a\nb", "/tmp/a`b`", "/tmp/a'b", "/tmp/ä", "/tmp/{{WORKDIR}}", "/tmp/a*", "~/x"} {
		if _, err := New(Config{Fixture: loadFixture(t, doc), Placeholders: map[string]string{"WORKDIR": bad}}); err == nil {
			t.Errorf("New accepted the WORKDIR value %q", bad)
		}
	}
	for _, good := range []string{"/tmp/TestX_1234/001", "/var/tmp/a.b-c,d:e=f+g/h"} {
		if _, err := New(Config{Fixture: loadFixture(t, doc), Placeholders: map[string]string{"WORKDIR": good}}); err != nil {
			t.Errorf("New refused the WORKDIR value %q: %v", good, err)
		}
	}
	// Lab URLs are not paths: brackets and a scheme are fine.
	if _, err := New(Config{Fixture: loadFixture(t, doc), Placeholders: map[string]string{"LAB_A": "http://[::1]:9001"}}); err != nil {
		t.Errorf("a lab value was refused: %v", err)
	}
}
