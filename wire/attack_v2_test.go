package wire

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBuildRaceBucketsMinorityFirstAndDispersion(t *testing.T) {
	var attempts []RawHTTPResult
	for i := 0; i < 158; i++ {
		attempts = append(attempts, RawHTTPResult{
			StatusCode: 200, Headers: []Header{{Name: "Content-Type", Value: "text/plain"}, {Name: "X-Test", Value: "yes"}},
			Body: []byte("ok"), DurationMS: int64(10 + i%3), ExchangeID: fmt.Sprintf("1700000000-%04d", i+1),
		})
	}
	attempts = append(attempts,
		RawHTTPResult{StatusCode: 403, Headers: []Header{{Name: "Content-Type", Value: "text/plain"}, {Name: "Set-Cookie", Value: "sid=1; Path=/"}}, Body: []byte("no"), DurationMS: 90, ExchangeID: "1700000000-9001"},
		RawHTTPResult{StatusCode: 200, Headers: []Header{{Name: "Content-Type", Value: "text/plain"}, {Name: "Set-Cookie", Value: "admin=1; Path=/"}}, Body: []byte("ok"), DurationMS: 120, ExchangeID: "1700000000-9002"},
	)
	buckets := BuildRaceBuckets(attempts)
	if len(buckets) != 3 {
		t.Fatalf("buckets = %d, want 3: %+v", len(buckets), buckets)
	}
	if buckets[0].Count != 1 || buckets[1].Count != 1 || buckets[2].Count != 158 {
		t.Fatalf("bucket counts = %d,%d,%d, want 1,1,158", buckets[0].Count, buckets[1].Count, buckets[2].Count)
	}
	if len(buckets[2].SampleExchangeIDs) != 3 || buckets[2].SampleExchangeIDs[0] == "" {
		t.Fatalf("majority sample ids = %v", buckets[2].SampleExchangeIDs)
	}
	foundCookie := false
	for _, b := range buckets[:2] {
		if b.StatusCode == 403 && b.DispersionMS != 0 {
			t.Fatalf("single response dispersion = %d", b.DispersionMS)
		}
		for _, n := range b.SetCookieNames {
			if n == "admin" {
				foundCookie = true
			}
		}
	}
	if !foundCookie {
		t.Fatalf("set_cookie_names missing admin: %+v", buckets)
	}
	if buckets[2].DispersionMS != 2 {
		t.Fatalf("majority dispersion = %d, want 2", buckets[2].DispersionMS)
	}
}

func scriptConnServer(t *testing.T, total int, respond func(n int, data []byte) string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	done := make(chan struct{})
	var mu sync.Mutex
	got := make([]string, 0, total)
	go func() {
		defer close(done)
		for i := 0; i < total; i++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(n int, c net.Conn) {
				defer wg.Done()
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
				data, _ := io.ReadAll(c)
				mu.Lock()
				got = append(got, string(data))
				mu.Unlock()
				_, _ = io.WriteString(c, respond(n, data))
			}(i, conn)
		}
	}()
	return ln.Addr().String(), func() {
		ln.Close()
		<-done
		wg.Wait()
	}
}

func TestRaceHTTPMultiRoundsAndBetweenRounds(t *testing.T) {
	addr, closeFn := scriptConnServer(t, 5, func(_ int, _ []byte) string {
		return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	})
	defer closeFn()
	base := "http://" + addr
	single := RawHTTPRequest{Method: "GET", URL: base + "/race"}
	between := RawHTTPRequest{Method: "POST", URL: base + "/reset", Body: []byte("x"), Headers: []Header{{Name: "Content-Length", Value: "1"}}}
	res, err := RaceHTTP(context.Background(), RaceHTTPRequest{
		Requests: []RawHTTPRequest{single, {Method: "GET", URL: base + "/race2"}},
		Rounds:   2, BetweenRounds: &between,
	}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	if res.Rounds != 2 || res.Count != 4 || len(res.Attempts) != 4 || len(res.BetweenAttempts) != 1 {
		t.Fatalf("result = rounds %d count %d attempts %d between %d", res.Rounds, res.Count, len(res.Attempts), len(res.BetweenAttempts))
	}
	if len(res.Buckets) != 1 || res.Buckets[0].Count != 4 {
		t.Fatalf("buckets = %+v", res.Buckets)
	}
}

func TestRaceHTTPBetweenSendCheckFailureIsNotTransportError(t *testing.T) {
	addr, closeFn := scriptConnServer(t, 3, func(_ int, _ []byte) string {
		return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	})
	defer closeFn()
	req := RawHTTPRequest{Method: "GET", URL: "http://" + addr + "/race"}
	between := RawHTTPRequest{
		Method: "POST", URL: "http://" + addr + "/reset", Body: []byte("x"),
		Headers:   []Header{{Name: "Content-Length", Value: "1"}},
		SendCheck: func() error { return errors.New("lease lost") },
	}
	res, err := RaceHTTP(context.Background(), RaceHTTPRequest{
		Requests: []RawHTTPRequest{req, req}, Rounds: 2, BetweenRounds: &between,
	}, (&net.Dialer{}).DialContext)
	if err == nil || !strings.Contains(err.Error(), "lease lost") {
		t.Fatalf("between SendCheck error = %v", err)
	}
	if res.TransportError {
		t.Fatalf("lease refusal was classified as target transport failure: %+v", res)
	}
	if len(res.BetweenAttempts) != 1 || res.BetweenAttempts[0].TransportError {
		t.Fatalf("between attempt transport flag = %+v", res.BetweenAttempts)
	}
}

func TestRaceHTTPTotalRequestCap(t *testing.T) {
	dialed := 0
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed++
		return nil, WrapLocalError(fmt.Errorf("stop"))
	}
	req := RawHTTPRequest{Method: "GET", URL: "http://127.0.0.1:1/x"}
	_, err := RaceHTTP(context.Background(), RaceHTTPRequest{Single: &req, Count: 32, Rounds: 9}, dial)
	if err == nil || !strings.Contains(err.Error(), "exceed 256") {
		t.Fatalf("over-cap error = %v", err)
	}
	if dialed != 0 {
		t.Fatalf("over-cap request dialed %d times", dialed)
	}
	_, err = RaceHTTP(context.Background(), RaceHTTPRequest{Single: &req, Count: 2, Rounds: 1, BetweenRounds: &req}, dial)
	if err == nil || !strings.Contains(err.Error(), "requires rounds >= 2") {
		t.Fatalf("between with one round error = %v", err)
	}
	_, err = RaceHTTP(context.Background(), RaceHTTPRequest{Single: &req, Count: 32, Rounds: 8}, dial)
	if err == nil || strings.Contains(err.Error(), "exceed 256") {
		t.Fatalf("exact cap should pass shape validation, err=%v dialed=%d", err, dialed)
	}
	if dialed == 0 {
		t.Fatal("exact-cap request never reached dial")
	}
}

func TestWireResponseShapeDechunksBeforeSkeleton(t *testing.T) {
	headers := []Header{{Name: "Content-Type", Value: "application/json"}, {Name: "Transfer-Encoding", Value: "chunked"}}
	a := RawHTTPResult{StatusCode: 200, Headers: headers, Body: []byte("7\r\n{\"a\":1}\r\n0\r\n\r\n")}
	b := RawHTTPResult{StatusCode: 200, Headers: headers, Body: []byte("7\r\n{\"b\":1}\r\n0\r\n\r\n")}
	sa, _, _ := wireResponseShape(a)
	sb, _, _ := wireResponseShape(b)
	if sa == sb {
		t.Fatalf("different chunked JSON bodies merged into the same skeleton %q", sa)
	}
	plain := RawHTTPResult{StatusCode: 200, Headers: []Header{{Name: "Content-Type", Value: "application/json"}}, Body: []byte(`{"a":1}`)}
	sp, _, _ := wireResponseShape(plain)
	if sa != sp {
		t.Fatalf("chunked skeleton %q != decoded body skeleton %q", sa, sp)
	}
}

func TestNormalizeDesyncPartRejectsSchemeLessRelativeURL(t *testing.T) {
	carrier := RawHTTPRequest{Method: "POST", URL: "http://127.0.0.1:9/car", Body: []byte("x")}
	req := DesyncProbeRequest{
		Carrier:  carrier,
		Smuggled: RawHTTPRequest{Method: "GET", URL: "/admin"},
		Follower: RawHTTPRequest{Method: "GET", URL: ".alt.test/witness"},
	}
	if _, err := CompileDesyncProbe(req); err == nil || !strings.Contains(err.Error(), "must be absolute or start with /") {
		t.Fatalf("scheme-less follower URL error = %v", err)
	}
}

func TestCompileDesyncProbeExactFramingAndVHosts(t *testing.T) {
	carrier := RawHTTPRequest{
		Method: "POST", URL: "http://127.0.0.1:9/car",
		Headers: []Header{{Name: "Host", Value: "internal.vhost.invalid"}, {Name: "X-Carrier", Value: "1"}},
		Body:    []byte("x"),
	}
	smuggled := RawHTTPRequest{Method: "GET", URL: "/admin", Headers: []Header{{Name: "Host", Value: "internal.router"}}}
	follower := RawHTTPRequest{Method: "GET", URL: "/witness", Headers: []Header{{Name: "Host", Value: "internal.vhost.invalid"}}}
	compiled, err := CompileDesyncProbe(DesyncProbeRequest{Carrier: carrier, Smuggled: smuggled, Follower: follower})
	if err != nil {
		t.Fatal(err)
	}
	byVariant := map[string]DesyncCompiled{}
	for _, c := range compiled {
		byVariant[c.Variant] = c
	}
	// Recompute expected smuggled wire through the same vhost rules.
	normalizedSmuggled := RawHTTPRequest{Method: "GET", URL: "http://127.0.0.1:9/admin", Headers: []Header{{Name: "Host", Value: "internal.router"}}, AllowAmbiguousFraming: true, AllowArbitraryHost: true}
	sh, sb, _, err := normalizedSmuggled.BuildRequest()
	if err != nil {
		t.Fatal(err)
	}
	smuggledWire := string(sh) + string(sb)
	clte := byVariant[DesyncCLTE]
	wantCLTEBody := "1\r\nx\r\n0\r\n\r\n" + smuggledWire
	if string(clte.CarrierBody) != wantCLTEBody {
		t.Fatalf("cl_te body = %q, want %q", clte.CarrierBody, wantCLTEBody)
	}
	if !strings.Contains(string(clte.CarrierHead), "Content-Length: "+fmt.Sprint(len(wantCLTEBody))+"\r\n") ||
		!strings.Contains(string(clte.CarrierHead), "Transfer-Encoding: chunked\r\n") ||
		!strings.Contains(string(clte.CarrierHead), "Connection: keep-alive\r\n") ||
		!strings.HasPrefix(string(clte.CarrierHead), "POST /car HTTP/1.1\r\n") ||
		!strings.Contains(string(clte.CarrierHead), "Host: internal.vhost.invalid\r\n") {
		t.Fatalf("cl_te head = %q", clte.CarrierHead)
	}
	tecl := byVariant[DesyncTECL]
	chunkData := "x" + smuggledWire
	chunkLine := fmt.Sprintf("%x\r\n", len(chunkData))
	wantTECLBody := chunkLine + chunkData + "\r\n0\r\n\r\n"
	if string(tecl.CarrierBody) != wantTECLBody {
		t.Fatalf("te_cl body = %q, want %q", tecl.CarrierBody, wantTECLBody)
	}
	if !strings.Contains(string(tecl.CarrierHead), "Content-Length: "+fmt.Sprint(len(chunkLine))+"\r\n") {
		t.Fatalf("te_cl head = %q", tecl.CarrierHead)
	}
	dual := byVariant[DesyncDualCL]
	wantDualBody := "x" + smuggledWire
	if string(dual.CarrierBody) != wantDualBody ||
		!strings.Contains(string(dual.CarrierHead), "Content-Length: 1\r\n") ||
		!strings.Contains(string(dual.CarrierHead), "Content-Length: "+fmt.Sprint(len(wantDualBody))+"\r\n") {
		t.Fatalf("dual_cl head=%q body=%q", dual.CarrierHead, dual.CarrierBody)
	}
	for variant, needle := range map[string]string{
		DesyncTEObfVTab:     "Transfer-Encoding\x0b: chunked\r\n",
		DesyncTEObfTab:      "Transfer-Encoding\t: chunked\r\n",
		DesyncTEObfSpaceCol: "Transfer-Encoding : chunked\r\n",
	} {
		if !strings.Contains(string(byVariant[variant].CarrierHead), needle) {
			t.Errorf("%s head missing %q: %q", variant, needle, byVariant[variant].CarrierHead)
		}
	}
}

func TestDesyncProbeRawWireFollowerConnectsToCarrierAuthority(t *testing.T) {
	addr, closeFn := scriptConnServer(t, 2, func(n int, _ []byte) string {
		base := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nbase"
		if n == 0 {
			return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbase"
		}
		return base + base
	})
	defer closeFn()
	var dialAddrs []string
	var mu sync.Mutex
	dial := func(ctx context.Context, network, target string) (net.Conn, error) {
		mu.Lock()
		dialAddrs = append(dialAddrs, target)
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, target)
	}
	rawFollower := []byte("GET /witness HTTP/1.1\r\nHost: internal.vhost.invalid\r\n\r\n")
	req := DesyncProbeRequest{
		Carrier:  RawHTTPRequest{Method: "POST", URL: "http://" + addr + "/car", Headers: []Header{{Name: "Host", Value: "internal.vhost.invalid"}, {Name: "Content-Length", Value: "1"}}, Body: []byte("x")},
		Smuggled: RawHTTPRequest{Method: "GET", URL: "/admin", Headers: []Header{{Name: "Host", Value: "internal.router"}}},
		Follower: RawHTTPRequest{URL: "http://127.0.0.1:1/other-host", RawWire: rawFollower},
		Variants: []string{DesyncCLTE},
	}
	res, err := DesyncProbe(context.Background(), req, dial)
	if err != nil {
		t.Fatal(err)
	}
	if res.Baseline.StatusCode != 200 || len(res.Variants) != 1 || !res.Variants[0].BaselineMatch {
		t.Fatalf("raw-wire baseline probe = %+v", res)
	}
	if len(dialAddrs) != 2 {
		t.Fatalf("dial count = %d, want baseline + variant (2): %v", len(dialAddrs), dialAddrs)
	}
	for _, target := range dialAddrs {
		if target != addr {
			t.Fatalf("dial target = %q, want carrier authority %q", target, addr)
		}
	}
}

func TestDesyncProbePinnedVHostAndFollowerDeviation(t *testing.T) {
	var dialAddrs []string
	var mu sync.Mutex
	addr, closeFn := scriptConnServer(t, 3, func(n int, data []byte) string {
		base := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nbase"
		if n == 0 {
			return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbase"
		}
		if n == 1 {
			return base + base
		}
		return base + "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nX-Changed: yes\r\nContent-Length: 4\r\n\r\ndeny"
	})
	defer closeFn()
	dial := func(ctx context.Context, network, target string) (net.Conn, error) {
		mu.Lock()
		dialAddrs = append(dialAddrs, target)
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, target)
	}
	base := "http://" + addr
	req := DesyncProbeRequest{
		Carrier:  RawHTTPRequest{Method: "POST", URL: base + "/car", Headers: []Header{{Name: "Host", Value: "internal.vhost.invalid"}, {Name: "Content-Length", Value: "1"}}, Body: []byte("x")},
		Smuggled: RawHTTPRequest{Method: "GET", URL: "/admin", Headers: []Header{{Name: "Host", Value: "internal.router"}}},
		Follower: RawHTTPRequest{Method: "GET", URL: "/witness", Headers: []Header{{Name: "Host", Value: "internal.vhost.invalid"}}},
		Variants: []string{DesyncCLTE, DesyncTECL},
	}
	res, err := DesyncProbe(context.Background(), req, dial)
	if err != nil {
		t.Fatal(err)
	}
	if res.Baseline.StatusCode != 200 || len(res.Variants) != 2 {
		t.Fatalf("baseline=%+v variants=%d", res.Baseline.StatusCode, len(res.Variants))
	}
	if !res.Variants[0].BaselineMatch || res.Variants[0].StatusChanged || res.Variants[0].HeadersChanged || res.Variants[0].SkeletonChanged {
		t.Fatalf("cl_te variant = %+v", res.Variants[0])
	}
	tecl := res.Variants[1]
	if tecl.BaselineMatch || !tecl.StatusChanged || !tecl.HeadersChanged || !tecl.SkeletonChanged || !strings.Contains(tecl.Deviation, "status 403") {
		t.Fatalf("te_cl deviation = %+v", tecl)
	}
	for _, a := range dialAddrs {
		if a != addr {
			t.Fatalf("dial target = %q, want pinned carrier addr %q", a, addr)
		}
	}
	if len(dialAddrs) != 3 {
		t.Fatalf("dial count = %d, want 3 (baseline + 2 variants)", len(dialAddrs))
	}
}
