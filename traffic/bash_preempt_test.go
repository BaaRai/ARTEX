package traffic

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/traffic/rewrite"
)

func bashSample(taskID, id string, status int, body string, duration int64) BashLoopSample {
	return BashLoopSample{
		TaskID: taskID, ExchangeID: id, Method: "GET", Host: "target.test", Template: "/api/loop",
		Status: status, ContentType: "application/json", Header: http.Header{"Content-Type": {"application/json"}},
		Body: []byte(body), DurationMS: duration,
	}
}

func TestBashPreemptRepeatConfiguration(t *testing.T) {
	t.Setenv(BashPreemptRepeatEnv, "")
	if got := BashPreemptRepeat(); got != 80 {
		t.Fatalf("default repeat = %d, want 80", got)
	}
	t.Setenv(BashPreemptRepeatEnv, "7")
	if got := BashPreemptRepeat(); got != 7 {
		t.Fatalf("configured repeat = %d, want 7", got)
	}
	for _, bad := range []string{"0", "-3", "nope", "10000000"} {
		t.Setenv(BashPreemptRepeatEnv, bad)
		if got := BashPreemptRepeat(); got != 80 {
			t.Fatalf("invalid repeat %q = %d, want 80", bad, got)
		}
	}
}

func TestBashLoopGuardPreemptsAfterRepeatAndAnswers429(t *testing.T) {
	g := newBashLoopGuard(80)
	var cancels atomic.Int64
	call := g.BeginBashCall("42", func() { cancels.Add(1) })
	defer call.Finish()
	for i := 1; i <= 79; i++ {
		g.ObserveResponse(bashSample("42", "id-"+itoa(i), 200, `{"ok":true}`, 50))
	}
	if cancels.Load() != 0 {
		t.Fatalf("cancel fired before 80th response")
	}
	if resp := g.PreemptResponse("42", "GET", &url.URL{Scheme: "http", Host: "target.test", Path: "/api/loop"}); resp != nil {
		t.Fatalf("preempt response before threshold: %+v", resp)
	}
	g.ObserveResponse(bashSample("42", "id-80", 200, `{"ok":true}`, 50))
	if cancels.Load() != 1 {
		t.Fatalf("cancel calls = %d, want 1", cancels.Load())
	}
	u := &url.URL{Scheme: "http", Host: "target.test", Path: "/api/loop"}
	resp := g.PreemptResponse("42", "GET", u)
	if resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("synthetic preempt response = %+v", resp)
	}
	wantBody := "[ARTEX-PROXY: loop preempted after 80 identical responses]"
	if string(resp.Body) != wantBody {
		t.Fatalf("synthetic body = %q, want %q", resp.Body, wantBody)
	}
	if resp.Header.Get("Content-Type") == "" {
		t.Fatalf("synthetic response has no content type")
	}
	if got := g.PreemptResponse("42", "POST", u); got != nil {
		t.Fatalf("different method was preempted: %+v", got)
	}
	if got := g.PreemptResponse("42", "GET", &url.URL{Scheme: "http", Host: "target.test", Path: "/other"}); got != nil {
		t.Fatalf("different endpoint was preempted: %+v", got)
	}
	if got := g.PreemptResponse("99", "GET", u); got != nil {
		t.Fatalf("other task was preempted: %+v", got)
	}
	digest := call.Finish()
	for _, want := range []string{"GET", "target.test/api/loop", "status 200", "skeleton", "last exchange_id id-80", "change angle"} {
		if !strings.Contains(digest, want) {
			t.Errorf("digest missing %q: %s", want, digest)
		}
	}
	if again := call.Finish(); again != "" {
		t.Fatalf("second Finish returned %q", again)
	}
}

func TestBashLoopGuardResetsOnValueSignatureAndLatency(t *testing.T) {
	t.Run("value delta", func(t *testing.T) {
		g := newBashLoopGuard(3)
		var cancels atomic.Int64
		call := g.BeginBashCall("7", func() { cancels.Add(1) })
		defer call.Finish()
		g.ObserveResponse(bashSample("7", "a", 200, `{"count":1}`, 20))
		g.ObserveResponse(bashSample("7", "b", 200, `{"count":1}`, 20))
		g.ObserveResponse(bashSample("7", "c", 200, `{"count":2}`, 20)) // scalar field changes: reset
		if cancels.Load() != 0 {
			t.Fatalf("value change did not reset the streak")
		}
		g.ObserveResponse(bashSample("7", "d", 200, `{"count":2}`, 20))
		g.ObserveResponse(bashSample("7", "e", 200, `{"count":2}`, 20))
		if cancels.Load() != 0 {
			t.Fatalf("cancel fired before a new streak of 3")
		}
		g.ObserveResponse(bashSample("7", "f", 200, `{"count":2}`, 20))
		if cancels.Load() != 1 {
			t.Fatalf("cancel calls = %d, want 1 after a fresh streak of 3", cancels.Load())
		}
	})
	t.Run("signature change", func(t *testing.T) {
		g := newBashLoopGuard(3)
		var cancels atomic.Int64
		call := g.BeginBashCall("7", func() { cancels.Add(1) })
		defer call.Finish()
		g.ObserveResponse(bashSample("7", "a", 404, `s1`, 20))
		g.ObserveResponse(bashSample("7", "b", 404, `s1`, 20))
		g.ObserveResponse(bashSample("7", "c", 404, `different page`, 20))
		if cancels.Load() != 0 {
			t.Fatalf("signature change did not reset the streak")
		}
		g.ObserveResponse(bashSample("7", "d", 404, `different page`, 20))
		if cancels.Load() != 0 {
			t.Fatalf("cancel fired before the new signature repeated 3 times")
		}
		g.ObserveResponse(bashSample("7", "e", 404, `different page`, 20))
		if cancels.Load() != 1 {
			t.Fatalf("cancel calls = %d, want 1", cancels.Load())
		}
	})
	t.Run("latency jump", func(t *testing.T) {
		g := newBashLoopGuard(80)
		var cancels atomic.Int64
		call := g.BeginBashCall("7", func() { cancels.Add(1) })
		defer call.Finish()
		for i := 0; i < 8; i++ {
			g.ObserveResponse(bashSample("7", "warm-"+itoa(i), 200, `{"ok":true}`, 50))
		}
		g.ObserveResponse(bashSample("7", "slow", 200, `{"ok":true}`, 400))
		if cancels.Load() != 0 {
			t.Fatalf("latency jump did not reset before threshold")
		}
		for i := 1; i <= 79; i++ {
			g.ObserveResponse(bashSample("7", "steady-"+itoa(i), 200, `{"ok":true}`, 50))
		}
		if cancels.Load() != 0 {
			t.Fatalf("cancel fired after a latency reset and only 79 identical responses")
		}
		g.ObserveResponse(bashSample("7", "steady-80", 200, `{"ok":true}`, 50))
		if cancels.Load() != 1 {
			t.Fatalf("cancel calls = %d, want 1", cancels.Load())
		}
	})
}

func TestBashLoopGuardBoundsEndpointsAndBodies(t *testing.T) {
	g := newBashLoopGuard(100)
	call := g.BeginBashCall("9", nil)
	defer call.Finish()
	big := strings.Repeat("x", bashPreemptMaxBodyBytes*2)
	for i := 0; i < bashPreemptMaxEndpoints+20; i++ {
		s := bashSample("9", "id-"+itoa(i), 200, big, 10)
		s.Template = "/api/loop/" + itoa(i)
		g.ObserveResponse(s)
	}
	if got := len(call.endpoints); got != bashPreemptMaxEndpoints {
		t.Fatalf("tracked endpoints = %d, want cap %d", got, bashPreemptMaxEndpoints)
	}
	for key, st := range call.endpoints {
		if len(st.body) > bashPreemptMaxBodyBytes {
			t.Fatalf("endpoint %+v stored %d body bytes, cap %d", key, len(st.body), bashPreemptMaxBodyBytes)
		}
		if !st.bodyTruncated {
			t.Fatalf("endpoint %+v did not mark oversized body truncated", key)
		}
	}
}

func TestBashLoopGuardTruncatedBodyBreaksStreak(t *testing.T) {
	g := newBashLoopGuard(3)
	var cancels atomic.Int64
	call := g.BeginBashCall("7", func() { cancels.Add(1) })
	defer call.Finish()
	for i := 0; i < 5; i++ {
		s := bashSample("7", "id-"+itoa(i), 200, `{"ok":true}`, 20)
		s.BodyTruncated = true
		g.ObserveResponse(s)
	}
	if cancels.Load() != 0 {
		t.Fatalf("truncated identical bodies preempted the call")
	}
}

func TestBashLoopGuardLiveEnabledGate(t *testing.T) {
	g := newBashLoopGuard(2)
	var allow atomic.Bool
	g.SetEnabled(allow.Load)
	if call := g.BeginBashCall("1", nil); call != nil {
		t.Fatalf("disabled guard registered a call")
	}
	allow.Store(true)
	var cancels atomic.Int64
	call := g.BeginBashCall("1", func() { cancels.Add(1) })
	defer call.Finish()
	g.ObserveResponse(bashSample("1", "a", 200, `{"ok":true}`, 20))
	g.ObserveResponse(bashSample("1", "b", 200, `{"ok":true}`, 20))
	if cancels.Load() != 1 {
		t.Fatalf("enabled guard did not preempt: cancels=%d", cancels.Load())
	}
	u := &url.URL{Scheme: "http", Host: "target.test", Path: "/api/loop"}
	if resp := g.PreemptResponse("1", "GET", u); resp == nil {
		t.Fatalf("enabled guard did not answer synthetic 429")
	}
	allow.Store(false)
	if resp := g.PreemptResponse("1", "GET", u); resp != nil {
		t.Fatalf("disabled guard still short-circuited: %+v", resp)
	}
	allow.Store(true)
	if resp := g.PreemptResponse("1", "GET", u); resp != nil {
		t.Fatalf("re-enabled guard revived a pre-switch refusal: %+v", resp)
	}
}

func TestBashLoopGuardResetCallsOnCaptureTransition(t *testing.T) {
	g := newBashLoopGuard(2)
	var allow atomic.Bool
	allow.Store(true)
	g.SetEnabled(allow.Load)
	var cancels atomic.Int64
	call := g.BeginBashCall("7", func() { cancels.Add(1) })
	defer call.Finish()
	g.ObserveResponse(bashSample("7", "a", 200, `{"ok":true}`, 20))
	// Capture toggles off then on without any guard operation in between.
	allow.Store(false)
	allow.Store(true)
	g.ResetCalls()
	g.ObserveResponse(bashSample("7", "b", 200, `{"ok":true}`, 20))
	if cancels.Load() != 0 {
		t.Fatalf("pre-transition streak revived after reset: cancels=%d", cancels.Load())
	}
}

func TestBashLoopGuardComparesComplete20KiBResponses(t *testing.T) {
	g := newBashLoopGuard(3)
	var cancels atomic.Int64
	call := g.BeginBashCall("7", func() { cancels.Add(1) })
	defer call.Finish()
	body := `{"pad":"` + strings.Repeat("a", 20<<10) + `"}`
	for i := 0; i < 3; i++ {
		g.ObserveResponse(bashSample("7", "id-"+itoa(i), 200, body, 20))
	}
	if cancels.Load() != 1 {
		t.Fatalf("complete 20 KiB responses did not preempt: cancels=%d", cancels.Load())
	}
}

func TestBashLoopGuardIgnoresRewrittenExchanges(t *testing.T) {
	t.Setenv(BashPreemptRepeatEnv, "3")
	tr, _ := openTraffic(t)
	var cancels atomic.Int64
	call := tr.BashLoopGuard().BeginBashCall("42", func() { cancels.Add(1) })
	defer call.Finish()
	u, err := url.Parse("http://target.test/api/loop")
	if err != nil {
		t.Fatal(err)
	}
	rq := requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{"Cookie": {"sid=x"}}}
	rs := responseView{status: 200, header: http.Header{"Content-Type": {"application/json"}}, body: []byte(`{"ok":true}`)}
	rewritten := []rewrite.TraceLine{{Field: "body", Action: "replace", Outcome: rewrite.OutcomeApplied}}
	for i := 0; i < 5; i++ {
		tr.recordViews(rq, rs, rewritten, "42", 20)
	}
	if cancels.Load() != 0 {
		t.Fatalf("rewritten exchanges fed the preemption streak")
	}
	for i := 0; i < 3; i++ {
		tr.recordViews(rq, rs, nil, "42", 20)
	}
	if cancels.Load() != 1 {
		t.Fatalf("unrewritten exchanges did not preempt: cancels=%d", cancels.Load())
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestBashLoopGuardProxyShortCircuit(t *testing.T) {
	t.Setenv(BashPreemptRepeatEnv, "3")
	var hits atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer origin.Close()
	tr, _, proxyURL := startProxy(t)
	var cancels atomic.Int64
	call := tr.BashLoopGuard().BeginBashCall("42", func() { cancels.Add(1) })
	defer call.Finish()
	client := proxyClient(t, tr, tr.TaskProxyURL(proxyURL, "42", true))
	for i := 0; i < 3; i++ {
		resp, err := client.Get(origin.URL + "/api/loop")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("request %d status = %d", i, resp.StatusCode)
		}
	}
	if hits.Load() != 3 {
		t.Fatalf("origin hits = %d, want 3", hits.Load())
	}
	resp, err := client.Get(origin.URL + "/api/loop")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("excess status = %d, want 429; body=%q", resp.StatusCode, body)
	}
	if string(body) != "[ARTEX-PROXY: loop preempted after 3 identical responses]" {
		t.Fatalf("excess body = %q", body)
	}
	if hits.Load() != 3 {
		t.Fatalf("excess request reached origin: hits = %d", hits.Load())
	}
	if cancels.Load() != 1 {
		t.Fatalf("cancel calls = %d, want 1", cancels.Load())
	}
}
