package replaytest

import (
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- tools that reach outside the process

// Under go test the tool isolation of the product is off, so a scripted Grep would let the
// SDK run an npm install from the network to find ripgrep. The variable stops that, and it
// must be set before any harness run starts: TestMain sets it, and newRig refuses to run
// without it.
func TestRipgrepInstallIsOffBeforeAnyHarnessRun(t *testing.T) {
	if got := os.Getenv(ripgrepGuard); got == "" {
		t.Fatalf("%s is not set: a scripted Grep could install ripgrep from the network", ripgrepGuard)
	}
	if err := ripgrepGuardSet(); err != nil {
		t.Fatal(err)
	}
}

func TestRipgrepGuardCheckRefusesAnUnsetVariable(t *testing.T) {
	t.Setenv(ripgrepGuard, "")
	if err := ripgrepGuardSet(); err == nil {
		t.Error("an empty guard variable was accepted")
	}
}

// ---- the commit stamp

func TestCommitStampIsRefusedAsUnknownWhenAReportIsWritten(t *testing.T) {
	for _, tc := range []struct {
		commit    string
		reportSet bool
		ok        bool
	}{
		{"unknown", true, false},
		{"", true, false},
		{"unknown", false, true},
		{"a5766fcd0e249f554c1dd089bff8bae2eaad8836", true, true},
	} {
		if err := commitStampFits(tc.commit, tc.reportSet); (err == nil) != tc.ok {
			t.Errorf("commit %q, report set %v: error %v, want ok=%v", tc.commit, tc.reportSet, err, tc.ok)
		}
	}
}

func TestBuildCommitReadsTheEnvironmentOfTheGate(t *testing.T) {
	t.Setenv("ARTEX_REPLAY_COMMIT", "0123456789abcdef0123456789abcdef01234567")
	if got := buildCommit(); got != "0123456789abcdef0123456789abcdef01234567" {
		t.Errorf("buildCommit() = %q", got)
	}
}

// ---- the pairing of tap bodies and exchanges

func stalledWire(t *testing.T) *wire {
	t.Helper()
	doc := fixtureDoc("stall-pair", jsonOf("openai-chat"), "scripted", []string{"node_detail"},
		laneDoc("worker-alpha", workerMatch(markerAlpha), false, "fail",
			faultStep(`{"kind":"stall","ms":4000}`), faultStep(`{"kind":"stall","ms":4000}`)))
	return startWire(t, doc, nil)
}

func post(t *testing.T, w *wire, session string) {
	t.Helper()
	body := `{"model":"m","messages":[{"role":"user","content":"` + markerAlpha + `"}]}`
	req, err := http.NewRequest(http.MethodPost, w.url()+"/v1/chat/completions", strings.NewReader(body))
	if err != nil {
		t.Error(err)
		return
	}
	req.Header.Set("X-Session-Id", session)
	client := &http.Client{Timeout: 10 * time.Second}
	if resp, err := client.Do(req); err == nil {
		resp.Body.Close()
	}
}

// requests pairs bodies and exchanges by arrival, which is only right while requests do not
// overlap. Two requests in flight at once on one wire must be reported, never paired.
func TestTwoRequestsInFlightTogetherAreReportedNotPaired(t *testing.T) {
	w := stalledWire(t)
	if err := w.pairingError(); err != nil {
		t.Fatalf("a wire that has seen nothing: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); post(t, w, "exp1-worker-i1") }()
	waitUntil(t, "the first request to be held", func() bool { return len(w.exchanges()) == 1 })
	if err := w.pairingError(); err != nil {
		t.Fatalf("one request in flight: %v", err)
	}
	wg.Add(1)
	go func() { defer wg.Done(); post(t, w, "exp1-worker-i2") }()
	waitUntil(t, "the second request to be held", func() bool { return len(w.exchanges()) == 2 })
	err := w.pairingError()
	if err == nil {
		t.Fatal("two requests in flight at once were not reported")
	}
	if !strings.Contains(err.Error(), "sequential") {
		t.Errorf("the report does not say the pairing needs sequential runs: %v", err)
	}
	// Release the held requests; the wire then ends the test clean.
	if err := w.srv.Close(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
}

func TestSequentialRequestsAreNotReported(t *testing.T) {
	doc := fixtureDoc("seq-pair", jsonOf("openai-chat"), "scripted", []string{"node_detail"},
		laneDoc("worker-alpha", workerMatch(markerAlpha), false, "end_turn", textStep("one", ""), textStep("two", "")))
	w := startWire(t, doc, nil)
	for i := 0; i < 2; i++ {
		post(t, w, "exp1-worker-i1")
	}
	if err := w.pairingError(); err != nil {
		t.Fatalf("sequential requests: %v", err)
	}
	if got := len(w.requests(t)); got != 2 {
		t.Fatalf("%d requests paired, want 2", got)
	}
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
