package replaytest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// A shell command that prints megabytes must not put megabytes into the next request:
// the result is capped, the cap is reported in the result itself, and what the cap kept
// is saved (complete) to a file the agent can read.

const (
	largeOutputBytes = 5 << 20
	largeOutputName  = "large-output.txt"
	// largeBashRequestCeiling is the most the request that carries the capped result may be
	// (measured 69.2 KB with 30.5 KB of tool results; eight percent headroom).
	largeBashRequestCeiling = 75000
)

var (
	// Norma v0.10: the result keeps the tail, says how many bytes of the beginning it left out,
	// and names a copy of the COMPLETE output with its size, line count and SHA-256 (v0.4-v0.9
	// reported KB and saved only what the cap kept).
	reOmitted  = regexp.MustCompile(`\[(\d+) bytes of earlier output omitted`)
	reSavedTo  = regexp.MustCompile(`Output too large: full (\d+) bytes / (\d+) lines\.\s*Full output saved to\s+(\S+)\s+sha256 ([0-9a-f]{64})\s*</persisted-output>`)
	largeBytes = func() []byte {
		line := "line of the large local output 0123456789 abcdefghij\n"
		return bytes.Repeat([]byte(line), largeOutputBytes/len(line)+1)[:largeOutputBytes]
	}()
)

// largeBashRun is one run of the scenario's worker under a variant.
type largeBashRun struct {
	r     *rig
	g     *graph
	obs   *observation
	out   outcome
	wired *wire
}

func runLargeBash(t *testing.T, a adapter, v variant) *largeBashRun {
	t.Helper()
	setFlags(t, v.flags)
	r := newRig(t)
	g := r.newGraph("large bash goal", markerAlpha+" probe")
	if err := os.WriteFile(filepath.Join(r.dir, largeOutputName), largeBytes, 0o600); err != nil {
		t.Fatalf("write the local output: %v", err)
	}
	doc := trackedFixture(t, "large-bash")
	w := startWire(t, doc, r.placeholders())
	out := r.runWorker(r.worker(providerConfig(a, w, noRetry)), g)
	o := &observation{sc: scenario{id: "scenario-large-bash", a: a}, v: v, doc: doc, flags: effectiveFlags(), reqs: w.requests(t), usage: r.usageRows(g), counts: w.srv.Counts(), reason: out.reason}
	return &largeBashRun{r: r, g: g, obs: o, out: out, wired: w}
}

func TestScenarioLargeBashResultIsCappedAndSavedInEveryVariant(t *testing.T) {
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			run := runLargeBash(t, ollamaStream, v)
			if run.out.err != nil || run.out.reason != "completed" {
				t.Fatalf("worker: reason %q, error %v", run.out.reason, run.out.err)
			}
			reqs := run.obs.reqs
			if len(reqs) != 3 {
				t.Fatalf("%d requests, want 3 (the large command, the bounded read, the end)", len(reqs))
			}
			// The cap holds on every request, and nothing like 5 MiB is on the wire.
			checkToolResultBoundsSlack(t, run.obs, false, spillCapSlack)
			for i, rq := range reqs {
				if rq.BodyBytes > largeBashRequestCeiling {
					t.Errorf("request %d is %d bytes, above its ceiling of %d: the output was not capped", i, rq.BodyBytes, largeBashRequestCeiling)
				}
			}
			texts := toolResultTexts(t, "openai-chat", reqs[1].Body)
			if len(texts) != 1 {
				t.Fatalf("%d tool results in the second request, want 1", len(texts))
			}
			big := texts[0]
			if len(big) < 20000 || len(big) > toolResultCap+spillCapSlack {
				t.Errorf("the capped result is %d characters, want 20000 to %d", len(big), toolResultCap)
			}
			// The result says how much it left out, and that is what was left out.
			m := reOmitted.FindStringSubmatch(big)
			if m == nil {
				t.Fatalf("the capped result does not say what it omitted")
			}
			if n, _ := strconv.Atoi(m[1]); n < largeOutputBytes-toolResultCap-spillCapSlack || n > largeOutputBytes-toolResultCap/2 {
				t.Errorf("the result reports %d bytes omitted of a %d-byte output", n, largeOutputBytes)
			}
			// The complete output is saved to a file named in the result, inside the run's own
			// spill directory; the file is the size the marker states, is the output byte for
			// byte, and matches the SHA-256 the result gives.
			s := reSavedTo.FindStringSubmatch(big)
			if s == nil {
				t.Fatalf("the capped result names no saved file: %.200q", big[max(0, len(big)-300):])
			}
			path := s[3]
			if !strings.HasPrefix(path, filepath.Join(run.r.dir, "spill")+string(filepath.Separator)) {
				t.Errorf("the saved file %s is outside the spill directory of the run", path)
			}
			saved, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("the saved file cannot be read: %v", err)
			}
			if want, _ := strconv.Atoi(s[1]); len(saved) != want {
				t.Errorf("the saved file is %d bytes, the marker says %d", len(saved), want)
			}
			if !bytes.Equal(saved, largeBytes) {
				t.Errorf("the saved file is not the complete output")
			}
			if sum := sha256.Sum256(saved); hex.EncodeToString(sum[:]) != s[4] {
				t.Errorf("the saved file does not match the SHA-256 in the result")
			}
			// The command's own file is untouched and a bounded read of it comes back small.
			if got, err := os.ReadFile(filepath.Join(run.r.dir, largeOutputName)); err != nil || !bytes.Equal(got, largeBytes) {
				t.Errorf("the local output file changed or is unreadable: %v", err)
			}
			small := toolResultTexts(t, "openai-chat", reqs[2].Body)
			if len(small) != 2 || len(small[1]) > 1000 || !strings.Contains(small[1], "line of the large local output") {
				t.Errorf("the bounded read of the output came back as %d results, second of %d characters", len(small), len(small[len(small)-1]))
			}
			t.Logf("%s: request 1 is %d bytes with a tool result of %d characters; saved file %d bytes", v.name, reqs[1].BodyBytes, len(big), len(saved))
		})
	}
}
