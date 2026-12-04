package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// P0-B closure criterion (V1): the stall-escalation pin is invisible unless it
// leaves an observable trace, so the armed state of a deployed instance can be
// verified without waiting for a real firing. Two legs:
//   - unit: applying the escalation pin emits one log line carrying the marker,
//     the task id and the profile id; no line when the pin does not apply.
//   - deployed probe: against the live panel + shared DB (skipped in bare CI)
//     the escalation setting is set and names a profile that sits in task 9's
//     LLM chain — i.e. the escalation can actually fire there.
//
// Post-deploy grep: docker logs artex-artex-1 2>&1 | grep 'stall-escalation'

const stallEscalationLogMarker = "stall-escalation"

func TestStallEscalationPinEmitsLogLine(t *testing.T) {
	m, task, _, escID, addToolActions := newStallTestTask(t, "logline")
	e := NewEngine(m)

	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	dispatch := func(wantPinned bool) string {
		buf.Reset()
		_, work, cancel, ok := e.intentWorkContext(context.Background(), task)
		if !ok {
			t.Fatal("intentWorkContext failed")
		}
		defer cancel(nil)
		if _, pinned := llmProfilePinFrom(work); pinned != wantPinned {
			t.Fatalf("pin state changed under this test: got %v, want %v", pinned, wantPinned)
		}
		return buf.String()
	}

	// Off: no escalation line at all.
	if out := dispatch(false); strings.Contains(out, stallEscalationLogMarker) {
		t.Fatalf("feature off emitted escalation line: %q", out)
	}

	// Armed but below threshold: still no pin, still no line.
	addToolActions(stallEscalateThreshold - 1)
	if err := m.pg.SetSetting(stallEscalateSettingKey, strconv.FormatInt(escID, 10)); err != nil {
		t.Fatal(err)
	}
	if out := dispatch(false); strings.Contains(out, stallEscalationLogMarker) {
		t.Fatalf("below threshold emitted escalation line: %q", out)
	}

	// The action that reaches the threshold arms it: pinned dispatch must log.
	addToolActions(1)
	out := dispatch(true)
	for _, want := range []string{stallEscalationLogMarker, task.ID, strconv.FormatInt(escID, 10)} {
		if !strings.Contains(out, want) {
			t.Fatalf("escalation log line missing %q; got %q", want, out)
		}
	}
}

// panelBaseURL finds a reachable panel from wherever this test runs: explicit
// ARTEX_PANEL_URL wins, then the compose service name, then the host mapping.
func panelBaseURL(t *testing.T) string {
	t.Helper()
	candidates := []string{}
	if u := os.Getenv("ARTEX_PANEL_URL"); u != "" {
		candidates = append(candidates, strings.TrimSuffix(u, "/"))
	}
	candidates = append(candidates, "http://artex:8787", "http://127.0.0.1:8787")
	client := &http.Client{Timeout: 3 * time.Second}
	var lastErr error
	for _, base := range candidates {
		resp, err := client.Get(base + "/api/settings")
		if err != nil {
			lastErr = err
			continue
		}
		resp.Body.Close()
		return base // any reachable panel answers; auth handled by caller
	}
	t.Skipf("panel unreachable (%v): run this probe post-deploy on the artex_default network", lastErr)
	return ""
}

func TestStallEscalationDeployedArming(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { m.Close() })

	raw, ok, err := m.pg.GetSetting(stallEscalateSettingKey)
	if err != nil {
		t.Fatalf("read setting: %v", err)
	}
	escID := int64(0)
	if ok && raw != "" {
		escID, err = strconv.ParseInt(raw, 10, 64)
		if err != nil {
			t.Fatalf("setting %q not an int profile id: %v", raw, err)
		}
	}
	if escID <= 0 {
		t.Skipf("stall escalation disabled in this deployment (setting empty)")
	}

	base := panelBaseURL(t)
	var token string
	httpGet := func(path string) (*http.Response, error) {
		req, _ := http.NewRequest("GET", base+path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		return (&http.Client{Timeout: 5 * time.Second}).Do(req)
	}
	resp, err := httpGet("/api/tasks/9")
	if err == nil {
		if resp.StatusCode == http.StatusUnauthorized {
			body, _ := json.Marshal(map[string]string{
				"username": envOr("ARTEX_PANEL_USER", "ARTEX"),
				"password": envOr("ARTEX_PANEL_PASS", "K9vT#mQ2xWpL!4zR7cBn"),
			})
			lr, lerr := http.Post(base+"/api/auth/login", "application/json", strings.NewReader(string(body)))
			if lerr != nil {
				t.Skipf("panel login: %v", lerr)
			}
			var lrj struct {
				Token string `json:"token"`
			}
			lb, _ := io.ReadAll(lr.Body)
			lr.Body.Close()
			if lerr := json.Unmarshal(lb, &lrj); lerr != nil || lrj.Token == "" {
				t.Skipf("panel login shape: %s", lb)
			}
			token = lrj.Token
			resp.Body.Close()
			resp, err = httpGet("/api/tasks/9")
		}
	}
	if err != nil {
		t.Skipf("task 9 probe: %v", err)
	}
	defer resp.Body.Close()
	var td struct {
		LLMProfileIDs []int64 `json:"llm_profile_ids"`
	}
	if derr := json.NewDecoder(resp.Body).Decode(&td); derr != nil {
		t.Fatalf("decode task 9: %v", derr)
	}
	ready := false
	for _, id := range td.LLMProfileIDs {
		if id == escID {
			ready = true
		}
	}
	if !ready {
		t.Errorf("escalation profile %d not in task 9 chain %v — P0-B cannot fire there", escID, td.LLMProfileIDs)
	}
	t.Logf("deployed arming OK: setting=%s task9_chain=%v", raw, td.LLMProfileIDs)
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fmt.Sprintf("%s", def)
}
