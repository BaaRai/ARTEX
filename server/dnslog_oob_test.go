package server

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

type encryptedDNSLogStub struct {
	mu      sync.Mutex
	pubKeys map[string]*rsa.PublicKey
	queued  map[string][]json.RawMessage
	polls   atomic.Int32
	srv     *httptest.Server
}

func newEncryptedDNSLogStub(t *testing.T) (*encryptedDNSLogStub, dnslogConfigValue) {
	t.Helper()
	t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", "1")
	st := &encryptedDNSLogStub{
		pubKeys: map[string]*rsa.PublicKey{},
		queued:  map[string][]json.RawMessage{},
	}
	st.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/register":
			var req struct {
				PublicKey     string `json:"public-key"`
				CorrelationID string `json:"correlation-id"`
			}
			if json.NewDecoder(r.Body).Decode(&req) != nil {
				w.WriteHeader(400)
				return
			}
			pemBytes, err := base64.StdEncoding.DecodeString(req.PublicKey)
			if err != nil {
				w.WriteHeader(400)
				return
			}
			block, _ := pem.Decode(pemBytes)
			pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				w.WriteHeader(400)
				return
			}
			st.mu.Lock()
			st.pubKeys[req.CorrelationID] = pubAny.(*rsa.PublicKey)
			st.mu.Unlock()
			_, _ = w.Write([]byte(`{"message":"registration successful"}`))
		case "/poll":
			st.polls.Add(1)
			id := r.URL.Query().Get("id")
			st.mu.Lock()
			pub := st.pubKeys[id]
			events := st.queued[id]
			st.queued[id] = nil
			st.mu.Unlock()
			if len(events) == 0 || pub == nil {
				_, _ = w.Write([]byte(`{"data":[]}`))
				return
			}
			aesKey := make([]byte, 32)
			_, _ = rand.Read(aesKey)
			encKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, aesKey, nil)
			if err != nil {
				w.WriteHeader(500)
				return
			}
			block, _ := aes.NewCipher(aesKey)
			data := make([]string, 0, len(events))
			for _, plain := range events {
				iv := make([]byte, aes.BlockSize)
				_, _ = rand.Read(iv)
				ct := make([]byte, len(plain))
				cipher.NewCTR(block, iv).XORKeyStream(ct, plain)
				buf := append(iv, ct...)
				data = append(data, base64.StdEncoding.EncodeToString(buf))
			}
			resp, _ := json.Marshal(map[string]any{
				"aes_key": base64.StdEncoding.EncodeToString(encKey),
				"data":    data,
			})
			_, _ = w.Write(resp)
		case "/deregister":
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(st.srv.Close)
	cfg := dnslogConfigValue{Enabled: true, Server: st.srv.URL, Domain: "callbacks.example"}
	return st, cfg
}

func (st *encryptedDNSLogStub) enqueue(corrID string, event map[string]any) {
	raw, _ := json.Marshal(event)
	st.mu.Lock()
	st.queued[corrID] = append(st.queued[corrID], raw)
	st.mu.Unlock()
}

func TestDNSLogPollIntervalParsing(t *testing.T) {
	t.Setenv(DNSLogPollIntervalEnv, "")
	if d, on := dnslogPollInterval(); !on || d != dnslogDefaultPollInterval {
		t.Fatalf("default = (%v, %v), want (%v, true)", d, on, dnslogDefaultPollInterval)
	}
	for _, off := range []string{"0", "off", "OFF", "false", "disabled"} {
		t.Setenv(DNSLogPollIntervalEnv, off)
		if d, on := dnslogPollInterval(); on || d != 0 {
			t.Fatalf("env=%q -> (%v, %v), want (0, false)", off, d, on)
		}
	}
	t.Setenv(DNSLogPollIntervalEnv, "100ms")
	if d, on := dnslogPollInterval(); !on || d != dnslogMinPollInterval {
		t.Fatalf("clamped = (%v, %v), want (%v, true)", d, on, dnslogMinPollInterval)
	}
	t.Setenv(DNSLogPollIntervalEnv, "30s")
	if d, on := dnslogPollInterval(); !on || d != 30*time.Second {
		t.Fatalf("30s = (%v, %v), want (30s, true)", d, on)
	}
}

func TestDNSLogBackgroundPollBuffersForManualPollAndDedupes(t *testing.T) {
	stub, cfg := newEncryptedDNSLogStub(t)
	var svc dnslogService

	alloc, err := svc.CreateWithAttribution(t.Context(), "task:42", cfg, dnslogAttribution{
		TaskID:       42,
		IntentID:     99,
		Target:       "https://api.example.com/webhooks",
		Param:        "callback_url",
		PayloadClass: "ssrf",
		Note:         "delayed webhook check",
	})
	if err != nil {
		t.Fatal(err)
	}
	if alloc.Target != "https://api.example.com/webhooks" || alloc.Param != "callback_url" || alloc.PayloadClass != "ssrf" {
		t.Fatalf("unexpected allocation attribution: %+v", alloc)
	}
	uid := strings.SplitN(alloc.Domain, ".", 2)[0]

	// Two identical DNS A retries + one HTTP hit + one foreign unique-id (must be ignored).
	stub.enqueue(alloc.ID, map[string]any{
		"protocol": "dns", "unique-id": uid, "q-type": "A",
		"remote-address": "198.51.100.10", "timestamp": "2026-12-14T18:00:00Z",
	})
	stub.enqueue(alloc.ID, map[string]any{
		"protocol": "dns", "unique-id": uid, "q-type": "A",
		"remote-address": "198.51.100.10", "timestamp": "2026-12-14T18:00:01Z",
	})
	stub.enqueue(alloc.ID, map[string]any{
		"protocol": "http", "unique-id": uid,
		"remote-address": "198.51.100.10", "timestamp": "2026-12-14T18:00:02Z",
		"raw-request": "GET /hit HTTP/1.1\r\nHost: " + alloc.Domain,
	})
	stub.enqueue(alloc.ID, map[string]any{
		"protocol": "dns", "unique-id": "other-allocation-uid",
		"remote-address": "198.51.100.99",
	})

	handle, novel, err := svc.PollBackground(t.Context(), "task:42", alloc.ID, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if handle.Attr.TaskID != 42 || handle.Attr.IntentID != 99 || handle.Attr.PayloadClass != "ssrf" {
		t.Fatalf("unexpected handle attr: %+v", handle)
	}
	// Duplicate DNS A retry collapsed; DNS + HTTP both reported; foreign uid dropped.
	if len(novel) != 2 {
		t.Fatalf("novel = %d, want 2 (1 deduped dns + 1 http)", len(novel))
	}

	// Another identical DNS A retry arrives later -> must NOT re-trigger async wakeup.
	stub.enqueue(alloc.ID, map[string]any{
		"protocol": "dns", "unique-id": uid, "q-type": "A",
		"remote-address": "198.51.100.10", "timestamp": "2026-12-14T18:00:10Z",
	})
	_, novel2, err := svc.PollBackground(t.Context(), "task:42", alloc.ID, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(novel2) != 0 {
		t.Fatalf("expected duplicate retry to be deduped, got %d novel events", len(novel2))
	}

	// Manual poll afterwards still receives all buffered events (never stolen by background poll).
	manual, err := svc.Poll(t.Context(), "task:42", alloc.ID, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(manual) != 4 {
		t.Fatalf("manual poll = %d events, want 4 buffered events", len(manual))
	}
	// Subsequent manual poll drains cleanly to 0.
	manual2, err := svc.Poll(t.Context(), "task:42", alloc.ID, cfg)
	if err != nil || len(manual2) != 0 {
		t.Fatalf("second manual poll = (%d, %v), want (0, nil)", len(manual2), err)
	}
}

func TestDNSLogOOBWakesActiveTaskPlannerAndSkipsPausedTasks(t *testing.T) {
	stub, cfg := newEncryptedDNSLogStub(t)
	task := &Task{
		ID:     "77",
		Status: "running",
		notify: make(chan struct{}, 1),
	}
	paused := &Task{
		ID:     "78",
		Status: "running",
		Paused: true,
		notify: make(chan struct{}, 1),
	}
	m := &Manager{tasks: map[string]*Task{"77": task, "78": paused}}
	s := &Server{m: m}

	allocActive, err := s.dnslogService.CreateWithAttribution(t.Context(), "task:77", cfg, dnslogAttribution{
		TaskID:       77,
		IntentID:     314,
		Target:       "https://app.example.com/api/import",
		Param:        "xml_url",
		PayloadClass: "xxe",
	})
	if err != nil {
		t.Fatal(err)
	}
	allocPaused, err := s.dnslogService.CreateWithAttribution(t.Context(), "task:78", cfg, dnslogAttribution{
		TaskID: 78,
	})
	if err != nil {
		t.Fatal(err)
	}
	uidActive := strings.SplitN(allocActive.Domain, ".", 2)[0]
	stub.enqueue(allocActive.ID, map[string]any{
		"protocol":       "http",
		"unique-id":      uidActive,
		"remote-address": "203.0.113.42",
		"timestamp":      "2026-12-14T18:05:00Z",
		"raw-request":    "GET /xxe-probe HTTP/1.1\r\nHost: " + allocActive.Domain,
	})
	uidPaused := strings.SplitN(allocPaused.Domain, ".", 2)[0]
	stub.enqueue(allocPaused.ID, map[string]any{
		"protocol":       "dns",
		"unique-id":      uidPaused,
		"remote-address": "203.0.113.43",
	})

	// Test recordDNSLogOOBHits + PollBackground directly on active task and verify
	// dnslogTaskActive rejects paused/terminal tasks before any poll occurs.
	if !s.dnslogTaskActive(task) {
		t.Fatal("expected active task to be eligible")
	}
	if s.dnslogTaskActive(paused) {
		t.Fatal("expected paused task to be skipped")
	}
	handle, novel, err := s.dnslogService.PollBackground(t.Context(), "task:77", allocActive.ID, cfg)
	if err != nil || len(novel) != 1 {
		t.Fatalf("PollBackground = (%d, %v), want (1, nil)", len(novel), err)
	}
	s.recordDNSLogOOBHits(task, handle, novel)

	select {
	case <-task.notify:
	default:
		t.Fatal("planner notify channel was not signaled on OOB hit")
	}
	trigs := task.drainTriggers()
	if len(trigs) != 1 {
		t.Fatalf("triggers = %+v, want 1", trigs)
	}
	if trigs[0].Kind != "oob_callback" || trigs[0].IntentID != 314 {
		t.Fatalf("unexpected trigger: %+v", trigs[0])
	}
	for _, want := range []string{"http", "203.0.113.42", "class=xxe", "param=xml_url", "app.example.com/api/import"} {
		if !strings.Contains(trigs[0].Detail, want) {
			t.Fatalf("trigger detail missing %q: %s", want, trigs[0].Detail)
		}
	}
	if stub.polls.Load() != 1 {
		t.Fatalf("polls = %d, want 1 (paused task must not be polled)", stub.polls.Load())
	}
}

func TestDNSLogOOBRecordsFactAndWakesPlannerPG(t *testing.T) {
	stub, cfg := newEncryptedDNSLogStub(t)
	s, _, _ := trafficEvidenceServer(t)
	old, ok, err := s.m.pg.GetSetting(settingDNSLog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if ok {
			_ = s.m.pg.SetSetting(settingDNSLog, old)
		} else {
			_, _ = s.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingDNSLog)
		}
	})
	rawCfg, _ := json.Marshal(cfg)
	if err := s.m.pg.SetSetting(settingDNSLog, string(rawCfg)); err != nil {
		t.Fatal(err)
	}

	task, err := s.m.CreateTask("oob async test", "verify blind ssrf", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(tid) })
	intentID, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "test webhook ssrf"}, 1, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}

	tool := s.dnslogTool()
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: tid, IntentID: intentID})
	res, err := tool.Call(ctx, json.RawMessage(`{"action":"create","target":"https://app.example.com/hooks","param":"url","payload_class":"ssrf"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("create failed: %v %s", err, res.Flatten())
	}
	var alloc dnslogAllocation
	if err := json.Unmarshal([]byte(res.Flatten()), &alloc); err != nil {
		t.Fatal(err)
	}
	uid := strings.SplitN(alloc.Domain, ".", 2)[0]
	stub.enqueue(alloc.ID, map[string]any{
		"protocol":       "dns",
		"unique-id":      uid,
		"q-type":         "A",
		"remote-address": "198.51.100.77",
		"timestamp":      "2026-12-14T18:10:00Z",
	})

	woke := s.pollDNSLogOnce(t.Context())
	if woke != 1 {
		t.Fatalf("pollDNSLogOnce woke = %d, want 1", woke)
	}
	facts, err := task.Store.ListByKind(db.KindFact, 50)
	if err != nil {
		t.Fatal(err)
	}
	foundFact := false
	for _, f := range facts {
		if f.Origin == "dnslog" {
			var p map[string]any
			_ = json.Unmarshal(f.Payload, &p)
			if p["source"] != "target_response" || p["provenance"] != "recorded_activity" || p["payload_class"] != "ssrf" || p["param"] != "url" {
				t.Fatalf("unexpected OOB fact payload: %+v", p)
			}
			foundFact = true
		}
	}
	if !foundFact {
		t.Fatal("expected server-recorded dnslog OOB fact")
	}
	trigs := task.drainTriggers()
	if len(trigs) == 0 || trigs[len(trigs)-1].Kind != "oob_callback" || trigs[len(trigs)-1].IntentID != intentID {
		t.Fatalf("expected oob_callback trigger for intent %d, got %+v", intentID, trigs)
	}
}
