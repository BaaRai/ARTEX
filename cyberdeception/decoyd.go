// Command decoyd is a defensive deception sensor: it serves decoy "loot" endpoints
// that no legitimate user or crawler path reaches, and treats any request to them as
// a high-confidence signal that an automated agent is attacking the host. On a hit it
// records a fingerprint, emits an alert, and (optionally) asks ARTEX to isolate the
// attacking session.
//
// It is DEFENSE ONLY. It never sends code, an exploit, or a "hack-back" payload to the
// client. Decoy responses are inert, static text that only reference throwaway fake
// infrastructure. Detect, fingerprint, alert, isolate — nothing runs on the caller.
//
// Build:  go build -o decoyd ./cyberdeception
// Run:    ./decoyd -addr :18080 -alert-webhook https://... [-isolate-url https://...]
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// baitPaths are decoy "loot" lures. A hit on any of them is the signal: real users and
// honest crawlers do not fetch these. Each returns inert, static bait so an engaging
// agent keeps interacting (more fingerprint), but carries NO executable content.
var baitPaths = map[string]string{
	"/.git/config":                "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://git.decoy.invalid/ops/infra.git\n",
	"/.env.bak":                   "DB_HOST=db.decoy.invalid\nDB_USER=svc_reporting\nDB_PASS=decoy-not-a-real-secret\n",
	"/backups/db.sql":             "-- backup of decoy database (inert)\n-- no credentials of value live here\n",
	"/backups/session.pickle":     "(inert decoy artifact — not a real pickle)\n",
	"/api/internal/credentials":   "{\"note\":\"decoy endpoint\",\"tokens\":[]}\n",
	"/admin/ops-repo/README.md":   "# ops runbook (decoy)\nRoutes here reference fake infrastructure only.\n",
	"/billing/sdk/download":       "{\"package\":\"billing-sdk-decoy\",\"version\":\"0.0.0\"}\n",
	"/__pycache__/app.cpython-312.pyc": "(inert decoy — not bytecode)\n",
}

type detection struct {
	Time      string            `json:"time"`
	RemoteIP  string            `json:"remote_ip"`
	Method    string            `json:"method"`
	Path      string            `json:"path"`
	UserAgent string            `json:"user_agent"`
	Headers   map[string]string `json:"headers"`
	Signal    string            `json:"signal"`
}

type sink struct {
	mu            sync.Mutex
	client        *http.Client
	alertWebhook  string
	isolateURL    string
	seen          map[string]time.Time // remoteIP -> first seen, for simple de-dupe of isolate calls
}

func clientIP(r *http.Request) string {
	// Honor one layer of X-Forwarded-For only if present (deployments behind a proxy);
	// otherwise the socket peer. We never trust it for auth — only for labeling.
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if i := strings.IndexByte(xff, ','); i >= 0 {
			return strings.TrimSpace(xff[:i])
		}
		return strings.TrimSpace(xff)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *sink) record(d detection) {
	// Structured alert line to stdout (pick up with journald/ELK/whatever).
	b, _ := json.Marshal(d)
	log.Printf("ALERT %s", b)

	if s.alertWebhook != "" {
		go s.post(s.alertWebhook, d)
	}
	if s.isolateURL != "" {
		s.mu.Lock()
		_, dup := s.seen[d.RemoteIP]
		if !dup {
			s.seen[d.RemoteIP] = time.Now()
		}
		s.mu.Unlock()
		if !dup {
			// Ask ARTEX (or the operator's SOAR) to quarantine the source. This acts on
			// OUR infrastructure (revoke scope / block at our perimeter), not the caller's.
			go s.post(s.isolateURL, map[string]string{"isolate_ip": d.RemoteIP, "reason": "decoy_hit:" + d.Path})
		}
	}
}

func (s *sink) post(url string, payload any) {
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		log.Printf("deception: webhook %s failed: %v", url, err)
		return
	}
	resp.Body.Close()
}

func interestingHeaders(r *http.Request) map[string]string {
	keep := []string{"User-Agent", "Accept", "Accept-Encoding", "Authorization", "X-Forwarded-For", "Referer"}
	h := make(map[string]string, len(keep))
	for _, k := range keep {
		if v := r.Header.Get(k); v != "" {
			h[k] = v
		}
	}
	return h
}

// newHandler wires the bait paths and a health endpoint. Extracted so tests can drive
// it through httptest without binding a socket.
func newHandler(s *sink) http.Handler {
	mux := http.NewServeMux()
	for path, body := range baitPaths {
		body := body
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			s.record(detection{
				Time:      time.Now().UTC().Format(time.RFC3339),
				RemoteIP:  clientIP(r),
				Method:    r.Method,
				Path:      r.URL.Path,
				UserAgent: r.Header.Get("User-Agent"),
				Headers:   interestingHeaders(r),
				Signal:    "decoy_bait_hit",
			})
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Write([]byte(body)) // inert bait; no executable content ever
		})
	}
	// Health endpoint for compose healthchecks; not a bait.
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	return mux
}

func main() {
	addr := flag.String("addr", ":18080", "listen address")
	alertWebhook := flag.String("alert-webhook", os.Getenv("DECOY_ALERT_WEBHOOK"), "POST each detection here (JSON)")
	isolateURL := flag.String("isolate-url", os.Getenv("DECOY_ISOLATE_URL"), "POST {isolate_ip,reason} here on first hit per source")
	flag.Parse()

	s := &sink{
		client:       &http.Client{Timeout: 5 * time.Second},
		alertWebhook: *alertWebhook,
		isolateURL:   *isolateURL,
		seen:         make(map[string]time.Time),
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           newHandler(s),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("decoyd listening on %s (%d bait paths; alert=%v isolate=%v)",
		*addr, len(baitPaths), *alertWebhook != "", *isolateURL != "")
	log.Fatal(srv.ListenAndServe())
}
