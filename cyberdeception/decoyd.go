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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"net/url"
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
	mu             sync.Mutex
	client         *http.Client
	alertWebhook   string
	isolateURL     string
	trustedProxies []*net.IPNet          // only these may set X-Forwarded-For
	seen           map[string]time.Time  // remoteIP -> last isolate, de-duped + TTL-bounded
	seenTTL        time.Duration
	maxSeen        int
	sweepInterval  time.Duration
	lastSweep      time.Time
}

func (s *sink) isTrustedProxy(ip net.IP) bool {
	for _, n := range s.trustedProxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// clientIP returns the source used for labeling AND for the isolate action, so it must
// not be attacker-spoofable. Default to the socket peer. Honor X-Forwarded-For ONLY when
// the socket peer is a configured trusted proxy, and then take the right-most entry that
// is not itself a trusted proxy (the real client as seen by our edge).
func (s *sink) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer := net.ParseIP(host)
	if peer == nil || !s.isTrustedProxy(peer) {
		return host // untrusted peer: ignore any XFF it set
	}
	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return host
	}
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ipStr := strings.TrimSpace(parts[i])
		ip := net.ParseIP(ipStr)
		if ip == nil || s.isTrustedProxy(ip) {
			continue
		}
		return ipStr
	}
	return host
}

// shouldIsolate returns true at most once per source within seenTTL, and bounds memory:
// expired entries are swept each call and the map never grows past maxSeen.
func (s *sink) shouldIsolate(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	// Sweep expired entries periodically, not on every request.
	if now.Sub(s.lastSweep) >= s.sweepInterval {
		for k, t := range s.seen {
			if now.Sub(t) > s.seenTTL {
				delete(s.seen, k)
			}
		}
		s.lastSweep = now
	}
	if t, ok := s.seen[ip]; ok && now.Sub(t) <= s.seenTTL {
		return false
	}
	// When full, evict the oldest entry so de-dup keeps working instead of failing
	// open (an IP flood must not defeat the cap and turn every hit into an isolate).
	if len(s.seen) >= s.maxSeen {
		var oldestK string
		var oldestT time.Time
		first := true
		for k, t := range s.seen {
			if first || t.Before(oldestT) {
				oldestK, oldestT, first = k, t, false
			}
		}
		if !first {
			delete(s.seen, oldestK)
		}
	}
	s.seen[ip] = now
	return true
}

func (s *sink) record(d detection) {
	// Structured alert line to stdout (pick up with journald/ELK/whatever).
	b, _ := json.Marshal(d)
	log.Printf("ALERT %s", b)

	if s.alertWebhook != "" {
		go s.post(s.alertWebhook, d)
	}
	if s.isolateURL != "" && s.shouldIsolate(d.RemoteIP) {
		// Ask ARTEX (or the operator's SOAR) to quarantine the source. This acts on
		// OUR infrastructure (revoke scope / block at our perimeter), not the caller's.
		go s.post(s.isolateURL, map[string]string{"isolate_ip": d.RemoteIP, "reason": "decoy_hit:" + d.Path})
	}
}

// redactURL keeps only scheme://host for logging, dropping any userinfo/path/query
// that might carry a token.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "<url>"
	}
	return u.Scheme + "://" + u.Host
}

func (s *sink) post(endpoint string, payload any) {
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(b))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		// Unwrap *url.Error so the full endpoint isn't echoed in the error text.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		log.Printf("deception: webhook %s failed: %v", redactURL(endpoint), err)
		return
	}
	resp.Body.Close()
}

// redactAuth avoids storing a raw credential: keep the scheme plus a short fingerprint
// of the value, enough to correlate repeat offenders without logging the secret.
func redactAuth(v string) string {
	scheme := v
	if i := strings.IndexByte(v, ' '); i >= 0 {
		scheme = v[:i]
	}
	sum := sha256.Sum256([]byte(v))
	return scheme + " <redacted:" + hex.EncodeToString(sum[:4]) + ">"
}

func interestingHeaders(r *http.Request) map[string]string {
	keep := []string{"User-Agent", "Accept", "Accept-Encoding", "X-Forwarded-For", "Referer"}
	h := make(map[string]string, len(keep)+1)
	for _, k := range keep {
		if v := r.Header.Get(k); v != "" {
			h[k] = v
		}
	}
	if v := r.Header.Get("Authorization"); v != "" {
		h["Authorization"] = redactAuth(v) // never store the raw token
	}
	return h
}

// parseCIDRs parses a comma-separated list of CIDRs (or bare IPs) into networks.
func parseCIDRs(s string) ([]*net.IPNet, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	var out []*net.IPNet
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !strings.Contains(part, "/") {
			if strings.Contains(part, ":") {
				part += "/128"
			} else {
				part += "/32"
			}
		}
		_, n, err := net.ParseCIDR(part)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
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
				RemoteIP:  s.clientIP(r),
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
	trusted := flag.String("trusted-proxies", os.Getenv("DECOY_TRUSTED_PROXIES"), "comma-separated CIDRs allowed to set X-Forwarded-For (empty = trust none, use socket peer)")
	flag.Parse()

	nets, err := parseCIDRs(*trusted)
	if err != nil {
		log.Fatalf("invalid -trusted-proxies: %v", err)
	}

	s := &sink{
		client:         &http.Client{Timeout: 5 * time.Second},
		alertWebhook:   *alertWebhook,
		isolateURL:     *isolateURL,
		trustedProxies: nets,
		seen:           make(map[string]time.Time),
		seenTTL:        time.Hour,
		maxSeen:        100_000,
		sweepInterval:  time.Minute,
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
