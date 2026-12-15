package server

// IP-rotation campaign: hit a list of URLs repeatedly, asking tor for a fresh
// circuit before every request (see torctl). The fingerprint side needs no
// extra work — fingerprint.Transport already picks a different browser profile
// per connection (see fingerprint/fingerprint.go). Results are kept in memory
// only (most recent 100 iterations) and surfaced through the campaign status
// endpoint while it runs and shortly after.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/torctl"
)

// campaignIPURL is a plain JSON echo service used to observe the exit IP.
const campaignIPURL = "https://api.ipify.org?format=json"

// campaignMaxURLs bounds one campaign's target list.
const campaignMaxURLs = 20

// campaignResultCap is how many iterations the status endpoint keeps.
const campaignResultCap = 100

type rotateCampaignURLResult struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
	Error  string `json:"error,omitempty"`
	Ms     int64  `json:"ms"`
}

type rotateCampaignIteration struct {
	N       int                       `json:"n"`
	At      time.Time                 `json:"at"`
	ExitIP  string                    `json:"exit_ip,omitempty"`
	Results []rotateCampaignURLResult `json:"results"`
}

type rotateCampaign struct {
	urls      []string
	maxIters  int // 0 = unlimited
	checkIP   bool
	startedAt time.Time
	cancel    context.CancelFunc
	done      chan struct{}

	mu        sync.Mutex
	iteration int
	exitIPs   []string                  // unique exit IPs observed, in order
	results   []rotateCampaignIteration // most recent first
}

func (c *rotateCampaign) isFinished() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

func (c *rotateCampaign) recordIP(ip string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, seen := range c.exitIPs {
		if seen == ip {
			return
		}
	}
	c.exitIPs = append(c.exitIPs, ip)
}

func (c *rotateCampaign) record(it rotateCampaignIteration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.iteration++
	c.results = append([]rotateCampaignIteration{it}, c.results...)
	if len(c.results) > campaignResultCap {
		c.results = c.results[:campaignResultCap]
	}
}

type startCampaignReq struct {
	URLs       []string `json:"urls"`
	Iterations int      `json:"iterations"` // 0 = unlimited until stopped
	CheckIP    *bool    `json:"check_ip"`   // default true: observe the exit IP per iteration
}

// startRotateCampaign launches a campaign. Only one runs at a time; starting a
// second while one is live answers 409.
func (s *Server) startRotateCampaign(w http.ResponseWriter, r *http.Request) {
	var req startCampaignReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON body")
		return
	}
	urls := make([]string, 0, len(req.URLs))
	for _, u := range req.URLs {
		if u = strings.TrimSpace(u); u != "" {
			urls = append(urls, u)
		}
	}
	if len(urls) == 0 {
		writeErr(w, 400, "at least one URL is required")
		return
	}
	if len(urls) > campaignMaxURLs {
		writeErr(w, 400, "at most 20 URLs per campaign")
		return
	}
	checkIP := true
	if req.CheckIP != nil {
		checkIP = *req.CheckIP
	}

	s.campaignMu.Lock()
	defer s.campaignMu.Unlock()
	if s.campaign != nil && !s.campaign.isFinished() {
		writeErr(w, 409, "a campaign is already running; stop it first")
		return
	}
	ctx, cancel := context.WithCancel(s.ctx)
	c := &rotateCampaign{
		urls:      urls,
		maxIters:  req.Iterations,
		checkIP:   checkIP,
		startedAt: time.Now(),
		cancel:    cancel,
		done:      make(chan struct{}),
	}
	s.campaign = c
	go s.runRotateCampaign(ctx, c)
	writeJSON(w, 200, c.snapshot())
}

// getRotateCampaign reports the campaign status (running or finished).
func (s *Server) getRotateCampaign(w http.ResponseWriter, r *http.Request) {
	s.campaignMu.Lock()
	c := s.campaign
	s.campaignMu.Unlock()
	if c == nil {
		writeJSON(w, 200, map[string]any{"running": false})
		return
	}
	writeJSON(w, 200, c.snapshot())
}

// stopRotateCampaign cancels the running campaign.
func (s *Server) stopRotateCampaign(w http.ResponseWriter, r *http.Request) {
	s.campaignMu.Lock()
	c := s.campaign
	s.campaignMu.Unlock()
	if c == nil || c.isFinished() {
		writeErr(w, 404, "no campaign is running")
		return
	}
	c.cancel()
	writeJSON(w, 200, c.snapshot())
}

func (c *rotateCampaign) snapshot() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return map[string]any{
		"running":        !c.isFinished(),
		"iteration":      c.iteration,
		"max_iterations": c.maxIters,
		"urls":           c.urls,
		"check_ip":       c.checkIP,
		"started_at":     c.startedAt,
		"exit_ips":       c.exitIPs,
		"results":        c.results,
	}
}

// runRotateCampaign is the campaign loop: rotate, fetch every URL, observe the
// exit IP, record. The rotation itself happens per request inside
// torctl.RoundTripper (see hook.go), so this loop only drives the requests.
func (s *Server) runRotateCampaign(ctx context.Context, c *rotateCampaign) {
	defer close(c.done)
	defer c.cancel()

	// The transport mirrors the http tool's: the recording proxy when capture
	// is on, the global proxy otherwise, each shaped by uTLS (see
	// fingerprint.RoundTripper / httpProxyTransport).
	var base http.RoundTripper = http.DefaultTransport
	if tr := s.httpProxyTransport(httpExec{UseRecordingProxy: true}); tr != nil {
		base = tr
	}
	// One fresh TCP connection per request: with keep-alive a pooled CONNECT
	// tunnel (HTTPS) or socks5 connection survives NEWNYM and pins the old
	// circuit, so consecutive requests would leave from the same exit IP.
	// Clone before flipping the flag — http.DefaultTransport is app-wide.
	if t, ok := base.(*http.Transport); ok {
		cloned := t.Clone()
		cloned.DisableKeepAlives = true
		base = cloned
	}
	client := &http.Client{Transport: torctl.RoundTripper(base), Timeout: 30 * time.Second}
	// The exit-IP check must ride the same egress as the target requests,
	// otherwise it reports the direct connection's IP instead of tor's.
	ipClient := &http.Client{Transport: torctl.RoundTripper(base), Timeout: 15 * time.Second}

	for i := 0; ctx.Err() == nil && (c.maxIters == 0 || i < c.maxIters); i++ {
		it := rotateCampaignIteration{N: i + 1, At: time.Now()}
		for _, u := range c.urls {
			r := rotateCampaignURLResult{URL: u}
			start := time.Now()
			resp, err := client.Get(u)
			if err != nil {
				r.Error = err.Error()
			} else {
				r.Status = resp.StatusCode
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			r.Ms = time.Since(start).Milliseconds()
			it.Results = append(it.Results, r)
		}
		if c.checkIP {
			if ip, err := fetchExitIP(ipClient); err == nil {
				it.ExitIP = ip
				c.recordIP(ip)
			}
		}
		c.record(it)
	}
}

// fetchExitIP asks a plain echo service for the caller's public IP.
func fetchExitIP(client *http.Client) (string, error) {
	resp, err := client.Get(campaignIPURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	var out struct {
		IP string `json:"ip"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", err
	}
	return strings.TrimSpace(out.IP), nil
}
