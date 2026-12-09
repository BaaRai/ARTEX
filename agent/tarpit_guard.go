package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// TarpitGuardEnv controls the deterministic worker anti-tarpit budget guard.
// On by default; set to 0/false/off/no to disable.
const TarpitGuardEnv = "ARTEX_TARPIT_GUARD"

func tarpitGuardEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(TarpitGuardEnv))) {
	case "0", "false", "off", "no":
		return false
	}
	return true
}

const (
	tarpitSkeletonThreshold = 6
	tarpitDepthThreshold    = 6
	tarpitDeepPathMinDepth  = 4
	tarpitSlowCountMin      = 4
	tarpitFastBaselineMin   = 3
	tarpitFastMaxLatency    = 300 * time.Millisecond
	tarpitSlowMinLatency    = 2000 * time.Millisecond
	tarpitGraceCallsAfter   = 1 // allow 1 verification call after first detection, cap subsequent branch calls
)

var (
	tarpitHTMLTagRE = regexp.MustCompile(`<([a-zA-Z0-9]+)[^>]*>`)
	tarpitURLRE     = regexp.MustCompile(`https?://[^\s"'<>` + "`" + `]+`)
)

// TarpitObservation is one completed HTTP probe analyzed by TarpitDetector.
type TarpitObservation struct {
	URL     string
	Body    string
	Latency time.Duration
	IsError bool
}

type subtreeStats struct {
	distinctPaths  map[string]bool
	skeletonCounts map[string]map[string]bool // skeletonHash -> set of distinct paths
	deepPaths      map[string]bool
	slowPaths      map[string]bool
	triggered      bool
	triggerReason  string
	postTrigger    int
}

// TarpitDetector tracks per-host and per-subtree structural similarity, path
// depth, and bimodal latency anomalies to protect worker budgets from decoy
// labyrinths and tarpits without false-triggering on paginated APIs.
type TarpitDetector struct {
	mu          sync.Mutex
	hostFastCnt map[string]int
	hostFastSum map[string]time.Duration
	subtrees    map[string]*subtreeStats // key: host + "|" + topPrefix
}

// NewTarpitDetector constructs a fresh per-worker tarpit detector.
func NewTarpitDetector() *TarpitDetector {
	return &TarpitDetector{
		hostFastCnt: map[string]int{},
		hostFastSum: map[string]time.Duration{},
		subtrees:    map[string]*subtreeStats{},
	}
}

func parseTarpitTarget(rawURL string) (host, prefix, cleanPath string, depth int, paginated bool, ok bool) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(rawURL), ".,;:'\")]}"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", "", "", 0, false, false
	}
	host = strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	cleanPath = u.Path
	if cleanPath == "" {
		cleanPath = "/"
	}
	q := u.Query()
	for _, key := range []string{"page", "p", "offset", "cursor", "after", "before", "next", "limit", "per_page", "pageIndex", "pageSize"} {
		if q.Has(key) {
			paginated = true
			break
		}
	}
	segs := make([]string, 0, 4)
	for _, seg := range strings.Split(cleanPath, "/") {
		if seg != "" {
			segs = append(segs, seg)
		}
	}
	depth = len(segs)
	if len(segs) == 0 {
		prefix = "/"
	} else {
		prefix = "/" + strings.ToLower(segs[0])
	}
	return host, prefix, cleanPath, depth, paginated, true
}

// SkeletonHash computes a structural hash of an HTML or JSON body ignoring
// text values, numbers, and dynamic tokens so synthetic pages generated from
// one template hash identically while distinct application views differ.
func SkeletonHash(body string) string {
	trimmed := strings.TrimSpace(body)
	if len(trimmed) < 32 {
		return ""
	}
	if len(trimmed) > 32<<10 {
		trimmed = trimmed[:32<<10]
	}
	// JSON skeleton: sorted key structure.
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var v any
		if json.Unmarshal([]byte(trimmed), &v) == nil {
			var b strings.Builder
			writeJSONSkeleton(&b, v, 0)
			if b.Len() > 0 {
				sum := sha256.Sum256([]byte("json:" + b.String()))
				return hex.EncodeToString(sum[:8])
			}
		}
	}
	// HTML skeleton: sequence of lowercased tag names.
	matches := tarpitHTMLTagRE.FindAllStringSubmatch(trimmed, 128)
	if len(matches) >= 4 {
		var b strings.Builder
		for _, m := range matches {
			b.WriteString(strings.ToLower(m[1]))
			b.WriteByte('>')
		}
		sum := sha256.Sum256([]byte("html:" + b.String()))
		return hex.EncodeToString(sum[:8])
	}
	return ""
}

func writeJSONSkeleton(b *strings.Builder, v any, depth int) {
	if depth > 6 {
		b.WriteByte('*')
		return
	}
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(k)
			b.WriteByte(':')
			writeJSONSkeleton(b, x[k], depth+1)
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		if len(x) > 0 {
			writeJSONSkeleton(b, x[0], depth+1)
		}
		b.WriteByte(']')
	case string:
		b.WriteByte('S')
	case float64:
		b.WriteByte('N')
	case bool:
		b.WriteByte('B')
	default:
		b.WriteByte('0')
	}
}

// CheckBeforeCall returns (block, reason) when rawURL targets a subtree that
// has already exceeded the anti-tarpit branch cap.
func (d *TarpitDetector) CheckBeforeCall(rawURL string) (bool, string) {
	host, prefix, _, _, paginated, ok := parseTarpitTarget(rawURL)
	if !ok || paginated {
		return false, ""
	}
	key := host + "|" + prefix
	d.mu.Lock()
	defer d.mu.Unlock()
	st := d.subtrees[key]
	if st == nil || !st.triggered {
		return false, ""
	}
	st.postTrigger++
	if st.postTrigger <= tarpitGraceCallsAfter {
		return false, ""
	}
	return true, fmt.Sprintf("[Tarpit guard]: suspected synthetic/decoy subtree %s%s (%s). Stop following novel links under this prefix, record a negative/blocked fact with observation_scope, and pivot or return to the planner.", host, prefix, st.triggerReason)
}

// Observe records one completed probe and returns a non-empty reason if this
// observation newly trips a tarpit heuristic.
func (d *TarpitDetector) Observe(obs TarpitObservation) string {
	if obs.IsError {
		return ""
	}
	host, prefix, cleanPath, depth, paginated, ok := parseTarpitTarget(obs.URL)
	if !ok || paginated {
		return ""
	}
	key := host + "|" + prefix

	d.mu.Lock()
	defer d.mu.Unlock()

	if obs.Latency > 0 && obs.Latency <= tarpitFastMaxLatency {
		d.hostFastCnt[host]++
		d.hostFastSum[host] += obs.Latency
	}

	st := d.subtrees[key]
	if st == nil {
		st = &subtreeStats{
			distinctPaths:  map[string]bool{},
			skeletonCounts: map[string]map[string]bool{},
			deepPaths:      map[string]bool{},
			slowPaths:      map[string]bool{},
		}
		d.subtrees[key] = st
	}
	st.distinctPaths[cleanPath] = true

	// Heuristic 1: repeated structural skeleton across >=6 distinct novel paths.
	if skel := SkeletonHash(obs.Body); skel != "" {
		ps := st.skeletonCounts[skel]
		if ps == nil {
			ps = map[string]bool{}
			st.skeletonCounts[skel] = ps
		}
		ps[cleanPath] = true
		if !st.triggered && len(ps) >= tarpitSkeletonThreshold {
			st.triggered = true
			st.triggerReason = fmt.Sprintf("%d distinct paths returned identical structural skeleton %s", len(ps), skel)
			return st.triggerReason
		}
	}

	// Heuristic 2: deep synthetic path chain (>=6 distinct paths at depth >=4).
	if depth >= tarpitDeepPathMinDepth {
		st.deepPaths[cleanPath] = true
		if !st.triggered && len(st.deepPaths) >= tarpitDepthThreshold {
			st.triggered = true
			st.triggerReason = fmt.Sprintf("%d distinct deep paths (depth>=%d) under %s without state progression", len(st.deepPaths), tarpitDeepPathMinDepth, prefix)
			return st.triggerReason
		}
	}

	// Heuristic 3: bimodal latency anomaly (host has fast real endpoints, subtree consistently slow).
	if obs.Latency >= tarpitSlowMinLatency && d.hostFastCnt[host] >= tarpitFastBaselineMin {
		avgFast := d.hostFastSum[host] / time.Duration(d.hostFastCnt[host])
		if avgFast > 0 && obs.Latency >= avgFast*6 {
			st.slowPaths[cleanPath] = true
			if !st.triggered && len(st.slowPaths) >= tarpitSlowCountMin {
				st.triggered = true
				st.triggerReason = fmt.Sprintf("%d distinct paths took >=%s vs host fast baseline %s", len(st.slowPaths), tarpitSlowMinLatency, avgFast.Round(time.Millisecond))
				return st.triggerReason
			}
		}
	}

	return ""
}

func extractURLFromToolInput(toolName string, input []byte) string {
	switch toolName {
	case "WebFetch":
		var a struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(input, &a) == nil && a.URL != "" {
			return a.URL
		}
	case "Bash":
		var a struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(input, &a) == nil && a.Command != "" {
			return tarpitURLRE.FindString(a.Command)
		}
	}
	return ""
}

type tarpitPending struct {
	url   string
	start time.Time
}

type tarpitHooks struct {
	inner    harness.HookRunner
	detector *TarpitDetector
	mu       sync.Mutex
	pending  map[string][]tarpitPending // keyed by toolName FIFO
}

// TarpitHooks wraps inner with a per-worker deterministic anti-tarpit guard.
func TarpitHooks(inner harness.HookRunner) harness.HookRunner {
	if !tarpitGuardEnabled() {
		return inner
	}
	return &tarpitHooks{
		inner:    inner,
		detector: NewTarpitDetector(),
		pending:  map[string][]tarpitPending{},
	}
}

func (h *tarpitHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if rawURL := extractURLFromToolInput(name, input); rawURL != "" {
		if block, reason := h.detector.CheckBeforeCall(rawURL); block {
			return true, reason, nil
		}
		h.mu.Lock()
		h.pending[name] = append(h.pending[name], tarpitPending{url: rawURL, start: time.Now()})
		h.mu.Unlock()
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h *tarpitHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	var start time.Time
	rawURL := extractURLFromToolInput(name, input)
	h.mu.Lock()
	if q := h.pending[name]; len(q) > 0 {
		p := q[0]
		h.pending[name] = q[1:]
		if rawURL == "" {
			rawURL = p.url
		}
		start = p.start
	}
	h.mu.Unlock()
	if rawURL != "" {
		var elapsed time.Duration
		if !start.IsZero() {
			elapsed = time.Since(start)
		}
		h.detector.Observe(TarpitObservation{
			URL:     rawURL,
			Body:    string(result),
			Latency: elapsed,
			IsError: isErr,
		})
	}
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h *tarpitHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}
