package traffic

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/jepa"
	"golang.org/x/net/html"
)

const (
	causalMaxTasks             = 128
	causalMaxSessionsPerTask   = 256
	causalMaxReadsPerSession   = 64
	causalMaxDirtyHostsPerSess = 32
	causalMaxSignalsPerTask    = 128
	causalMaxAssetsPerTask     = 64
	causalMaxTimingPerTask     = 128
	causalMaxBannersPerAsset   = 12
	causalMaxErrorSigsPerAsset = 8
	causalMaxVhostsPerAsset    = 24
	causalMaxBannerLen         = 160
	causalMaxVhostLen          = 253
	causalMaxTimingWindow      = 32
	causalTimingWarmup         = 8
	causalMaxFingerprintBody   = 16 << 10
	causalMaxFingerprintScan   = 64 << 10
	causalMaxTopologyBodyScan  = 16 << 10
)

// ProxyStack is the bounded passive topology observed for one (task, asset):
// distinct response banners, 400/403/502 error-page signatures and candidate
// virtual-host authorities reflected in request/response data.
type ProxyStack struct {
	Asset           string   `json:"asset"`
	Banners         []string `json:"banners,omitempty"`
	ErrorSignatures []string `json:"error_signatures,omitempty"`
	CandidateVhosts []string `json:"candidate_vhosts,omitempty"`
}

type causalEndpointKey struct {
	host, method, template string
	resource               string // hash of concrete path + query: keeps distinct resources apart
}

type causalReadFingerprint struct {
	status      int
	skeleton    string
	body        []byte
	contentType string
	exchangeID  string
	lastSeq     uint64
	baselineSeq uint64
}

type causalDirtyMutator struct {
	exchangeID string
	method     string
	host       string
	template   string
	status     int
	at         time.Time
	seq        uint64
}

type causalSessionState struct {
	lastSeq uint64
	reads   map[causalEndpointKey]*causalReadFingerprint
	dirty   map[string]*causalDirtyMutator // pending failed/rejected request per host
}

type causalTopologyState struct {
	lastSeq   uint64
	banners   []string
	errorSigs []string
	vhosts    []string
}

type causalTimingKey struct {
	host, method, template string
}

type causalTimingState struct {
	lastSeq   uint64
	durations []int64
}

type causalTaskState struct {
	lastSeq  uint64
	sessions map[string]*causalSessionState
	signals  []PassiveSignal
	topology map[string]*causalTopologyState
	timing   map[causalTimingKey]*causalTimingState
}

// CausalAnalyzer is an in-memory, bounded, deterministic passive analyzer fed
// from the traffic.Observed stream. It never performs I/O and never stores raw
// cookies, credentials or request headers.
type CausalAnalyzer struct {
	mu    sync.Mutex
	seq   uint64
	tasks map[string]*causalTaskState
}

// NewCausalAnalyzer builds an empty analyzer with strict cardinality bounds.
func NewCausalAnalyzer() *CausalAnalyzer {
	return &CausalAnalyzer{tasks: map[string]*causalTaskState{}}
}

// CausalAnalyzer returns the Traffic store's analyzer, creating it lazily.
func (t *Traffic) CausalAnalyzer() *CausalAnalyzer {
	if t == nil {
		return nil
	}
	if a := t.causal.Load(); a != nil {
		return a
	}
	a := NewCausalAnalyzer()
	if t.causal.CompareAndSwap(nil, a) {
		return a
	}
	return t.causal.Load()
}

// CausalSignalsForTask returns the passive signals currently retained for one
// task (dirty-state mutations, timing anomalies and proxy-stack topology).
func (t *Traffic) CausalSignalsForTask(taskID int64) []PassiveSignal {
	a := t.CausalAnalyzer()
	if a == nil || taskID <= 0 {
		return nil
	}
	return a.SignalsForTask(strconv.FormatInt(taskID, 10))
}

// ProxyStacksForTask returns the bounded passive topology for one task.
func (t *Traffic) ProxyStacksForTask(taskID int64) []ProxyStack {
	a := t.CausalAnalyzer()
	if a == nil || taskID <= 0 {
		return nil
	}
	return a.ProxyStacksForTask(strconv.FormatInt(taskID, 10))
}

func (a *CausalAnalyzer) nextSeqLocked() uint64 {
	a.seq++
	return a.seq
}

func (a *CausalAnalyzer) taskLocked(taskID string) *causalTaskState {
	if a.tasks == nil {
		a.tasks = map[string]*causalTaskState{}
	}
	t := a.tasks[taskID]
	if t == nil {
		if len(a.tasks) >= causalMaxTasks {
			var oldKey string
			var oldSeq uint64
			for k, v := range a.tasks {
				if oldKey == "" || v.lastSeq < oldSeq {
					oldKey, oldSeq = k, v.lastSeq
				}
			}
			delete(a.tasks, oldKey)
		}
		t = &causalTaskState{
			sessions: map[string]*causalSessionState{},
			topology: map[string]*causalTopologyState{},
			timing:   map[causalTimingKey]*causalTimingState{},
		}
		a.tasks[taskID] = t
	}
	t.lastSeq = a.nextSeqLocked()
	return t
}

func (a *CausalAnalyzer) sessionLocked(task *causalTaskState, key string) *causalSessionState {
	s := task.sessions[key]
	if s == nil {
		if len(task.sessions) >= causalMaxSessionsPerTask {
			var oldKey string
			var oldSeq uint64
			for k, v := range task.sessions {
				if oldKey == "" || v.lastSeq < oldSeq {
					oldKey, oldSeq = k, v.lastSeq
				}
			}
			delete(task.sessions, oldKey)
		}
		s = &causalSessionState{
			reads: map[causalEndpointKey]*causalReadFingerprint{},
			dirty: map[string]*causalDirtyMutator{},
		}
		task.sessions[key] = s
	}
	s.lastSeq = a.nextSeqLocked()
	return s
}

func (a *CausalAnalyzer) addSignalLocked(task *causalTaskState, sig PassiveSignal) {
	if sig.Kind == "" || sig.Key == "" {
		return
	}
	sig.Template = sanitizeSignalTemplate(sig.Template)
	sig.Detail = redactSignalText(cleanSignalDetail(sig.Detail))
	if sig.Severity == "" {
		sig.Severity = "high"
	}
	for i := range task.signals {
		if task.signals[i].Key != sig.Key {
			continue
		}
		task.signals[i].Count++
		if severityRank(sig.Severity) <= severityRank(task.signals[i].Severity) {
			task.signals[i].Severity = sig.Severity
			task.signals[i].Detail = sig.Detail
			task.signals[i].SampleID = sig.SampleID
		}
		return
	}
	if len(task.signals) >= causalMaxSignalsPerTask {
		copy(task.signals, task.signals[1:])
		task.signals = task.signals[:len(task.signals)-1]
	}
	if sig.Count == 0 {
		sig.Count = 1
	}
	task.signals = append(task.signals, sig)
}

// Observe consumes one observed exchange. It is safe on the capture path: it
// takes only an in-memory mutex and performs no I/O.
func (a *CausalAnalyzer) Observe(o Observed) {
	if a == nil || strings.TrimSpace(o.TaskID) == "" || o.Transport || o.ID == "" {
		return
	}
	now := o.At
	if now.IsZero() {
		now = time.Now()
	}
	method := strings.ToUpper(strings.TrimSpace(o.Method))
	if method == "" {
		method = "GET"
	}
	host := strings.ToLower(strings.TrimSpace(o.Host))
	if host == "" {
		if u, err := url.Parse(strings.TrimSpace(o.URL)); err == nil && u.Host != "" {
			host = strings.ToLower(strings.TrimSpace(u.Host))
		}
	}
	template := strings.TrimSpace(o.Template)
	if template == "" {
		if u, err := url.Parse(strings.TrimSpace(o.URL)); err == nil {
			template = u.EscapedPath()
			if template == "" {
				template = "/"
			}
		}
	}
	mime := ""
	if o.RespHeader != nil {
		mime = o.RespHeader.Get("Content-Type")
	}
	sh := jepa.ShapeOf(o.Status, mime, causalJepaHeaders(o.RespHeader), o.RespBody, nil)

	displayTemplate := sanitizeSignalTemplate(template)

	a.mu.Lock()
	defer a.mu.Unlock()
	seq := a.nextSeqLocked()
	task := a.taskLocked(strings.TrimSpace(o.TaskID))
	a.observeTopologyLocked(task, o, host, mime, sh)
	a.observeTimingLocked(task, o, host, method, displayTemplate)
	a.observeDirtyStateLocked(task, o, host, method, displayTemplate, mime, sh, now, seq)
}

// Reset discards all in-memory causal state. It runs when recorded traffic is
// deleted so no later lead cites an exchange that no longer exists.
func (a *CausalAnalyzer) Reset() {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.tasks = map[string]*causalTaskState{}
	a.mu.Unlock()
}

// invalidateCausalState bumps the observation generation and drops retained
// causal state. Traffic deletion calls it under the traffic write lock; the
// mutex also serializes it with an in-flight observation publication so a
// stale exchange cannot be reinserted after its rows are gone.
func (t *Traffic) invalidateCausalState() {
	if t == nil {
		return
	}
	t.causalPublishMu.Lock()
	t.causalGen.Add(1)
	if a := t.causal.Load(); a != nil {
		a.Reset()
	}
	t.causalPublishMu.Unlock()
}

func (a *CausalAnalyzer) observeDirtyStateLocked(task *causalTaskState, o Observed, host, method, template, mime string, sh jepa.Shape, now time.Time, seq uint64) {
	sessionHash := causalSessionHash(o.ReqHeader)
	if sessionHash == "" {
		return
	}
	dirty := causalDirtyRequest(o, mime)
	if causalReadMethod(method) {
		sess := a.sessionLocked(task, sessionHash)
		key := causalEndpointKey{host: host, method: method, template: template, resource: causalResourceHash(o.URL, template)}
		prev := sess.reads[key]
		curBody := causalFingerprintBody(o.RespBody, mime)
		changed, fields := causalReadChanged(prev, o, mime, sh, curBody)
		mut := sess.dirty[host]
		emit := prev != nil && changed && mut != nil && prev.baselineSeq < mut.seq && seq > mut.seq
		if emit {
			detail := fmt.Sprintf("before_exchange_id=%s mutator_exchange_id=%s after_exchange_id=%s changed_fields=%s: rejected/failed %s %s (status %d) changed later read %s %s",
				prev.exchangeID, mut.exchangeID, o.ID, strings.Join(fields, ","),
				mut.method, mut.template, mut.status, method, template)
			a.addSignalLocked(task, PassiveSignal{
				Key:      fmt.Sprintf("DIRTY_STATE_MUTATION|%s|%s|%s|%s|%s|%s|%s", o.TaskID, host, method, template, prev.exchangeID, mut.exchangeID, o.ID),
				Kind:     "DIRTY_STATE_MUTATION",
				Severity: "high",
				Host:     host,
				Method:   method,
				Template: template,
				Context:  "read_changed_after_failed_mutation",
				Detail:   detail,
				Count:    1,
				SampleID: o.ID,
			})
			delete(sess.dirty, host)
		}
		if prev == nil {
			if len(sess.reads) >= causalMaxReadsPerSession {
				var oldKey causalEndpointKey
				var oldSeq uint64
				found := false
				for k, v := range sess.reads {
					if !found || v.lastSeq < oldSeq {
						oldKey, oldSeq, found = k, v.lastSeq, true
					}
				}
				if found {
					delete(sess.reads, oldKey)
				}
			}
			prev = &causalReadFingerprint{}
			sess.reads[key] = prev
		}
		preserveBaseline := prev.baselineSeq != 0 && mut != nil && !changed && !emit && prev.baselineSeq < mut.seq && seq > mut.seq
		prev.lastSeq = seq
		if !preserveBaseline {
			prev.status = o.Status
			prev.skeleton = sh.Skeleton
			prev.body = append(prev.body[:0], curBody...)
			prev.contentType = mime
			prev.exchangeID = o.ID
			prev.baselineSeq = seq
		}
		if dirty {
			a.setDirtyHostLocked(sess, host, &causalDirtyMutator{
				exchangeID: o.ID, method: method, host: host, template: template,
				status: o.Status, at: now, seq: seq,
			})
		}
		return
	}
	if dirty {
		sess := a.sessionLocked(task, sessionHash)
		a.setDirtyHostLocked(sess, host, &causalDirtyMutator{
			exchangeID: o.ID, method: method, host: host, template: template,
			status: o.Status, at: now, seq: seq,
		})
		return
	}
	if causalMutationMethod(method) {
		sess := a.sessionLocked(task, sessionHash)
		delete(sess.dirty, host)
	}
}

func (a *CausalAnalyzer) setDirtyHostLocked(sess *causalSessionState, host string, mut *causalDirtyMutator) {
	if sess == nil || mut == nil {
		return
	}
	if sess.dirty == nil {
		sess.dirty = map[string]*causalDirtyMutator{}
	}
	if _, exists := sess.dirty[host]; !exists && len(sess.dirty) >= causalMaxDirtyHostsPerSess {
		var oldHost string
		var oldSeq uint64
		first := true
		for h, m := range sess.dirty {
			if first || m.seq < oldSeq {
				oldHost, oldSeq, first = h, m.seq, false
			}
		}
		if !first {
			delete(sess.dirty, oldHost)
		}
	}
	sess.dirty[host] = mut
}

func causalReadChanged(prev *causalReadFingerprint, o Observed, mime string, sh jepa.Shape, curBody []byte) (bool, []string) {
	if prev == nil {
		return false, nil
	}
	var fields []string
	if prev.status != o.Status {
		fields = append(fields, "status")
	}
	if prev.skeleton != sh.Skeleton {
		fields = append(fields, "skeleton")
	}
	delta := CompactOKValues(prev.body, curBody, mime)
	if len(delta.ChangedFields) > 0 {
		fields = append(fields, delta.ChangedFields...)
	} else if delta.Truncated {
		fields = append(fields, "body:truncated")
	}
	return len(fields) > 0, fields
}

func causalResourceHash(rawURL, template string) string {
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u != nil {
		path := u.EscapedPath()
		if path == "" {
			path = "/"
		}
		raw := path
		if u.RawQuery != "" {
			raw += "?" + u.RawQuery
		}
		sum := sha256.Sum256([]byte("artex-causal-resource-v1\x00" + raw))
		return hex.EncodeToString(sum[:16])
	}
	return template
}

func causalShortHash(domain, value string) string {
	sum := sha256.Sum256([]byte(domain + "\x00" + value))
	return hex.EncodeToString(sum[:16])
}

// causalFingerprintBody returns a bounded, credential-free comparison
// fingerprint. JSON structures keep their field paths with every scalar value
// replaced by a deterministic hash, so a changed scalar is still reported by
// CompactOKValues without retaining token, cookie or password bytes. Other
// bodies keep only a bounded digest.
func causalFingerprintBody(body []byte, mime string) []byte {
	// The observer caps decoded bodies at 64 KiB. Use the whole bounded body for
	// the fallback digest so a change after the first 16 KiB still changes the
	// fingerprint; keep JSON canonicalization on the smaller parse budget.
	full := body
	if len(full) > causalMaxFingerprintScan {
		full = full[:causalMaxFingerprintScan]
	}
	lowerMime := strings.ToLower(mime)
	if strings.Contains(lowerMime, "html") || bytes.HasPrefix(bytes.TrimSpace(full), []byte("<")) {
		if canonical, ok := causalFingerprintHTML(full); ok && len(canonical) <= causalMaxFingerprintBody {
			return canonical
		}
	}
	if len(full) <= causalMaxFingerprintBody {
		trimmed := bytes.TrimSpace(full)
		looksJSON := strings.Contains(lowerMime, "json") ||
			(len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '['))
		if looksJSON {
			dec := json.NewDecoder(bytes.NewReader(full))
			dec.UseNumber()
			var v any
			if err := dec.Decode(&v); err == nil {
				if canonical, err := json.Marshal(causalHashJSONValues(v)); err == nil && len(canonical) <= causalMaxFingerprintBody {
					return canonical
				}
			}
		}
	}
	sum := sha256.Sum256(full)
	return []byte("h:" + hex.EncodeToString(sum[:]))
}

var causalHTMLVoid = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true, "hr": true,
	"img": true, "input": true, "link": true, "meta": true, "source": true, "track": true, "wbr": true,
}

func causalFingerprintHTML(body []byte) ([]byte, bool) {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil, false
	}
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n == nil {
			return
		}
		switch n.Type {
		case html.ElementNode:
			tag := strings.ToLower(strings.TrimSpace(n.Data))
			if tag == "" {
				return
			}
			b.WriteString("<")
			b.WriteString(tag)
			attrs := append([]html.Attribute(nil), n.Attr...)
			sort.SliceStable(attrs, func(i, j int) bool {
				li := strings.ToLower(strings.TrimSpace(attrs[i].Key))
				lj := strings.ToLower(strings.TrimSpace(attrs[j].Key))
				if li != lj {
					return li < lj
				}
				return attrs[i].Val < attrs[j].Val
			})
			for _, a := range attrs {
				name := strings.ToLower(strings.TrimSpace(a.Key))
				if name == "" {
					continue
				}
				b.WriteString(" ")
				b.WriteString(name)
				b.WriteString(`="a:`)
				b.WriteString(causalShortHash("html-attr:"+name, a.Val))
				b.WriteString(`"`)
			}
			b.WriteString(">")
			if !causalHTMLVoid[tag] {
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					walk(c)
				}
				b.WriteString("</")
				b.WriteString(tag)
				b.WriteString(">")
			}
		case html.TextNode:
			text := strings.Join(strings.Fields(n.Data), " ")
			if text != "" {
				b.WriteString("t:")
				b.WriteString(causalShortHash("html-text", text))
			}
		default:
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c)
			}
		}
	}
	walk(doc)
	return []byte(b.String()), true
}

func causalHashJSONKey(k string) string {
	if k == "" {
		return k
	}
	return "k:" + causalShortHash("json-key", k)
}

func causalHashJSONValues(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, child := range x {
			out[causalHashJSONKey(k)] = causalHashJSONValues(child)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, child := range x {
			out[i] = causalHashJSONValues(child)
		}
		return out
	case string:
		return "s:" + causalShortHash("string", x)
	case json.Number:
		return "n:" + causalShortHash("number", x.String())
	case bool:
		if x {
			return "b:1"
		}
		return "b:0"
	case nil:
		return nil
	default:
		return "z:" + causalShortHash(fmt.Sprintf("%T", x), fmt.Sprint(x))
	}
}

func causalReadMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

func causalMutationMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

var causalErrorMarkers = []string{
	"error", "invalid", "denied", "forbidden", "failed", "failure", "unauthorized",
	"not allowed", "not permitted", "rejected", "incorrect", "wrong password",
	"access denied", "exception", "traceback", "stack trace", "csrf", "bad request",
}

func causalDirtyRequest(o Observed, mime string) bool {
	if o.Status >= 400 && o.Status < 600 {
		return true
	}
	if !causalMutationMethod(o.Method) || (o.Status >= 300 && o.Status < 400) {
		return false
	}
	_ = mime
	body := strings.ToLower(string(o.RespBody))
	if len(body) > causalMaxTopologyBodyScan {
		body = body[:causalMaxTopologyBodyScan]
	}
	for _, marker := range causalErrorMarkers {
		if strings.Contains(body, marker) {
			return true
		}
	}
	return false
}

func causalSessionHash(h http.Header) string {
	if len(h) == 0 {
		return ""
	}
	var tokens []string
	for _, raw := range h.Values("Cookie") {
		for _, part := range strings.Split(raw, ";") {
			name, value, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok {
				continue
			}
			name = strings.TrimSpace(name)
			value = strings.TrimSpace(value)
			if value != "" && isSessionCookieName(name) {
				tokens = append(tokens, "cookie:"+name+"="+value)
			}
		}
	}
	if auth := strings.TrimSpace(h.Get("Authorization")); auth != "" {
		tokens = append(tokens, "authorization:"+auth)
	}
	if key := strings.TrimSpace(h.Get("X-Api-Key")); key != "" {
		tokens = append(tokens, "x-api-key:"+key)
	}
	if len(tokens) == 0 {
		return ""
	}
	sort.Strings(tokens)
	sum := sha256.Sum256([]byte("artex-causal-session-v1\x00" + strings.Join(tokens, "\x00")))
	return hex.EncodeToString(sum[:16])
}

func causalJepaHeaders(h http.Header) []jepa.Header {
	if len(h) == 0 {
		return nil
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []jepa.Header
	for _, k := range keys {
		for _, v := range h[k] {
			out = append(out, jepa.Header{Name: k, Value: v})
		}
	}
	return out
}

func (a *CausalAnalyzer) observeTimingLocked(task *causalTaskState, o Observed, host, method, template string) {
	if o.DurationMS <= 0 || host == "" {
		return
	}
	key := causalTimingKey{host: host, method: method, template: template}
	st := task.timing[key]
	if st == nil {
		if len(task.timing) >= causalMaxTimingPerTask {
			var oldKey causalTimingKey
			var oldSeq uint64
			found := false
			for k, v := range task.timing {
				if !found || v.lastSeq < oldSeq {
					oldKey, oldSeq, found = k, v.lastSeq, true
				}
			}
			if found {
				delete(task.timing, oldKey)
			}
		}
		st = &causalTimingState{}
		task.timing[key] = st
	}
	st.lastSeq = a.nextSeqLocked()
	if len(st.durations) >= causalTimingWarmup {
		med := causalMedian(st.durations)
		mad := causalMAD(st.durations, med)
		threshold := med * 4
		if alt := med + 6*mad; alt > threshold {
			threshold = alt
		}
		if o.DurationMS > threshold && o.DurationMS-med >= 400 {
			a.addSignalLocked(task, PassiveSignal{
				Key:      fmt.Sprintf("TIMING_ANOMALY|%s|%s|%s|%s", o.TaskID, host, method, template),
				Kind:     "TIMING_ANOMALY",
				Severity: "high",
				Host:     host,
				Method:   method,
				Template: template,
				Context:  "duration_ms_outlier",
				Detail: fmt.Sprintf("duration_ms=%d exceeded median_ms=%d + 6*MAD_ms=%d and median*4 (threshold_ms=%d) over %d warm-up samples; exchange_id=%s",
					o.DurationMS, med, mad, threshold, len(st.durations), o.ID),
				Count:    1,
				SampleID: o.ID,
			})
		}
	}
	if len(st.durations) >= causalMaxTimingWindow {
		copy(st.durations, st.durations[1:])
		st.durations = st.durations[:len(st.durations)-1]
	}
	st.durations = append(st.durations, o.DurationMS)
}

func causalMedian(values []int64) int64 {
	if len(values) == 0 {
		return 0
	}
	cp := append([]int64(nil), values...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	mid := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[mid]
	}
	return (cp[mid-1] + cp[mid]) / 2
}

func causalMAD(values []int64, median int64) int64 {
	if len(values) == 0 {
		return 0
	}
	dev := make([]int64, len(values))
	for i, v := range values {
		d := v - median
		if d < 0 {
			d = -d
		}
		dev[i] = d
	}
	return causalMedian(dev)
}

var (
	causalAuthorityHostRe = regexp.MustCompile(`(?i)(?:https?://|host\s*[:=]\s*)([a-z0-9][a-z0-9._:\[\]-]{0,252})`)
	causalDomainRe        = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?::[0-9]{1,5})?\b`)
)

func normalizeCausalAsset(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

func normalizeCausalAuthority(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.Trim(s, "\"'<>()[]{}.,;")
	if i := strings.Index(s, "/"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > causalMaxVhostLen || strings.ContainsAny(s, " \t\r\n\\\"'<>`") {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || c == ':' || c == '[' || c == ']') {
			return ""
		}
	}
	return s
}

func addCausalUnique(list *[]string, value string, max int) {
	if value == "" {
		return
	}
	for _, v := range *list {
		if v == value {
			return
		}
	}
	if max > 0 && len(*list) >= max {
		return
	}
	*list = append(*list, value)
}

func cleanCausalValue(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return ""
	}
	s = redactSignalText(s)
	if max > 0 && len(s) > max {
		s = truncateUTF8([]byte(s), max)
	}
	return s
}

func extractCausalAuthorities(text string, add func(string)) {
	text = strings.ToValidUTF8(text, "?")
	if len(text) > causalMaxTopologyBodyScan {
		text = text[:causalMaxTopologyBodyScan]
	}
	for _, m := range causalAuthorityHostRe.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			add(normalizeCausalAuthority(m[1]))
		}
	}
	for _, m := range causalDomainRe.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			add(normalizeCausalAuthority(m[1]))
		}
	}
}

func (a *CausalAnalyzer) observeTopologyLocked(task *causalTaskState, o Observed, host, mime string, sh jepa.Shape) {
	asset := normalizeCausalAsset(host)
	if asset == "" {
		asset = normalizeCausalAsset(o.ReqHost)
	}
	if asset == "" {
		return
	}
	topo := task.topology[asset]
	if topo == nil {
		if len(task.topology) >= causalMaxAssetsPerTask {
			var oldKey string
			var oldSeq uint64
			for k, v := range task.topology {
				if oldKey == "" || v.lastSeq < oldSeq {
					oldKey, oldSeq = k, v.lastSeq
				}
			}
			if oldKey != "" {
				delete(task.topology, oldKey)
			}
		}
		topo = &causalTopologyState{}
		task.topology[asset] = topo
	}
	topo.lastSeq = a.nextSeqLocked()
	if o.RespHeader != nil {
		for _, name := range []string{"Server", "Via", "X-Powered-By"} {
			for _, headerVal := range o.RespHeader.Values(name) {
				for _, part := range strings.Split(headerVal, ",") {
					if v := cleanCausalValue(part, causalMaxBannerLen); v != "" {
						addCausalUnique(&topo.banners, v, causalMaxBannersPerAsset)
					}
				}
			}
		}
	}
	if o.Status == 400 || o.Status == 403 || o.Status == 502 {
		sig := fmt.Sprintf("%d:%s:%s", o.Status, sh.Kind, sh.Skeleton)
		addCausalUnique(&topo.errorSigs, sig, causalMaxErrorSigsPerAsset)
	}
	addVhost := func(v string) {
		if v == "" || v == asset {
			return
		}
		addCausalUnique(&topo.vhosts, v, causalMaxVhostsPerAsset)
	}
	if v := normalizeCausalAuthority(o.ReqHost); v != "" {
		addVhost(v)
	}
	if o.RespHeader != nil {
		for _, name := range []string{"Location", "Content-Location", "X-Forwarded-Host", "X-Original-Host", "X-Backend-Host", "Host", "Link", "Refresh"} {
			for _, val := range o.RespHeader.Values(name) {
				extractCausalAuthorities(val, addVhost)
			}
		}
	}
	if len(o.RespBody) > 0 {
		extractCausalAuthorities(string(o.RespBody), addVhost)
	}
}

// SignalsForTask returns a deterministic copy of the task's dirty-state,
// timing and topology signals.
func (a *CausalAnalyzer) SignalsForTask(taskID string) []PassiveSignal {
	if a == nil {
		return nil
	}
	taskID = strings.TrimSpace(taskID)
	a.mu.Lock()
	defer a.mu.Unlock()
	task := a.tasks[taskID]
	if task == nil {
		return nil
	}
	out := make([]PassiveSignal, 0, len(task.signals)+len(task.topology))
	for _, sig := range task.signals {
		cp := sig
		out = append(out, cp)
	}
	for _, stack := range a.stacksLocked(task) {
		if len(stack.Banners) == 0 && len(stack.ErrorSignatures) == 0 && len(stack.CandidateVhosts) == 0 {
			continue
		}
		detail := "banners=" + strings.Join(stack.Banners, ",") +
			" error_signatures=" + strings.Join(stack.ErrorSignatures, ",") +
			" candidate_vhosts=" + strings.Join(stack.CandidateVhosts, ",")
		out = append(out, PassiveSignal{
			Key:      "PROXY_STACK|" + taskID + "|" + stack.Asset + "|" + causalTopologyVersion(stack),
			Kind:     "PROXY_STACK",
			Severity: "medium",
			Host:     stack.Asset,
			Context:  "passive_topology",
			Detail:   redactSignalText(cleanSignalDetail(detail)),
			Count:    1,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := severityRank(out[i].Severity), severityRank(out[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// causalTopologyVersion folds the bounded topology contents into a
// deterministic version so the planner sees a changed stack under a new key
// while an unchanged one stays deduplicated.
func causalTopologyVersion(stack ProxyStack) string {
	parts := []string{
		stack.Asset,
		"b=" + strings.Join(stack.Banners, "\x1f"),
		"e=" + strings.Join(stack.ErrorSignatures, "\x1f"),
		"v=" + strings.Join(stack.CandidateVhosts, "\x1f"),
	}
	return causalShortHash("topology", strings.Join(parts, "\x1e"))
}

// causalSignalsForTasks returns every causal signal for the given task IDs
// (all tasks when none are given, matching the unscoped traffic tool catalog).
func (a *CausalAnalyzer) causalSignalsForTasks(taskIDs []int64) []PassiveSignal {
	if a == nil {
		return nil
	}
	var keys []string
	if len(taskIDs) == 0 {
		a.mu.Lock()
		for key := range a.tasks {
			keys = append(keys, key)
		}
		a.mu.Unlock()
	} else {
		for _, id := range positiveTaskIDs(taskIDs) {
			keys = append(keys, strconv.FormatInt(id, 10))
		}
	}
	sort.Strings(keys)
	var out []PassiveSignal
	for _, key := range keys {
		out = append(out, a.SignalsForTask(key)...)
	}
	return out
}

func causalSignalHostMatches(rawHost, hostName, port string, includeSub bool) bool {
	sigHost, sigPort, err := normalizeSearchHost(rawHost)
	if err != nil {
		return false
	}
	if port != "" {
		if sigPort != "" && sigPort != port {
			return false
		}
		if sigPort == "" && port != "80" && port != "443" {
			return false
		}
	}
	if sigHost == hostName {
		return true
	}
	return includeSub && strings.HasSuffix(sigHost, "."+hostName)
}

// causalSignalsForSignalTool exposes the live causal analyzer leads through
// traffic_signals, matching its host filter and task scope, so the planner's
// advertised retrieval path returns the same causal evidence.
func (t *Traffic) causalSignalsForSignalTool(taskIDs []int64, hostName, port string, includeSub bool) []PassiveSignal {
	if t == nil {
		return nil
	}
	a := t.CausalAnalyzer()
	if a == nil {
		return nil
	}
	var out []PassiveSignal
	for _, sig := range a.causalSignalsForTasks(taskIDs) {
		if causalSignalHostMatches(sig.Host, hostName, port, includeSub) {
			out = append(out, sig)
		}
	}
	return out
}

func mergeCausalSignalReport(rep SignalReport, causal []PassiveSignal, limit int) SignalReport {
	if len(causal) == 0 {
		return rep
	}
	byKey := make(map[string]PassiveSignal, len(rep.Signals)+len(causal))
	for _, sig := range rep.Signals {
		byKey[sig.Key] = sig
	}
	total := rep.SignalCount
	for _, sig := range causal {
		sig.Template = sanitizeSignalTemplate(sig.Template)
		sig.Detail = redactSignalText(cleanSignalDetail(sig.Detail))
		if prev, ok := byKey[sig.Key]; ok {
			if sig.Count > prev.Count {
				prev.Count = sig.Count
			}
			if severityRank(sig.Severity) < severityRank(prev.Severity) {
				prev.Severity = sig.Severity
				prev.Detail = sig.Detail
				prev.SampleID = sig.SampleID
			}
			byKey[sig.Key] = prev
			continue
		}
		if sig.Count == 0 {
			sig.Count = 1
		}
		byKey[sig.Key] = sig
		total++
	}
	all := make([]PassiveSignal, 0, len(byKey))
	for _, sig := range byKey {
		all = append(all, sig)
	}
	sort.SliceStable(all, func(i, j int) bool {
		ri, rj := severityRank(all[i].Severity), severityRank(all[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if all[i].Count != all[j].Count {
			return all[i].Count > all[j].Count
		}
		if all[i].Host != all[j].Host {
			return all[i].Host < all[j].Host
		}
		return all[i].Key < all[j].Key
	})
	if limit <= 0 {
		limit = signalDefaultLimit
	}
	if limit > signalMaxLimit {
		limit = signalMaxLimit
	}
	truncated := rep.SignalTruncated || total > len(all)
	if len(all) > limit {
		all = all[:limit]
		truncated = true
	}
	copied := make([]PassiveSignal, len(all))
	copy(copied, all)
	return SignalReport{
		Host:            rep.Host,
		Scanned:         rep.Scanned,
		ScanTruncated:   rep.ScanTruncated,
		SignalCount:     total,
		SignalTruncated: truncated,
		Signals:         copied,
	}
}

func (a *CausalAnalyzer) stacksLocked(task *causalTaskState) []ProxyStack {
	assets := make([]string, 0, len(task.topology))
	for asset := range task.topology {
		assets = append(assets, asset)
	}
	sort.Strings(assets)
	out := make([]ProxyStack, 0, len(assets))
	for _, asset := range assets {
		topo := task.topology[asset]
		if topo == nil || (len(topo.banners) == 0 && len(topo.errorSigs) == 0 && len(topo.vhosts) == 0) {
			continue
		}
		out = append(out, ProxyStack{
			Asset:           asset,
			Banners:         append([]string(nil), topo.banners...),
			ErrorSignatures: append([]string(nil), topo.errorSigs...),
			CandidateVhosts: append([]string(nil), topo.vhosts...),
		})
	}
	return out
}

// ProxyStacksForTask returns a deterministic copy of the task's bounded
// passive topology per asset.
func (a *CausalAnalyzer) ProxyStacksForTask(taskID string) []ProxyStack {
	if a == nil {
		return nil
	}
	taskID = strings.TrimSpace(taskID)
	a.mu.Lock()
	defer a.mu.Unlock()
	task := a.tasks[taskID]
	if task == nil {
		return nil
	}
	return a.stacksLocked(task)
}
