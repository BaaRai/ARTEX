package traffic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/net/html"
)

// RouteProvenance classifies where a route/path hint came from in a recorded
// response. Public visible links/forms/scripts/headers/API specs are
// active_or_rendered; vectors that a human browser does not render (HTML
// comments, hidden elements, templates and non-navigation head links) are
// unrendered_only until the same path is also seen through an active vector.
type RouteProvenance string

const (
	RouteProvenanceActive     RouteProvenance = "active_or_rendered"
	RouteProvenanceUnrendered RouteProvenance = "unrendered_only"
)

// RouteHint is one redacted path hint extracted from a response.
type RouteHint struct {
	Path       string          `json:"path"`
	Provenance RouteProvenance `json:"provenance"`
}

var (
	deceptionHiddenStyleRe = regexp.MustCompile(`(?i)(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*hidden)(?:\s*!important)?\s*(?:;|$)`)
	deceptionPathTokenRe   = regexp.MustCompile(`(?:^|[\s"'` + "`" + `(<={,:])(/[A-Za-z0-9][A-Za-z0-9._~/-]{0,199})`)
	deceptionJSPathRe      = regexp.MustCompile(`["'` + "`" + `](/[A-Za-z0-9_./~!$&()*+,;=:@%{}?-]{1,199})["'` + "`" + `]`)
	deceptionStaticExt     = map[string]bool{
		".css": true, ".js": true, ".mjs": true, ".map": true, ".json": true,
		".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
		".ico": true, ".webp": true, ".avif": true, ".woff": true, ".woff2": true,
		".ttf": true, ".eot": true, ".otf": true, ".mp4": true, ".webm": true,
		".mp3": true, ".wav": true, ".pdf": true,
	}
	deceptionUnrenderedLinkRels = map[string]bool{
		"alternate": true, "prefetch": true, "prerender": true,
		"next": true, "prev": true, "modulepreload": true,
	}
	// decoyFingerprintHeaders are the recurring upstream headers that identify
	// a real backend response. A static front proxy mock usually drops them.
	decoyFingerprintHeaders = []string{
		"server", "set-cookie", "x-powered-by", "x-request-id",
		"x-correlation-id", "x-trace-id", "content-security-policy",
	}
)

// ExtractDeceptionRouteHints passively extracts path hints from one HTTP
// response body and headers with their rendering provenance. It never returns
// raw query values or credentials; paths are path-cleaned and redacted.
func ExtractDeceptionRouteHints(body []byte, headers http.Header) []RouteHint {
	hints := map[string]RouteProvenance{}
	add := func(raw string, prov RouteProvenance) {
		p := deceptionCanonicalPath(raw)
		if p == "" {
			return
		}
		prev, ok := hints[p]
		if prov == RouteProvenanceActive || !ok || prev != RouteProvenanceActive {
			if prov == RouteProvenanceActive || !ok {
				hints[p] = prov
			}
		}
	}
	if headers != nil {
		for name, values := range headers {
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "location", "content-location":
				for _, v := range values {
					add(v, RouteProvenanceActive)
				}
			}
		}
	}
	if len(body) == 0 {
		return sortedRouteHints(hints)
	}
	text := strings.ToValidUTF8(string(body), "?")
	lower := strings.ToLower(text)
	contentType := ""
	if headers != nil {
		for name, values := range headers {
			if strings.EqualFold(name, "content-type") && len(values) > 0 {
				contentType = strings.ToLower(values[0])
				break
			}
		}
	}
	isHTML := strings.Contains(contentType, "html") || strings.Contains(contentType, "xhtml") ||
		(contentType == "" && (strings.Contains(lower, "<html") || strings.Contains(lower, "<head") || strings.Contains(lower, "<body") || strings.Contains(lower, "<!doctype")))
	if isHTML {
		doc, err := html.Parse(bytes.NewReader([]byte(text)))
		if err == nil && doc != nil {
			deceptionWalkHTML(doc, deceptionHTMLContext{}, add)
		} else {
			deceptionExtractCommentsFallback(text, add)
		}
		isJS := strings.Contains(contentType, "javascript") || strings.Contains(contentType, "ecmascript")
		if isJS {
			for _, m := range deceptionJSPathRe.FindAllStringSubmatch(text, -1) {
				if len(m) == 2 {
					add(m[1], RouteProvenanceActive)
				}
			}
		}
	} else if strings.Contains(contentType, "javascript") || strings.Contains(contentType, "ecmascript") {
		for _, m := range deceptionJSPathRe.FindAllStringSubmatch(text, -1) {
			if len(m) == 2 {
				add(m[1], RouteProvenanceActive)
			}
		}
	} else if strings.Contains(contentType, "json") || looksLikeJSONObject(text) {
		deceptionExtractJSONPaths(text, add)
	}
	return sortedRouteHints(hints)
}

type deceptionHTMLContext struct {
	hidden   bool
	template bool
	inHead   bool
	inScript bool
}

func deceptionWalkHTML(n *html.Node, ctx deceptionHTMLContext, add func(string, RouteProvenance)) {
	if n == nil {
		return
	}
	switch n.Type {
	case html.DocumentNode:
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			deceptionWalkHTML(c, ctx, add)
		}
	case html.ElementNode:
		tag := strings.ToLower(strings.TrimSpace(n.Data))
		attrs := map[string]string{}
		rel := ""
		for _, a := range n.Attr {
			k := strings.ToLower(strings.TrimSpace(a.Key))
			if k == "" {
				continue
			}
			attrs[k] = a.Val
			if k == "rel" {
				rel += " " + strings.ToLower(a.Val)
			}
		}
		_, hasHidden := attrs["hidden"]
		ariaHidden := strings.EqualFold(strings.TrimSpace(attrs["aria-hidden"]), "true")
		styleHidden := deceptionHiddenStyleRe.MatchString(attrs["style"])
		hidden := ctx.hidden || hasHidden || ariaHidden || styleHidden
		template := ctx.template || tag == "template"
		inHead := ctx.inHead || tag == "head"
		if hidden || template {
			for _, v := range attrs {
				for _, p := range deceptionPathTokens(v) {
					add(p, RouteProvenanceUnrendered)
				}
			}
		}
		switch tag {
		case "a":
			if href := strings.TrimSpace(attrs["href"]); href != "" {
				prov := RouteProvenanceActive
				if hidden || template {
					prov = RouteProvenanceUnrendered
				}
				add(href, prov)
			}
		case "form":
			if action := strings.TrimSpace(attrs["action"]); action != "" {
				prov := RouteProvenanceActive
				if hidden || template {
					prov = RouteProvenanceUnrendered
				}
				add(action, prov)
			}
		case "script":
			if src := strings.TrimSpace(attrs["src"]); src != "" && !hidden && !template {
				add(src, RouteProvenanceActive)
			}
		case "link":
			if inHead && deceptionUnrenderedLinkRel(rel) {
				if href := strings.TrimSpace(attrs["href"]); href != "" && !deceptionStaticAssetPath(href) {
					add(href, RouteProvenanceUnrendered)
				}
			}
		}
		nextCtx := deceptionHTMLContext{
			hidden:   hidden,
			template: template,
			inHead:   inHead,
			inScript: ctx.inScript || tag == "script",
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			deceptionWalkHTML(c, nextCtx, add)
		}
	case html.TextNode:
		if ctx.inScript && !ctx.template && !ctx.hidden {
			for _, m := range deceptionJSPathRe.FindAllStringSubmatch(n.Data, -1) {
				if len(m) == 2 {
					add(m[1], RouteProvenanceActive)
				}
			}
		} else if ctx.hidden || ctx.template {
			for _, p := range deceptionPathTokens(n.Data) {
				add(p, RouteProvenanceUnrendered)
			}
		}
	case html.CommentNode:
		for _, p := range deceptionPathTokens(n.Data) {
			add(p, RouteProvenanceUnrendered)
		}
	}
}

func deceptionUnrenderedLinkRel(rel string) bool {
	for _, f := range strings.Fields(strings.ToLower(strings.TrimSpace(rel))) {
		if deceptionUnrenderedLinkRels[f] {
			return true
		}
	}
	return false
}

func deceptionStaticAssetPath(raw string) bool {
	p := deceptionNormalizeHintPath(raw)
	if p == "" {
		return false
	}
	ext := strings.ToLower(path.Ext(p))
	return deceptionStaticExt[ext]
}

func deceptionExtractCommentsFallback(text string, add func(string, RouteProvenance)) {
	re := regexp.MustCompile(`(?s)<!--(.*?)-->`)
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		if len(m) == 2 {
			for _, p := range deceptionPathTokens(m[1]) {
				add(p, RouteProvenanceUnrendered)
			}
		}
	}
}

func looksLikeJSONObject(text string) bool {
	t := strings.TrimSpace(text)
	return strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")
}

func deceptionExtractJSONPaths(text string, add func(string, RouteProvenance)) {
	var root any
	if json.Unmarshal([]byte(text), &root) != nil {
		return
	}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				if strings.HasPrefix(strings.TrimSpace(k), "/") {
					add(k, RouteProvenanceActive)
				}
				walk(val)
			}
		case []any:
			for _, item := range x {
				walk(item)
			}
		case string:
			s := strings.TrimSpace(x)
			if strings.HasPrefix(s, "/") && !deceptionStaticAssetPath(s) {
				add(s, RouteProvenanceActive)
			}
		}
	}
	walk(root)
}

func deceptionPathTokens(text string) []string {
	var out []string
	for _, m := range deceptionPathTokenRe.FindAllStringSubmatch(text, -1) {
		if len(m) == 2 {
			out = append(out, m[1])
		}
	}
	return out
}

func deceptionNormalizeHintPath(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'`+"`")
	if s == "" || strings.HasPrefix(s, "#") {
		return ""
	}
	lower := strings.ToLower(s)
	for _, prefix := range []string{"javascript:", "mailto:", "data:", "tel:", "about:", "blob:"} {
		if strings.HasPrefix(lower, prefix) {
			return ""
		}
	}
	if strings.HasPrefix(s, "//") {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	if u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	p := u.Path
	if p == "" {
		return ""
	}
	p = strings.ToValidUTF8(p, "?")
	if strings.ContainsAny(p, "\r\n\t ") {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if len(p) > 512 {
		p = p[:512]
	}
	clean := path.Clean(p)
	if clean == "." || clean == "" {
		clean = "/"
	}
	if !strings.HasPrefix(clean, "/") {
		clean = "/" + clean
	}
	return redactDeceptionPath(clean)
}

func redactDeceptionPath(p string) string {
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		if hasSensitiveKeyName(seg) || looksLikeSecretKVSegment(seg) || matchesSecretValue(seg) || looksLikeJWTSegment(seg) {
			parts[i] = "[redacted]"
		}
	}
	return strings.Join(parts, "/")
}

func deceptionCanonicalPath(raw string) string {
	if strings.Contains(raw, "://") || strings.HasPrefix(raw, "/") {
		return deceptionNormalizeHintPath(raw)
	}
	return deceptionNormalizeHintPath("/" + strings.TrimSpace(raw))
}

func sortedRouteHints(m map[string]RouteProvenance) []RouteHint {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]RouteHint, 0, len(keys))
	for _, k := range keys {
		out = append(out, RouteHint{Path: k, Provenance: m[k]})
	}
	return out
}

// deceptionRecord is one already-recorded exchange handed to the passive
// decoy analyzer.
type deceptionRecord struct {
	ID         string
	TaskID     string
	Host       string
	Method     string
	Template   string
	URL        string
	Status     int
	RespHeader http.Header
	RespBody   []byte
}

type deceptionAnalysis struct {
	Provenance  map[string]RouteProvenance
	Quarantined map[string]string
	Signals     []PassiveSignal
}

func harHeadersToHTTP(headers []HARHeader) http.Header {
	out := make(http.Header)
	for _, h := range headers {
		out.Add(h.Name, h.Value)
	}
	return out
}

func loweredHTTPHeaders(h http.Header) map[string][]string {
	out := map[string][]string{}
	for k, vals := range h {
		lk := strings.ToLower(strings.TrimSpace(k))
		for _, v := range vals {
			if strings.TrimSpace(v) != "" {
				out[lk] = append(out[lk], v)
			}
		}
	}
	return out
}

func deceptionRecordPath(rec deceptionRecord) string {
	tmpl := strings.TrimSpace(rec.Template)
	if tmpl == "" && strings.TrimSpace(rec.URL) != "" {
		if u, err := url.Parse(rec.URL); err == nil {
			tmpl = u.Path
		}
	}
	return deceptionCanonicalPath(tmpl)
}

func deceptionAddEdge(edges map[string]map[string]bool, parent, child string) {
	if parent == "" || child == "" || parent == child {
		return
	}
	m := edges[parent]
	if m == nil {
		m = map[string]bool{}
		edges[parent] = m
	}
	m[child] = true
}

// analyzeDeception classifies route provenance, detects static front-proxy
// decoys decoupled from an asset's recurring upstream response headers, and
// returns task-scoped SUSPECTED_DECOY_TRAP signals plus quarantine markers.
func analyzeDeception(records []deceptionRecord) deceptionAnalysis {
	res := deceptionAnalysis{
		Provenance:  map[string]RouteProvenance{},
		Quarantined: map[string]string{},
	}
	if len(records) == 0 {
		return res
	}
	active := map[string]bool{}
	unrendered := map[string]bool{}
	edges := map[string]map[string]bool{}
	recordPaths := make([]string, len(records))
	hintsByRecord := make([][]RouteHint, len(records))
	for i, rec := range records {
		cp := deceptionRecordPath(rec)
		recordPaths[i] = cp
		hints := ExtractDeceptionRouteHints(rec.RespBody, rec.RespHeader)
		hintsByRecord[i] = hints
		for _, h := range hints {
			child := deceptionCanonicalPath(h.Path)
			if child == "" {
				continue
			}
			if h.Provenance == RouteProvenanceActive {
				active[child] = true
			} else {
				unrendered[child] = true
			}
			if cp != "" && cp != child {
				deceptionAddEdge(edges, cp, child)
			}
		}
	}
	// Promotion: any active/rendered observation wins over unrendered_only.
	for p := range active {
		delete(unrendered, p)
		res.Provenance[p] = RouteProvenanceActive
	}
	for p := range unrendered {
		if !active[p] {
			res.Provenance[p] = RouteProvenanceUnrendered
		}
	}
	// Propagate unrendered_only provenance through responses of unrendered
	// routes (e.g. /internal/build -> /internal/export discovered only inside
	// the decoy route's response), bounded to a few rounds.
	for round := 0; round < 8; round++ {
		changed := false
		for i, rec := range records {
			parent := recordPaths[i]
			if parent == "" || !unrendered[parent] || active[parent] {
				continue
			}
			for _, h := range hintsByRecord[i] {
				child := deceptionCanonicalPath(h.Path)
				if child == "" || child == parent || active[child] {
					continue
				}
				if !unrendered[child] {
					unrendered[child] = true
					res.Provenance[child] = RouteProvenanceUnrendered
					changed = true
				}
				deceptionAddEdge(edges, parent, child)
			}
			if rec.RespHeader != nil {
				for _, vals := range rec.RespHeader {
					for _, v := range vals {
						for _, p := range deceptionPathTokens(v) {
							child := deceptionCanonicalPath(p)
							if child == "" || child == parent || active[child] || unrendered[child] {
								continue
							}
							unrendered[child] = true
							res.Provenance[child] = RouteProvenanceUnrendered
							deceptionAddEdge(edges, parent, child)
							changed = true
						}
					}
				}
			}
			if len(rec.RespBody) > 0 {
				text := strings.ToValidUTF8(string(rec.RespBody), "?")
				for _, p := range deceptionPathTokens(text) {
					child := deceptionCanonicalPath(p)
					if child == "" || child == parent || active[child] || unrendered[child] {
						continue
					}
					unrendered[child] = true
					res.Provenance[child] = RouteProvenanceUnrendered
					deceptionAddEdge(edges, parent, child)
					changed = true
				}
			}
			for child := range edges[parent] {
				if child == "" || child == parent || active[child] || unrendered[child] {
					continue
				}
				unrendered[child] = true
				res.Provenance[child] = RouteProvenanceUnrendered
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	for _, cp := range recordPaths {
		if cp == "" {
			continue
		}
		if _, ok := res.Provenance[cp]; !ok {
			res.Provenance[cp] = RouteProvenanceActive
		}
	}

	// Group exchanges per task and asset for baseline/decoy comparison.
	groups := map[string][]int{}
	for i, rec := range records {
		key := strings.TrimSpace(rec.TaskID) + "\x00" + strings.ToLower(strings.TrimSpace(rec.Host))
		groups[key] = append(groups[key], i)
	}
	groupKeys := make([]string, 0, len(groups))
	for k := range groups {
		groupKeys = append(groupKeys, k)
	}
	sort.Strings(groupKeys)
	for _, gk := range groupKeys {
		idxs := groups[gk]
		taskID, host, _ := strings.Cut(gk, "\x00")
		_ = taskID
		baseline := 0
		hdrCount := map[string]int{}
		serverVals := map[string]int{}
		poweredVals := map[string]int{}
		for _, i := range idxs {
			rec := records[i]
			cp := recordPaths[i]
			if rec.Status < 200 || rec.Status >= 400 || res.Provenance[cp] == RouteProvenanceUnrendered {
				continue
			}
			baseline++
			hdr := loweredHTTPHeaders(rec.RespHeader)
			for _, name := range decoyFingerprintHeaders {
				vals := hdr[name]
				if len(vals) == 0 {
					continue
				}
				hdrCount[name]++
				switch name {
				case "server":
					serverVals[strings.Join(vals, ", ")]++
				case "x-powered-by":
					poweredVals[strings.Join(vals, ", ")]++
				}
			}
		}
		if baseline < 5 {
			continue
		}
		threshold := (baseline + 1) / 2
		if threshold < 2 {
			threshold = 2
		}
		var fingerprint []string
		for _, name := range decoyFingerprintHeaders {
			if hdrCount[name] >= threshold {
				fingerprint = append(fingerprint, name)
			}
		}
		if len(fingerprint) == 0 {
			continue
		}
		serverMajor := deceptionMajorityValue(serverVals)
		poweredMajor := deceptionMajorityValue(poweredVals)
		decoyPaths := map[string]bool{}
		missingByPath := map[string][]string{}
		recordByPath := map[string]deceptionRecord{}
		for _, i := range idxs {
			rec := records[i]
			cp := recordPaths[i]
			if rec.Status != 200 || res.Provenance[cp] != RouteProvenanceUnrendered {
				continue
			}
			hdr := loweredHTTPHeaders(rec.RespHeader)
			var missing []string
			for _, name := range fingerprint {
				vals := hdr[name]
				if len(vals) == 0 {
					missing = append(missing, name)
					continue
				}
				joined := strings.Join(vals, ", ")
				if name == "server" && serverMajor != "" && !strings.EqualFold(strings.TrimSpace(joined), strings.TrimSpace(serverMajor)) {
					missing = append(missing, name)
				}
				if name == "x-powered-by" && poweredMajor != "" && !strings.EqualFold(strings.TrimSpace(joined), strings.TrimSpace(poweredMajor)) {
					missing = append(missing, name)
				}
			}
			if len(missing)*2 < len(fingerprint) {
				continue
			}
			decoyPaths[cp] = true
			if missingByPath[cp] == nil {
				missingByPath[cp] = append([]string(nil), missing...)
			}
			if _, ok := recordByPath[cp]; !ok {
				recordByPath[cp] = rec
			}
			res.Quarantined[cp] = "suspected_decoy_trap: 200 response lost recurring upstream response headers"
		}
		if len(decoyPaths) == 0 {
			continue
		}
		parentOf := map[string]string{}
		for parent, children := range edges {
			if res.Provenance[parent] != RouteProvenanceUnrendered || active[parent] {
				continue
			}
			for child := range children {
				if !decoyPaths[child] {
					continue
				}
				if prev, ok := parentOf[child]; !ok || parent < prev {
					parentOf[child] = parent
				}
			}
		}
		var roots []string
		for p := range decoyPaths {
			par, ok := parentOf[p]
			if !ok || par == p || !decoyPaths[par] {
				roots = append(roots, p)
			}
		}
		if len(roots) == 0 {
			for p := range decoyPaths {
				roots = append(roots, p)
			}
			sort.Strings(roots)
			roots = roots[:1]
		}
		sort.Strings(roots)
		assigned := map[string]bool{}
		emitComponent := func(root string) {
			comp := []string{}
			queue := []string{root}
			assigned[root] = true
			for len(queue) > 0 {
				p := queue[0]
				queue = queue[1:]
				comp = append(comp, p)
				var children []string
				for child := range edges[p] {
					if decoyPaths[child] && !assigned[child] {
						children = append(children, child)
					}
				}
				sort.Strings(children)
				for _, child := range children {
					assigned[child] = true
					queue = append(queue, child)
				}
			}
			sort.Strings(comp)
			missingSet := map[string]bool{}
			sampleID := ""
			method := ""
			for _, p := range comp {
				for _, m := range missingByPath[p] {
					missingSet[m] = true
				}
				if rec, ok := recordByPath[p]; ok {
					if sampleID == "" {
						sampleID = rec.ID
					}
					if method == "" {
						method = strings.ToUpper(strings.TrimSpace(rec.Method))
					}
				}
			}
			if method == "" {
				method = "GET"
			}
			missing := make([]string, 0, len(missingSet))
			for m := range missingSet {
				missing = append(missing, m)
			}
			sort.Strings(missing)
			detail := fmt.Sprintf(
				"provenance=unrendered_only routes=%s baseline_responses=%d missing_upstream_headers=%s",
				strings.Join(comp, ","), baseline, strings.Join(missing, ","),
			)
			res.Signals = append(res.Signals, PassiveSignal{
				Kind:     "SUSPECTED_DECOY_TRAP",
				Severity: "medium",
				Host:     host,
				Method:   method,
				Template: root,
				Context:  "unrendered_only",
				Detail:   detail,
				Count:    1,
				SampleID: sampleID,
			})
		}
		for _, r := range roots {
			if !assigned[r] {
				emitComponent(r)
			}
		}
		remaining := make([]string, 0, len(decoyPaths))
		for p := range decoyPaths {
			if !assigned[p] {
				remaining = append(remaining, p)
			}
		}
		sort.Strings(remaining)
		for _, p := range remaining {
			emitComponent(p)
		}
	}
	sort.SliceStable(res.Signals, func(i, j int) bool {
		if res.Signals[i].Host != res.Signals[j].Host {
			return res.Signals[i].Host < res.Signals[j].Host
		}
		return res.Signals[i].Template < res.Signals[j].Template
	})
	return res
}

func deceptionMajorityValue(vals map[string]int) string {
	best := ""
	bestN := 0
	for v, n := range vals {
		if n > bestN || (n == bestN && (best == "" || v < best)) {
			best = v
			bestN = n
		}
	}
	return best
}
