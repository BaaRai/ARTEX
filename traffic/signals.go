package traffic

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	signalDefaultLimit    = 30
	signalMaxLimit        = 100
	signalScanLimit       = 1000
	signalMaxBodyParse    = 128 << 10
	signalMaxParamValue   = 256
	signalMinReflectedLen = 6
	signalMaxDetailLen    = 200
)

// PassiveSignal is one deduplicated, zero-request vulnerability lead extracted
// deterministically from already-recorded HTTP exchanges. Raw secrets, cookies,
// and credentials are never emitted.
type PassiveSignal struct {
	Key      string `json:"key"`
	Kind     string `json:"kind"`
	Severity string `json:"severity"` // high | medium | low | info
	Host     string `json:"host"`
	Method   string `json:"method"`
	Template string `json:"template"`
	Param    string `json:"param,omitempty"`
	Context  string `json:"context,omitempty"`
	Detail   string `json:"detail"`
	Count    int    `json:"count"`
	SampleID string `json:"sample_id"`
}

// SignalReport is the bounded read-only passive analysis summary returned by Signals.
type SignalReport struct {
	Host            string          `json:"host"`
	Scanned         int             `json:"scanned"`
	ScanTruncated   bool            `json:"scan_truncated,omitempty"`
	SignalCount     int             `json:"signal_count"`
	SignalTruncated bool            `json:"signal_truncated,omitempty"`
	Signals         []PassiveSignal `json:"signals"`
}

type signalAcc struct {
	sig PassiveSignal
}

// Signals runs deterministic, read-only passive detectors over up to
// signalScanLimit most recent recorded exchanges for host. It sends no network
// requests and never exposes credential, cookie, or secret values.
func (t *Traffic) Signals(ctx context.Context, host string, limit int) (SignalReport, error) {
	if strings.TrimSpace(host) == "" {
		return SignalReport{}, errors.New("host is required: pass a bare host, host:port, or URL")
	}
	if t == nil || t.db == nil {
		return SignalReport{}, errors.New("traffic store is not initialized")
	}
	hostName, port, err := normalizeSearchHost(host)
	if err != nil {
		return SignalReport{}, err
	}
	if limit <= 0 {
		limit = signalDefaultLimit
	}
	if limit > signalMaxLimit {
		limit = signalMaxLimit
	}

	q := `SELECT e.id, e.method, COALESCE(e.url_template, ''), e.url, e.status, COALESCE(e.content_type, ''),
COALESCE(b.req_head, ''), substr(b.req_body, 1, ?), COALESCE(b.resp_head, ''), substr(b.resp_body, 1, ?)
FROM exchanges e
LEFT JOIN exchange_bodies b ON b.id = e.id
WHERE lower(e.host) = ?`
	args := []any{signalMaxBodyParse + 1, signalMaxBodyParse + 1, hostName}
	if port != "" {
		authority := net.JoinHostPort(hostName, port)
		var prefixes []string
		for _, scheme := range []string{"http", "https", "ws", "wss"} {
			prefixes = append(prefixes, scheme+"://"+authority)
		}
		bare := strings.TrimSuffix(authority, ":"+port)
		switch port {
		case "80":
			prefixes = append(prefixes, "http://"+bare, "ws://"+bare)
		case "443":
			prefixes = append(prefixes, "https://"+bare, "wss://"+bare)
		}
		var conds []string
		for _, p := range prefixes {
			conds = append(conds, `e.url LIKE ? OR e.url LIKE ? OR e.url LIKE ?`)
			args = append(args, p+"/%", p+"?%", p)
		}
		q += ` AND (` + strings.Join(conds, ` OR `) + `)`
	}
	q += ` ORDER BY e.ts DESC, e.rowid DESC LIMIT ?`
	args = append(args, signalScanLimit+1)

	rows, err := t.db.QueryContext(ctx, q, args...)
	if err != nil {
		return SignalReport{}, err
	}
	defer rows.Close()

	displayHost := hostName
	if port != "" {
		displayHost = net.JoinHostPort(hostName, port)
	}

	byKey := make(map[string]*signalAcc)
	record := func(sig PassiveSignal) {
		sig.Host = displayHost
		sig.Detail = cleanSignalDetail(sig.Detail)
		sig.Key = sig.Kind + "|" + sig.Method + "|" + sig.Template + "|" + sig.Param + "|" + sig.Context
		if acc := byKey[sig.Key]; acc != nil {
			acc.sig.Count++
			if severityRank(sig.Severity) < severityRank(acc.sig.Severity) {
				acc.sig.Severity = sig.Severity
				acc.sig.Detail = sig.Detail
			}
			return
		}
		sig.Count = 1
		byKey[sig.Key] = &signalAcc{sig: sig}
	}

	scanned := 0
	scanTruncated := false
	for rows.Next() {
		if scanned == signalScanLimit {
			scanTruncated = true
			break
		}
		var (
			id, method, tmpl, rawURL, ctype, reqHead, respHead string
			status                                             int
			reqBody, respBody                                  []byte
		)
		if err := rows.Scan(&id, &method, &tmpl, &rawURL, &status, &ctype, &reqHead, &reqBody, &respHead, &respBody); err != nil {
			return SignalReport{}, err
		}
		scanned++
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" {
			method = "GET"
		}
		tmpl = strings.TrimSpace(tmpl)
		if tmpl == "" {
			if u, perr := url.Parse(rawURL); perr == nil && u.Path != "" {
				tmpl = u.Path
			} else {
				tmpl = "/"
			}
		}

		var reqHeaders, respHeaders []HARHeader
		if reqHead != "" {
			_, reqHeaders = parseStoredRequestHead(reqHead)
		}
		if respHead != "" {
			_, _, respHeaders = parseStoredResponseHead(respHead)
		}

		var reqCT, reqOrigin, respEncoding, respCT string
		for _, h := range reqHeaders {
			switch strings.ToLower(strings.TrimSpace(h.Name)) {
			case "content-type":
				reqCT = strings.ToLower(strings.TrimSpace(h.Value))
			case "origin":
				reqOrigin = strings.TrimSpace(h.Value)
			}
		}
		for _, h := range respHeaders {
			switch strings.ToLower(strings.TrimSpace(h.Name)) {
			case "content-encoding":
				respEncoding = strings.TrimSpace(h.Value)
			case "content-type":
				respCT = strings.ToLower(strings.TrimSpace(h.Value))
			}
		}
		if respCT == "" {
			respCT = strings.ToLower(strings.TrimSpace(ctype))
		}
		mime := shortContentType(respCT)
		isHTTPS := strings.HasPrefix(strings.ToLower(rawURL), "https://")

		// Header-level detectors run regardless of response body MIME type.
		detectCORSMisconfig(id, method, tmpl, rawURL, reqOrigin, respHeaders, record)
		detectWeakJWTs(id, method, tmpl, reqHeaders, respHeaders, record)
		detectCookieFlags(id, method, tmpl, isHTTPS, respHeaders, record)

		// Decode inline response body for text detectors (bounded and skipping binaries).
		var decodedResp []byte
		if len(respBody) > 0 && len(respBody) <= signalMaxBodyParse && !isBinarySignalMIME(mime) {
			if respEncoding != "" && !strings.EqualFold(respEncoding, "identity") {
				if dec, derr := identityResponseBody(bytes.NewReader(respBody), respEncoding); derr == nil {
					if len(dec) > signalMaxBodyParse {
						dec = dec[:signalMaxBodyParse]
					}
					decodedResp = dec
				}
			} else {
				decodedResp = respBody
			}
		}

		respText := ""
		if len(decodedResp) > 0 && !looksBinaryBytes(decodedResp) {
			respText = string(decodedResp)
		}

		detectSourceMaps(id, method, tmpl, rawURL, status, mime, respText, record)
		if respText != "" {
			detectSecretLeaks(id, method, tmpl, respText, record)
			detectErrorDisclosure(id, method, tmpl, status, respText, record)
		}
		if len(reqBody) <= signalMaxBodyParse {
			params := extractReflectableParams(rawURL, reqCT, reqBody)
			if len(params) > 0 {
				detectReflectedParams(id, method, tmpl, mime, params, respHeaders, respText, record)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return SignalReport{}, err
	}

	signals := make([]PassiveSignal, 0, len(byKey))
	for _, acc := range byKey {
		signals = append(signals, acc.sig)
	}
	sort.Slice(signals, func(i, j int) bool {
		ri, rj := severityRank(signals[i].Severity), severityRank(signals[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if signals[i].Count != signals[j].Count {
			return signals[i].Count > signals[j].Count
		}
		if signals[i].Kind != signals[j].Kind {
			return signals[i].Kind < signals[j].Kind
		}
		if signals[i].Template != signals[j].Template {
			return signals[i].Template < signals[j].Template
		}
		if signals[i].Param != signals[j].Param {
			return signals[i].Param < signals[j].Param
		}
		return signals[i].Method < signals[j].Method
	})

	total := len(signals)
	truncated := false
	if len(signals) > limit {
		signals = signals[:limit]
		truncated = true
	}
	return SignalReport{
		Host:            displayHost,
		Scanned:         scanned,
		ScanTruncated:   scanTruncated,
		SignalCount:     total,
		SignalTruncated: truncated,
		Signals:         signals,
	}, nil
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "high":
		return 0
	case "medium":
		return 1
	case "low":
		return 2
	default:
		return 3
	}
}

func cleanSignalDetail(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if len(s) > signalMaxDetailLen {
		s = truncateUTF8([]byte(s), signalMaxDetailLen)
	}
	return s
}

func isBinarySignalMIME(mime string) bool {
	if mime == "" {
		return false
	}
	for _, pfx := range []string{"image/", "video/", "audio/", "font/"} {
		if strings.HasPrefix(mime, pfx) {
			return true
		}
	}
	switch mime {
	case "application/octet-stream", "application/pdf", "application/zip",
		"application/gzip", "application/wasm", "application/protobuf":
		return true
	}
	return false
}

func looksBinaryBytes(b []byte) bool {
	n := min(len(b), 512)
	for i := 0; i < n; i++ {
		if b[i] == 0 {
			return true
		}
	}
	return false
}

func detectCORSMisconfig(id, method, tmpl, rawURL, reqOrigin string, respHeaders []HARHeader, emit func(PassiveSignal)) {
	var acao, acac string
	for _, h := range respHeaders {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "access-control-allow-origin":
			acao = strings.TrimSpace(h.Value)
		case "access-control-allow-credentials":
			acac = strings.ToLower(strings.TrimSpace(h.Value))
		}
	}
	if acac != "true" || acao == "" {
		return
	}
	if acao == "*" {
		emit(PassiveSignal{
			Kind: "cors_misconfig", Severity: "high", Method: method, Template: tmpl,
			Param: "Access-Control-Allow-Origin", Context: "wildcard_with_credentials",
			Detail: "ACAO=* paired with ACAC=true", SampleID: id,
		})
		return
	}
	if strings.EqualFold(acao, "null") {
		emit(PassiveSignal{
			Kind: "cors_misconfig", Severity: "high", Method: method, Template: tmpl,
			Param: "Access-Control-Allow-Origin", Context: "null_origin_with_credentials",
			Detail: "ACAO=null paired with ACAC=true", SampleID: id,
		})
		return
	}
	if reqOrigin != "" && strings.EqualFold(acao, reqOrigin) && !sameOriginURL(rawURL, reqOrigin) {
		emit(PassiveSignal{
			Kind: "cors_misconfig", Severity: "high", Method: method, Template: tmpl,
			Param: "Access-Control-Allow-Origin", Context: "reflected_origin_with_credentials",
			Detail: "cross-origin Origin reflected in ACAO with ACAC=true", SampleID: id,
		})
	}
}

func sameOriginURL(rawURL, origin string) bool {
	u1, err1 := url.Parse(rawURL)
	u2, err2 := url.Parse(origin)
	if err1 != nil || err2 != nil || u1.Host == "" || u2.Host == "" {
		return false
	}
	return strings.EqualFold(u1.Scheme, u2.Scheme) && strings.EqualFold(u1.Host, u2.Host)
}

func detectWeakJWTs(id, method, tmpl string, reqHeaders, respHeaders []HARHeader, emit func(PassiveSignal)) {
	inspectJWT := func(source, param, token string) {
		parts := strings.Split(strings.TrimSpace(token), ".")
		if len(parts) != 3 || len(parts[0]) < 4 || len(parts[1]) < 4 {
			return
		}
		hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil {
			return
		}
		var hdr map[string]any
		if json.Unmarshal(hdrBytes, &hdr) != nil {
			return
		}
		alg, _ := hdr["alg"].(string)
		if alg == "" {
			return
		}
		if strings.EqualFold(strings.TrimSpace(alg), "none") {
			emit(PassiveSignal{
				Kind: "weak_jwt", Severity: "high", Method: method, Template: tmpl,
				Param: param, Context: "alg_none",
				Detail: source + " JWT uses alg=none", SampleID: id,
			})
		}
		for _, urlHeader := range []string{"jku", "x5u"} {
			if v, ok := hdr[urlHeader].(string); ok && strings.TrimSpace(v) != "" {
				emit(PassiveSignal{
					Kind: "weak_jwt", Severity: "high", Method: method, Template: tmpl,
					Param: param, Context: "header_" + urlHeader,
					Detail: source + " JWT header contains " + urlHeader + " parameter", SampleID: id,
				})
			}
		}
		if kid, ok := hdr["kid"].(string); ok && strings.ContainsAny(kid, "/\\'\"`$;|") {
			emit(PassiveSignal{
				Kind: "weak_jwt", Severity: "high", Method: method, Template: tmpl,
				Param: param, Context: "suspicious_kid",
				Detail: source + " JWT header kid contains path or injection metacharacters", SampleID: id,
			})
		}
		if source == "Authorization" {
			payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err != nil {
				return
			}
			var claims map[string]any
			if json.Unmarshal(payBytes, &claims) == nil {
				if _, hasExp := claims["exp"]; !hasExp {
					emit(PassiveSignal{
						Kind: "weak_jwt", Severity: "medium", Method: method, Template: tmpl,
						Param: param, Context: "missing_exp",
						Detail: "Bearer JWT payload has no exp claim (alg=" + alg + ")", SampleID: id,
					})
				}
			}
		}
	}

	for _, h := range reqHeaders {
		if strings.EqualFold(strings.TrimSpace(h.Name), "authorization") {
			val := strings.TrimSpace(h.Value)
			if len(val) > 7 && strings.EqualFold(val[:7], "bearer ") {
				inspectJWT("Authorization", "Authorization", strings.TrimSpace(val[7:]))
			}
		}
	}
	for _, h := range respHeaders {
		if strings.EqualFold(strings.TrimSpace(h.Name), "set-cookie") {
			first, _, _ := strings.Cut(h.Value, ";")
			name, val, ok := strings.Cut(strings.TrimSpace(first), "=")
			if ok && strings.Count(val, ".") == 2 {
				inspectJWT("Set-Cookie", strings.TrimSpace(name), val)
			}
		}
	}
}

func isSessionCookieName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" || strings.Contains(n, "csrf") || strings.Contains(n, "xsrf") {
		return false
	}
	for _, sub := range []string{"session", "sess", "sid", "token", "auth", "jwt", "phpsessid", "jsessionid"} {
		if strings.Contains(n, sub) {
			return true
		}
	}
	return false
}

func detectCookieFlags(id, method, tmpl string, isHTTPS bool, respHeaders []HARHeader, emit func(PassiveSignal)) {
	for _, h := range respHeaders {
		if !strings.EqualFold(strings.TrimSpace(h.Name), "set-cookie") {
			continue
		}
		parts := strings.Split(h.Value, ";")
		if len(parts) == 0 {
			continue
		}
		name, _, ok := strings.Cut(strings.TrimSpace(parts[0]), "=")
		name = strings.TrimSpace(name)
		if !ok || !isSessionCookieName(name) {
			continue
		}
		var hasHTTPOnly, hasSecure, sameSiteNone bool
		for _, attr := range parts[1:] {
			a := strings.ToLower(strings.TrimSpace(attr))
			switch {
			case a == "httponly":
				hasHTTPOnly = true
			case a == "secure":
				hasSecure = true
			case strings.HasPrefix(a, "samesite="):
				if strings.TrimSpace(strings.TrimPrefix(a, "samesite=")) == "none" {
					sameSiteNone = true
				}
			}
		}
		var missing []string
		if !hasHTTPOnly {
			missing = append(missing, "HttpOnly")
		}
		if isHTTPS && !hasSecure {
			missing = append(missing, "Secure")
		}
		if sameSiteNone && !hasSecure {
			missing = append(missing, "Secure(with SameSite=None)")
		}
		if len(missing) > 0 {
			emit(PassiveSignal{
				Kind: "cookie_flags", Severity: "low", Method: method, Template: tmpl,
				Param: name, Context: "missing_flags",
				Detail: "session-like Set-Cookie missing " + strings.Join(missing, ", "), SampleID: id,
			})
		}
	}
}

var sourceMapDirectiveRe = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=([^\s"'<>]+)`)

func detectSourceMaps(id, method, tmpl, rawURL string, status int, mime, respText string, emit func(PassiveSignal)) {
	if status >= 400 || respText == "" {
		return
	}
	if strings.Contains(mime, "javascript") || strings.HasSuffix(strings.ToLower(tmpl), ".js") {
		if m := sourceMapDirectiveRe.FindStringSubmatch(respText); len(m) == 2 {
			target := strings.TrimSpace(m[1])
			if len(target) > 120 {
				target = target[:120]
			}
			emit(PassiveSignal{
				Kind: "sourcemap_exposed", Severity: "medium", Method: method, Template: tmpl,
				Context: "js_directive", Detail: "sourceMappingURL reference: " + target, SampleID: id,
			})
		}
		return
	}
	if strings.HasSuffix(strings.ToLower(tmpl), ".map") || strings.Contains(strings.ToLower(rawURL), ".js.map") {
		if strings.Contains(respText, `"mappings"`) && strings.Contains(respText, `"sources"`) {
			emit(PassiveSignal{
				Kind: "sourcemap_exposed", Severity: "medium", Method: method, Template: tmpl,
				Context: "map_file", Detail: "JavaScript source map served with sources and mappings", SampleID: id,
			})
		}
	}
}

type secretPattern struct {
	name string
	re   *regexp.Regexp
}

var passiveSecretPatterns = []secretPattern{
	{"aws_access_key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"github_token", regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`)},
	{"stripe_live_key", regexp.MustCompile(`\bsk_live_[0-9A-Za-z]{16,}\b`)},
	{"slack_token", regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)},
	{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`)},
	{"private_key_pem", regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`)},
}

func redactSecretMatch(raw string) string {
	if strings.HasPrefix(raw, "-----BEGIN ") {
		return raw
	}
	if len(raw) <= 10 {
		return "****"
	}
	return raw[:4] + "****" + raw[len(raw)-4:]
}

func detectSecretLeaks(id, method, tmpl, respText string, emit func(PassiveSignal)) {
	for _, pat := range passiveSecretPatterns {
		if m := pat.re.FindString(respText); m != "" {
			emit(PassiveSignal{
				Kind: "secret_leak", Severity: "high", Method: method, Template: tmpl,
				Param: pat.name, Context: "response_body",
				Detail: "response contains " + pat.name + " (" + redactSecretMatch(m) + ")", SampleID: id,
			})
		}
	}
}

type errorPattern struct {
	ctx  string
	name string
	re   *regexp.Regexp
}

var passiveErrorPatterns = []errorPattern{
	{"sql_error", "mysql_syntax", regexp.MustCompile(`(?i)you have an error in your sql syntax|warning:\s*mysqli?_`)},
	{"sql_error", "postgres_error", regexp.MustCompile(`(?i)pg_query\(\):|ERROR:\s+syntax error at or near|unterminated quoted string at or near|org\.postgresql\.util\.PSQLException`)},
	{"sql_error", "sqlite_error", regexp.MustCompile(`(?i)SQLite3::|SQLITE_ERROR:|unrecognized token:|near "[^"]{1,40}": syntax error`)},
	{"sql_error", "mssql_oracle_error", regexp.MustCompile(`(?i)Unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL Server|ORA-\d{5}:`)},
	{"template_error", "template_engine", regexp.MustCompile(`(?i)jinja2\.exceptions\.|TemplateSyntaxError:|Twig\\Error\\|freemarker\.core\.|org\.apache\.velocity\.exception\.`)},
	{"stack_trace", "python_traceback", regexp.MustCompile(`Traceback \(most recent call last\):`)},
	{"stack_trace", "java_exception", regexp.MustCompile(`(?m)^\s*at [a-zA-Z0-9_$.]+\([A-Za-z0-9_]+\.java:\d+\)`)},
	{"stack_trace", "php_fatal", regexp.MustCompile(`(?i)(?:Fatal error|Parse error|Uncaught [A-Za-z0-9_\\]+):\s+.{1,120}\sin\s+/\S+\s+on line\s+\d+`)},
	{"stack_trace", "go_panic", regexp.MustCompile(`(?m)^panic: .+\ngoroutine \d+ \[`)},
	{"stack_trace", "node_stack", regexp.MustCompile(`(?m)(?:TypeError|ReferenceError|SyntaxError|Error): .{1,100}\n\s+at .+:\d+:\d+`)},
}

func detectErrorDisclosure(id, method, tmpl string, status int, respText string, emit func(PassiveSignal)) {
	for _, pat := range passiveErrorPatterns {
		if m := pat.re.FindString(respText); m != "" {
			sev := "medium"
			if pat.ctx == "sql_error" || pat.ctx == "template_error" {
				sev = "high"
			}
			emit(PassiveSignal{
				Kind: "error_disclosure", Severity: sev, Method: method, Template: tmpl,
				Param: pat.name, Context: pat.ctx,
				Detail: fmt.Sprintf("HTTP %d %s: %s", status, pat.name, cleanSignalDetail(m)), SampleID: id,
			})
		}
	}
}

type paramPair struct {
	name  string
	value string
}

var skipReflectParamNames = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "secret": true, "token": true,
	"access_token": true, "refresh_token": true, "id_token": true, "jwt": true,
	"api_key": true, "apikey": true, "authorization": true, "cookie": true,
	"csrf": true, "csrf_token": true, "xsrf": true, "_csrf": true,
}

var boringReflectValues = map[string]bool{
	"true": true, "false": true, "null": true, "none": true, "undefined": true,
	"application/json": true, "text/html": true, "text/plain": true,
	"utf-8": true, "en-us": true, "localhost": true, "default": true,
	"submit": true, "search": true, "active": true, "pending": true, "enabled": true,
}

func reflectableValue(name, val string) bool {
	ln := strings.ToLower(strings.TrimSpace(name))
	if ln == "" || skipReflectParamNames[ln] || strings.Contains(ln, "pass") || strings.Contains(ln, "secret") || strings.Contains(ln, "token") {
		return false
	}
	v := strings.TrimSpace(val)
	if len(v) < signalMinReflectedLen || len(v) > signalMaxParamValue {
		return false
	}
	if boringReflectValues[strings.ToLower(v)] {
		return false
	}
	// Ignore pure digits / plain UUID-like hex-only IDs? Keep alphanumeric probes,
	// skip pure numbers to avoid matching status codes/timestamps/counts.
	allDigit := true
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			allDigit = false
			break
		}
	}
	return !allDigit
}

func extractReflectableParams(rawURL, reqCT string, reqBody []byte) []paramPair {
	var out []paramPair
	seen := map[string]bool{}
	add := func(k, v string) {
		if len(out) >= 16 || !reflectableValue(k, v) {
			return
		}
		key := k + "\x00" + v
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, paramPair{name: k, value: strings.TrimSpace(v)})
	}
	if u, err := url.Parse(rawURL); err == nil && u.RawQuery != "" {
		if vals, err := url.ParseQuery(u.RawQuery); err == nil {
			for k, list := range vals {
				for _, v := range list {
					add(k, v)
				}
			}
		}
	}
	if len(reqBody) > 0 {
		switch {
		case strings.Contains(reqCT, "application/x-www-form-urlencoded"):
			if vals, err := url.ParseQuery(string(reqBody)); err == nil {
				for k, list := range vals {
					for _, v := range list {
						add(k, v)
					}
				}
			}
		case strings.Contains(reqCT, "json"):
			var obj map[string]any
			if json.Unmarshal(reqBody, &obj) == nil {
				for k, raw := range obj {
					if s, ok := raw.(string); ok {
						add(k, s)
					}
				}
			}
		}
	}
	return out
}

func classifyBodyReflection(mime, body, val string) (ctx string, unescapedMeta bool) {
	idx := strings.Index(body, val)
	if idx < 0 {
		return "", false
	}
	unescapedMeta = strings.ContainsAny(val, `<>'"`)
	if strings.Contains(mime, "json") {
		return "json_body", unescapedMeta
	}
	if !strings.Contains(mime, "html") && !strings.Contains(mime, "xml") {
		return "", false
	}
	// Check whether reflection sits inside a <script> block.
	before := strings.ToLower(body[:idx])
	lastScriptOpen := strings.LastIndex(before, "<script")
	lastScriptClose := strings.LastIndex(before, "</script")
	if lastScriptOpen > lastScriptClose {
		return "script_block", unescapedMeta
	}
	// Check whether reflection sits inside an HTML tag attribute (<tag ... attr="VAL">).
	lastLT := strings.LastIndexByte(before, '<')
	lastGT := strings.LastIndexByte(before, '>')
	if lastLT > lastGT {
		return "html_attr", unescapedMeta
	}
	return "html_body", unescapedMeta
}

func detectReflectedParams(id, method, tmpl, mime string, params []paramPair, respHeaders []HARHeader, respText string, emit func(PassiveSignal)) {
	for _, p := range params {
		// Check response headers (Location -> open redirect lead; other headers -> CRLF/header injection lead).
		for _, h := range respHeaders {
			hn := strings.ToLower(strings.TrimSpace(h.Name))
			if hn == "set-cookie" || hn == "date" || hn == "etag" || hn == "content-length" {
				continue
			}
			if strings.Contains(h.Value, p.value) {
				ctx := "response_header"
				detail := "request param reflected in response header " + h.Name
				if hn == "location" {
					ctx = "redirect_header"
					detail = "request param reflected in Location redirect header"
				}
				emit(PassiveSignal{
					Kind: "reflected_param", Severity: "medium", Method: method, Template: tmpl,
					Param: p.name, Context: ctx, Detail: detail, SampleID: id,
				})
				break
			}
		}
		if respText == "" {
			continue
		}
		if rctx, unescapedMeta := classifyBodyReflection(mime, respText, p.value); rctx != "" {
			sev := "medium"
			if rctx == "json_body" {
				sev = "low"
			}
			detail := "request param reflected verbatim in " + rctx
			if unescapedMeta {
				detail += " (HTML/quote metacharacters unescaped)"
				if rctx != "json_body" {
					sev = "high"
				}
			}
			emit(PassiveSignal{
				Kind: "reflected_param", Severity: sev, Method: method, Template: tmpl,
				Param: p.name, Context: rctx, Detail: detail, SampleID: id,
			})
		}
	}
}

func (t *Traffic) signalsTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "traffic_signals",
		Description: "Run deterministic passive vulnerability detectors over already-recorded HTTP traffic for a host. " +
			"Surfaces deduplicated high-signal leads (reflected parameters and context, SQL/template/stack-trace error disclosures, " +
			"exposed JS source maps, CORS with credentials misconfigurations, weak JWT headers/claims, missing session cookie flags, " +
			"and redacted secret leaks) with sample exchange IDs for direct inspection via traffic_get. " +
			"Read-only: sends no network requests and never exposes cookie, JWT, or secret values.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host":  map[string]any{"type": "string", "description": "Filter by host (required; bare host, host:port, or full URL)"},
				"limit": map[string]any{"type": "integer", "description": "Maximum number of signals to return (default 30, max 100)"},
			},
			"required": []any{"host"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Host  string `json:"host"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode arguments: " + err.Error()), nil
			}
			rep, err := t.Signals(ctx, args.Host, args.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(rep.Signals) == 0 {
				return actool.Text(fmt.Sprintf("No passive signals detected in recorded traffic for host %s (%d exchange(s) scanned).", rep.Host, rep.Scanned)), nil
			}
			raw, _ := json.Marshal(rep)
			return actool.Text(string(raw)), nil
		},
	})
}
