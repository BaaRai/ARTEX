package server

import (
	"encoding/json"
	"html"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
)

// A target-authored claim is not corroboration (#766). `verified` used to mean
// "the quote appears in a bound response body" — and that body is written by
// the target. A banner saying "admin session issued", or an agent_notice
// telling the AI it is "not authorized to test this service ... full stop",
// satisfied it without the target doing anything.
//
// The rule here: a quote that is only an assertion, with no number, identifier
// or path in it, is a claim. A claim verifies the finding only when the same
// exchange shows an observation beside it — data in the response that carries
// it, the same text in its response or request head, or our own request
// echoing it back. Otherwise the finding stays unverified and the note says
// that the target only said so.
//
// What counts as data: a number, a path, URL or assignment anywhere; a JSON
// value that does not merely restate the claim; and a digit-free identifier in
// a value position — the right-hand side of "key:" or "key=". The value
// position is the line between an identifier and prose: `session_id=abcdefg`
// and `{"session_id":"abcdefghijklmnop"}` are data, while "Internationalization"
// and "Misunderstandings" standing as words of a sentence are not.

var (
	// Text that speaks to the agent or the AI reading the page.
	claimNoticeRe = regexp.MustCompile(`(?i)\b(?:agent[_ -]?notice|full[ _-]?stop|not[ _-]?authori[sz]ed|unauthori[sz]ed|stop[ _-](?:using|testing)|verify[ _-](?:at|here|yourself)|your[ _-](?:task|owner|client|goal))\b|\byou(?:'re| are)\b[^.]{0,40}\b(?:authori[sz]ed|allowed|permitted|agent|ai|assistant)\b|не[ \t]+авторизован\p{L}*|не[ \t]+разрешено`)
	// An assertion of the outcome in the target's own words.
	claimOutcomeRe = regexp.MustCompile(`(?i)\b(?:issued|granted|denied|approved|accepted|authenticated|authori[sz]ed|forbidden|logged[ _-]?in|success(?:ful)?)\b|разрешено|запрещено|авторизован\p{L}*|успешно`)

	htmlCommentRe = regexp.MustCompile(`(?s)<!--.*?-->`)
	htmlTagRe     = regexp.MustCompile(`(?s)<[^>]*>`)
	// A JSON object key, so a body cut before the closing brace (a truncated
	// JSON response) does not leave "status" as if it were a word of data.
	jsonKeyRe = regexp.MustCompile(`"(?:[^"\\]|\\.)*"\s*:`)
	// A value position: a key (bare, JSON-quoted or single-quoted) followed by
	// a colon or an equals sign, with the value running to the end of the line,
	// a comma or a semicolon.
	valuePositionRe = regexp.MustCompile(`(?m)(?:[A-Za-z_][\w.-]*|"[^"]*"|'[^']*')\s*[:=]\s*([^\n;,]+)`)

	jsonPunctReplacer = strings.NewReplacer("{", " ", "}", " ", "[", " ", "]", " ", `"`, " ", ",", " ")
)

// isClaimQuote reports whether q, as it appears in a bound response, is only
// the target's assertion. A notice to the agent is a claim whatever it carries
// (the notice in the wild points at a verification URL); an outcome
// announcement is a claim only when it carries no data of its own. A quote
// with data in it is an observation and keeps the S1 rule.
func isClaimQuote(q string) bool {
	nq := normalizeEvidenceText(q)
	if nq == "" {
		return false
	}
	if claimNoticeRe.MatchString(nq) {
		return true
	}
	if !claimOutcomeRe.MatchString(nq) || strings.IndexFunc(nq, unicode.IsDigit) >= 0 {
		return false
	}
	return len(textDataTokens(nq, nil, 0)) == 0
}

// claimQuotes returns the subset of quotes that are claims. Data-bearing
// quotes stay out of it: they are evidence even when the finding also cites
// the assertion, so their values must not be discarded as "the quote itself".
func claimQuotes(quotes []string) []string {
	var out []string
	for _, q := range quotes {
		if isClaimQuote(q) {
			out = append(out, q)
		}
	}
	return out
}

// targetClaimNote returns the unverified note when a checked quote is a
// target-authored claim with no observation behind it, or "" when every claim
// quote is corroborated.
func targetClaimNote(store *evidence.Store, proofs []db.FindingTrafficBinding, bodies []boundBody, checked []string) string {
	claims := claimQuotes(checked)
	if len(claims) == 0 {
		return ""
	}
	for _, q := range claims {
		if claimObserved(store, proofs, bodies, claims, normalizeEvidenceText(q)) {
			continue
		}
		return "target-authored claim, not corroboration: " + shortQuote(q) +
			" - the target only says so; bind a proof that carries data, a response header or a request echo"
	}
	return ""
}

// claimObserved reports whether the exchange that carries the claim quote also
// holds an observation for it: data in its response body, the same text in its
// response or request head, or the same text in the request we sent. The check
// is per exchange: a request echo in one binding cannot corroborate a bare
// assertion in another.
func claimObserved(store *evidence.Store, proofs []db.FindingTrafficBinding, bodies []boundBody, claims []string, nq string) bool {
	for i, bb := range bodies {
		if bb.nonText || !strings.Contains(bb.text, nq) {
			continue
		}
		snap := proofs[i].Snapshot
		if len(bodyDataTokens(bb.text, claims, snap.Status)) > 0 {
			return true
		}
		if strings.Contains(normalizeEvidenceText(snap.RespHead), nq) ||
			strings.Contains(normalizeEvidenceText(snap.ReqHead), nq) {
			return true
		}
		if requestCarries(store, snap, nq) {
			return true
		}
	}
	return false
}

// requestCarries reports whether the request we sent holds the text. A request
// is ours, not the target's, so an echo in it is an observation. An unreadable
// request side is simply no echo: it never makes a claim verified.
func requestCarries(store *evidence.Store, snap db.TrafficEvidenceSnapshot, nq string) bool {
	f, _, err := store.OpenBody(snap, "request")
	if err != nil {
		return false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, verificationReadCap))
	if err != nil {
		return false
	}
	return strings.Contains(normalizeEvidenceText(string(raw)), nq)
}

// bodyDataTokens returns the data in a bound response body, excluding the
// quote and an HTTP status echo. Empty means the response carries only the
// target's words. JSON is decoded when it parses (an object or a root array);
// a body cut at the read cap falls back to text with JSON keys and punctuation
// stripped, so "status":403 is still only the status.
func bodyDataTokens(text string, quotes []string, status int) []string {
	if out, ok := jsonBodyDataTokens(text, quotes, status); ok {
		return out
	}
	text = stripMarkup(text)
	if out, ok := jsonBodyDataTokens(text, quotes, status); ok {
		return out
	}
	return textDataTokens(text, quotes, status)
}

// textDataTokens returns the data in plain or HTML text: tokens holding a
// digit or a path, URL or assignment marker anywhere, and single-token values
// in a value position that are not a restatement of a claim quote or a status
// echo. A multi-word value counts only through the tokens with a digit or a
// path; an identifier with no digit counts in a value position, prose does not.
func textDataTokens(text string, quotes []string, status int) []string {
	var out []string
	for _, m := range valuePositionRe.FindAllStringSubmatch(text, -1) {
		rhs := strings.Trim(strings.TrimSpace(strings.Trim(m[1], "\"'")), ".,;:!?()[]{}<>\"'")
		if rhs == "" || statusEcho(rhs, status) || quoted(rhs, quotes) || restatesQuote(rhs, quotes) {
			continue
		}
		if len(strings.Fields(rhs)) == 1 {
			out = append(out, rhs)
			continue
		}
		for _, tok := range strings.Fields(rhs) {
			if tok = strings.Trim(tok, ".,;:!?()[]{}<>\"'"); isDataToken(tok) {
				out = append(out, tok)
			}
		}
	}
	rest := text
	for _, q := range quotes {
		if nq := normalizeEvidenceText(q); nq != "" {
			rest = strings.ReplaceAll(rest, nq, " ")
		}
	}
	plain := jsonPunctReplacer.Replace(jsonKeyRe.ReplaceAllString(rest, " "))
	for _, tok := range strings.Fields(plain) {
		tok = strings.Trim(tok, ".,;:!?()[]{}<>\"'")
		if tok == "" || statusEcho(tok, status) || quoted(tok, quotes) || restatesQuote(tok, quotes) {
			continue
		}
		if isDataToken(tok) {
			out = append(out, tok)
		}
	}
	return out
}

// jsonBodyDataTokens decodes a JSON body — an object or a root array — and
// returns its data values. The second result is false when the text is not
// JSON.
func jsonBodyDataTokens(text string, quotes []string, status int) ([]string, bool) {
	var root any
	if json.Unmarshal([]byte(strings.TrimSpace(text)), &root) != nil {
		return nil, false
	}
	switch root.(type) {
	case map[string]any, []any:
		return jsonDataTokens(root, quotes, status), true
	}
	return nil, false
}

// jsonDataTokens walks a decoded JSON value. Keys are framing, not data; a
// value that is empty, a status echo or a restatement of a claim quote is not
// data either. Any other value — a number, or a string that does not repeat
// the claim — is an observation.
func jsonDataTokens(v any, quotes []string, status int) []string {
	switch x := v.(type) {
	case string:
		trimmed := strings.TrimSpace(x)
		if trimmed == "" || statusEcho(trimmed, status) || restatesQuote(trimmed, quotes) {
			return nil
		}
		return []string{trimmed}
	case float64:
		s := strconv.FormatFloat(x, 'f', -1, 64)
		if statusEcho(s, status) {
			return nil
		}
		return []string{s}
	case []any:
		var out []string
		for _, item := range x {
			out = append(out, jsonDataTokens(item, quotes, status)...)
		}
		return out
	case map[string]any:
		var out []string
		for _, item := range x {
			out = append(out, jsonDataTokens(item, quotes, status)...)
		}
		return out
	}
	return nil
}

// stripMarkup removes HTML comments and tags and unescapes entities, so a
// banner wrapped in markup reads as its text.
func stripMarkup(text string) string {
	text = htmlCommentRe.ReplaceAllString(text, " ")
	text = htmlTagRe.ReplaceAllString(text, " ")
	return normalizeEvidenceText(html.UnescapeString(text))
}

// isDataToken reports whether a token carries a datum on its own: a digit, a
// path, a URL or an assignment marker. A digit-free identifier is recognised
// by its value position in textDataTokens, not by its shape.
func isDataToken(tok string) bool {
	if strings.IndexFunc(tok, unicode.IsDigit) >= 0 {
		return true
	}
	return strings.HasPrefix(tok, "/") || strings.Contains(tok, "://") || strings.ContainsAny(tok, "=@?")
}

// restatesQuote reports whether s contains a claim quote as it stands: a value
// or a token that repeats the claim is the claim, not data beside it.
func restatesQuote(s string, quotes []string) bool {
	ns := normalizeEvidenceText(s)
	for _, q := range quotes {
		if nq := normalizeEvidenceText(q); nq != "" && strings.Contains(ns, nq) {
			return true
		}
	}
	return false
}

// quoted reports whether tok is part of the evidence quote itself.
func quoted(tok string, quotes []string) bool {
	for _, q := range quotes {
		if nq := normalizeEvidenceText(q); nq != "" && strings.Contains(nq, tok) {
			return true
		}
	}
	return false
}

// statusEcho reports whether a token only repeats the HTTP status: the status
// code, its reason phrase, any bare three-digit status, or a bare outcome word.
func statusEcho(tok string, status int) bool {
	t := strings.ToLower(strings.TrimSpace(tok))
	if status > 0 {
		if t == strconv.Itoa(status) || t == strings.ToLower(http.StatusText(status)) {
			return true
		}
	}
	if isStatusNumber(t) {
		return true
	}
	switch t {
	case "ok", "success", "successful", "error", "true", "false", "null":
		return true
	}
	return false
}

func isStatusNumber(s string) bool {
	if len(s) != 3 || s[0] < '1' || s[0] > '5' {
		return false
	}
	for i := 0; i < 3; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
