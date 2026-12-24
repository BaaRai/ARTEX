// Package redact masks credentials in text that ARTEX keeps: activity rows,
// approval and audit rows, and log lines. It is used where a record would
// otherwise carry a tool's raw input or output (the external-driver lane).
//
// The shapes follow chatbridge.SafeText's, with two differences that matter for
// a record an operator reads and approves from:
//
//   - only the secret VALUE is replaced, never the rest of a line, so a
//     command stays readable around it (an approver must see what runs);
//   - JSON stays JSON: a value whose key names a secret is replaced whole,
//     with everything nested under it, and every other string is masked by the
//     text rules, with the keys in their original order.
//
// Masked shapes: private key blocks; values the caller knows to be secret (a
// task's stored passwords); credentials in URLs; Authorization, Cookie and API
// key headers; bearer and basic tokens; curl -u and password options; JWTs;
// well-known API key formats and ARTEX driver tokens; session cookies;
// key=value and "key": "value" pairs whose key names a password, secret,
// token or key; and long random-looking runs (32 or more characters of the
// base64 alphabet holding upper case, lower case and digits, with high
// entropy). Hex digests and UUIDs are not masked: they hold no upper case.
//
// Pattern masking cannot know every shape a credential takes; it narrows what
// a record keeps, it does not make a record safe to publish.
package redact

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Mark replaces a masked value.
const Mark = "[redacted]"

// RecordLimit is the size a record keeps of one tool input or output, in
// bytes: the size intercept's audit trace keeps of a call's output.
const RecordLimit = 64 * 1024

// stringLimit bounds one string inside a recorded JSON input.
const stringLimit = 16 * 1024

// minKnown is the shortest known secret that is masked wherever it appears. A
// shorter one ("admin", a PIN) is masked where it stands as a word of its own:
// inside a longer word it would mask ordinary text.
const minKnown = 6

const secretKey = `[a-z0-9_.-]*(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|credential|sessid|session[_-]?id|auth)[a-z0-9_.-]*`

// value is one value after a key or option: quoted, or a bare run that stops
// at a quote, a backslash (JSON text), a separator or white space.
const value = `("[^"\n]*"|'[^'\n]*'|[^\s"'\\,;&]+)`

var (
	privateKeyRe  = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	urlUserinfoRe = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^\s/?#@"'\\]+@`)
	authHeaderRe  = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization\s*:\s*(?:(?:bearer|basic|digest|token|negotiate|ntlm|aws4-hmac-sha256)\s+)?)[^\s"'\\]+`)
	keyHeaderRe   = regexp.MustCompile(`(?i)\b((?:x-api-key|api-key|x-auth-token|x-access-token|private-token|x-csrf-token|x-xsrf-token)\s*:\s*)[^\s"'\\]+`)
	cookieRe      = regexp.MustCompile(`(?i)\b((?:set-)?cookie\s*:\s*)([^\r\n"'\\]*)`)
	cookieValRe   = regexp.MustCompile(`=[^;,\s]*`)
	bearerRe      = regexp.MustCompile(`(?i)\b(bearer|basic)(\s+)[A-Za-z0-9._~+/=-]{8,}`)
	curlUserRe    = regexp.MustCompile(`(?i)((?:^|\s)(?:-u|--user|--proxy-user)(?:\s+|=))` + value)
	passOptRe     = regexp.MustCompile(`(?i)((?:^|\s)--?[a-z0-9-]*(?:password|passwd|pass|token|secret|api-?key)(?:\s+|=))` + value)
	sshpassRe     = regexp.MustCompile(`(?i)(\bsshpass\s+-p\s*)` + value)
	jwtRe         = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`)
	apiKeyRe      = regexp.MustCompile(`\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|(?:sk|pk|rk)[-_](?:live_|test_)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|npm_[A-Za-z0-9]{30,}|hf_[A-Za-z0-9]{30,}|artexdrv_[0-9a-f]{64})`)
	sessionIDRe   = regexp.MustCompile(`(?i)\b((?:[a-z0-9_-]+\.)?sid|[a-z0-9_]*sess[a-z0-9_]*)(\s*=\s*)[^\s"'\\,;&]+`)
	secretKVRe    = regexp.MustCompile(`(?i)\b(` + secretKey + `)(["']?\s*[:=]\s*)` + value)
	secretNameRe  = regexp.MustCompile(`(?i)^` + secretKey + `$`)
	randomRunRe   = regexp.MustCompile(`[A-Za-z0-9+/_=-]{32,}`)
)

// Masker masks text and JSON for a record. The zero value masks the shapes
// only; New adds values known to be secret.
type Masker struct {
	known []string
	// short are known values of fewer than 6 characters, and those Mark
	// contains. A record masks them as whole words; Log refuses a text that
	// holds one at all.
	short []string
}

// New returns a Masker that also replaces each known value (a task's stored
// passwords) wherever it appears, and a value shorter than 6 characters where it
// stands as a word of its own.
func New(known ...string) *Masker {
	m := &Masker{}
	for _, k := range known {
		switch k = strings.TrimSpace(k); {
		case k == "":
		case utf8.RuneCountInString(k) >= minKnown && !strings.Contains(Mark, k):
			m.known = append(m.known, k)
		default:
			m.short = append(m.short, k)
		}
	}
	// Longest first, so a value that contains another is replaced whole.
	for i := 1; i < len(m.known); i++ {
		for j := i; j > 0 && len(m.known[j]) > len(m.known[j-1]); j-- {
			m.known[j], m.known[j-1] = m.known[j-1], m.known[j]
		}
	}
	return m
}

// Text masks free text with the default Masker.
func Text(s string) string { return (*Masker)(nil).Text(s) }

// Text masks the credential shapes and the known values in s.
func (m *Masker) Text(s string) string {
	out := m.shapes(s)
	if m != nil {
		// After the shapes: a short value can be a word they key on ("token").
		for _, k := range m.short {
			out = maskWord(out, k)
		}
	}
	return out
}

// maskWord replaces k in s where it is not part of a longer word. Text that
// already is Mark stays.
func maskWord(s, k string) string {
	if !strings.Contains(s, k) {
		return s
	}
	first, _ := utf8.DecodeRuneInString(k)
	last, _ := utf8.DecodeLastRuneInString(k)
	var b strings.Builder
	for i := 0; i < len(s); {
		if strings.HasPrefix(s[i:], Mark) {
			b.WriteString(Mark)
			i += len(Mark)
			continue
		}
		if strings.HasPrefix(s[i:], k) {
			before, _ := utf8.DecodeLastRuneInString(s[:i])
			after, _ := utf8.DecodeRuneInString(s[i+len(k):])
			if (i == 0 || !wordRune(first) || !wordRune(before)) && (i+len(k) == len(s) || !wordRune(last) || !wordRune(after)) {
				b.WriteString(Mark)
				i += len(k)
				continue
			}
		}
		_, n := utf8.DecodeRuneInString(s[i:])
		b.WriteString(s[i : i+n])
		i += n
	}
	return b.String()
}

func wordRune(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

// shapes masks the credential shapes and the known values long enough to be
// masked anywhere.
func (m *Masker) shapes(s string) string {
	if s == "" {
		return s
	}
	out := privateKeyRe.ReplaceAllString(s, Mark)
	if m != nil {
		for _, k := range m.known {
			out = strings.ReplaceAll(out, k, Mark)
		}
	}
	out = urlUserinfoRe.ReplaceAllString(out, "${1}"+Mark+"@")
	out = authHeaderRe.ReplaceAllString(out, "${1}"+Mark)
	out = keyHeaderRe.ReplaceAllString(out, "${1}"+Mark)
	out = cookieRe.ReplaceAllStringFunc(out, func(h string) string {
		sm := cookieRe.FindStringSubmatch(h)
		return sm[1] + cookieValRe.ReplaceAllString(sm[2], "="+Mark)
	})
	out = bearerRe.ReplaceAllString(out, "${1}${2}"+Mark)
	out = replaceValue(curlUserRe, out)
	out = replaceValue(passOptRe, out)
	out = replaceValue(sshpassRe, out)
	out = jwtRe.ReplaceAllString(out, Mark)
	out = apiKeyRe.ReplaceAllString(out, Mark)
	out = sessionIDRe.ReplaceAllString(out, "${1}${2}"+Mark)
	out = secretKVRe.ReplaceAllStringFunc(out, func(kv string) string {
		sm := secretKVRe.FindStringSubmatch(kv)
		return sm[1] + sm[2] + maskValue(sm[3])
	})
	out = randomRunRe.ReplaceAllStringFunc(out, func(run string) string {
		if looksRandom(run) {
			return Mark
		}
		return run
	})
	return out
}

// Log masks the text of an internal error for the server log: the credential
// shapes and m's known values. It reports false when the text must not be
// logged at all: m is nil (the caller has no known values to mask with), or
// the masked text still holds a short known value, alone or inside a longer
// word. The caller then logs a category of the error,
// never its text.
func (m *Masker) Log(s string) (string, bool) {
	if m == nil {
		return "", false
	}
	out := m.shapes(s)
	for _, k := range m.short {
		if strings.Contains(out, k) {
			return "", false
		}
	}
	return out, true
}

// replaceValue masks the last group of re (a value), keeping the prefix.
func replaceValue(re *regexp.Regexp, s string) string {
	return re.ReplaceAllStringFunc(s, func(m string) string {
		sm := re.FindStringSubmatch(m)
		return sm[1] + maskValue(sm[len(sm)-1])
	})
}

// maskValue replaces a value, keeping its quotes, so masked JSON or shell text
// keeps its shape. An empty value stays empty.
func maskValue(v string) string {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		if len(v) == 2 {
			return v
		}
		return v[:1] + Mark + v[len(v)-1:]
	}
	if v == "" {
		return v
	}
	return Mark
}

// looksRandom reports whether a run of the base64 alphabet looks like a key
// rather than a word, a path or a digest: upper case, lower case and digits,
// and at least 4 bits of entropy per character.
func looksRandom(run string) bool {
	var upper, lower, digit bool
	counts := map[rune]int{}
	for _, r := range run {
		switch {
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= '0' && r <= '9':
			digit = true
		}
		counts[r]++
	}
	if !upper || !lower || !digit {
		return false
	}
	n := float64(len(run))
	var h float64
	for _, c := range counts {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h >= 4.0
}

// JSON masks a JSON document with the default Masker.
func JSON(raw []byte) []byte { return (*Masker)(nil).JSON(raw) }

// JSON masks a JSON document for a record: a string or number whose key names a
// secret is replaced whole, and so is every string and number nested under
// such a key, in objects and arrays at any depth ("token": {"value": ...},
// "passwords": [...]); booleans and nulls are kept. Every other string is
// masked as text and cut to 16 KiB, and so is every key; a masked key gets a
// number when the document already has one. A number that is a known value is
// replaced. Keys keep their order.
// Input that is not valid JSON is masked as text and returned as a JSON
// string. A result larger than RecordLimit is replaced by a JSON object that
// says so and holds the start of the masked text.
func (m *Masker) JSON(raw []byte) []byte {
	out, err := m.walk(raw)
	if err != nil {
		return cappedString(m.Text(string(raw)), RecordLimit)
	}
	if len(out) > RecordLimit {
		note := "the input is " + strconv.Itoa(len(out)) + " bytes after masking; the record keeps its start as text"
		n, _ := marshalString(note)
		head := `{"artex_record_cut":` + string(n) + `,"start":`
		t := cappedString(string(out), RecordLimit-len(head)-1)
		return []byte(head + string(t) + `}`)
	}
	return out
}

// cappedString encodes s as a JSON string of at most room bytes, cutting s
// (Cap) as far as its escapes require.
func cappedString(s string, room int) []byte {
	limit := room - 2
	for {
		b, _ := marshalString(Cap(s, limit))
		if len(b) <= room || limit <= 0 {
			return b
		}
		limit -= len(b) - room
	}
}

// Output masks a tool's output for a record: as JSON when it is a JSON object
// or array (list_task_credentials answers one), else as text; cut to
// RecordLimit either way.
func (m *Masker) Output(s string) string {
	t := strings.TrimSpace(s)
	if (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) && json.Valid([]byte(t)) {
		return string(m.JSON([]byte(t)))
	}
	return Cap(m.Text(s), RecordLimit)
}

// Cap cuts s to at most limit bytes on a rune boundary and says how much was
// cut.
func Cap(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	note := "\n[cut for the record: " + strconv.Itoa(len(s)) + " bytes in all]"
	end := limit - len(note)
	if end < 0 {
		end = 0
	}
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end] + note
}

// walk re-encodes one JSON document token by token, masking as it goes.
func (m *Masker) walk(raw []byte) ([]byte, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var b bytes.Buffer
	// frame is one open object or array: whether the next string is a key,
	// whether a value was written (a comma is due), and whether it stands
	// under a secret-named key (everything in it is replaced).
	type frame struct {
		object, wantKey, wrote, secret bool
	}
	var stack []frame
	secretNext := false
	maskedKeys := 0
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		var top *frame
		if len(stack) > 0 {
			top = &stack[len(stack)-1]
		}
		if delim, ok := tok.(json.Delim); ok && (delim == '}' || delim == ']') {
			b.WriteByte(byte(delim))
			stack = stack[:len(stack)-1]
			if len(stack) > 0 {
				stack[len(stack)-1].wrote = true
				if stack[len(stack)-1].object {
					stack[len(stack)-1].wantKey = true
				}
			}
			continue
		}
		// A key.
		if top != nil && top.object && top.wantKey {
			k := tok.(string)
			if top.wrote {
				b.WriteByte(',')
			}
			shown := Cap(m.Text(k), stringLimit)
			if shown != k {
				if maskedKeys++; maskedKeys > 1 {
					shown += "#" + strconv.Itoa(maskedKeys)
				}
			}
			kb, err := marshalString(shown)
			if err != nil {
				return nil, err
			}
			b.Write(kb)
			b.WriteByte(':')
			top.wantKey = false
			secretNext = secretNameRe.MatchString(k)
			continue
		}
		// A value: in an array a comma may be due. A value is secret when its
		// own key names a secret, or when it is nested under such a key.
		secret := secretNext || (top != nil && top.secret)
		secretNext = false
		if top != nil && !top.object && top.wrote {
			b.WriteByte(',')
		}
		if delim, ok := tok.(json.Delim); ok {
			b.WriteByte(byte(delim))
			stack = append(stack, frame{object: delim == '{', wantKey: delim == '{', secret: secret})
			continue
		}
		switch v := tok.(type) {
		case string:
			s := v
			switch {
			case secret && v != "":
				s = Mark
			case !secret:
				s = Cap(m.Text(v), stringLimit)
			}
			sb, err := marshalString(s)
			if err != nil {
				return nil, err
			}
			b.Write(sb)
		case json.Number:
			if secret || m.Text(v.String()) != v.String() {
				b.WriteString(`"` + Mark + `"`)
			} else {
				b.WriteString(v.String())
			}
		case bool:
			b.WriteString(strconv.FormatBool(v))
		case nil:
			b.WriteString("null")
		}
		if top != nil {
			top.wrote = true
			if top.object {
				top.wantKey = true
			}
		}
	}
	return b.Bytes(), nil
}

// marshalString encodes s as a JSON string without HTML escaping, so a
// recorded command reads as it was sent.
func marshalString(s string) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(s); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}
