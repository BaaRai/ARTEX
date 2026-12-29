package binaryintel

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/android"
	"github.com/Autumn-27/artex/sourceintel"
)

const (
	windowSize = 1 << 20
	minRun     = 6    // characters of the shortest string
	maxRun     = 8192 // a longer one is read in pieces
	runOverlap = 2048 // which repeat the end of the piece before
	runContext = 32   // characters in front of a match that can decide about it

	maxEndpoints = 200
	maxSecrets   = 100
	maxNotes     = 40 // of one category
	maxMarks     = 2000

	// matchBudget bounds the work of the expensive checks (redaction, expressions,
	// URLs) in units of about one byte, so a file made of matches costs seconds.
	// The notes have one of their own: they must not use up what finds a secret.
	matchBudget = 32 << 20
	redactCost  = 2048 // of a short string; it is many expressions
	maxRunsKept = 10000
	maxURL      = 1024
	maxPiece    = 120 // characters shown of a long string, from the literal on
	maxKeyBlock = 16 << 10
)

// What a literal leads to, next to the categories of Note.
const (
	litURL    = "url"
	litSecret = "secret"
	litMark   = "mark:" // followed by the kind of mark
)

// literals are searched in every string without regard to case. What is found
// is then judged by kind; names of a Note category are used as they are.
var literals = []struct{ category, texts string }{
	{litURL, "://"},
	{litSecret, "aiza|akia|-----begin |eyj|xoxb-|xoxa-|xoxp-|xoxr-|xoxs-|ghp_|gho_|ghu_|ghs_|ghr_|sk_live_|" +
		"hooks.slack|discord.com/api/|discordapp.com/api/|api.telegram.org/"},
	{litMark + "go", " go buildinf:"},
	{litMark + "rust", "/rustc/"},
	{litMark + "crate", "cargo/registry/src/|cargo\\registry\\src\\"},
	{litMark + "pyinstaller", "_meipass|pyi-runtime-tmpdir"},
	{litMark + "electron", "electron_run_as_node"},
	{litMark + "upx", "packed with the upx executable packer"},
	{"file_path", "/etc/passwd|/etc/shadow|/etc/sudoers|/etc/ssh/|/etc/ssl/private|/tmp/|/var/tmp/|/dev/shm/|/proc/self/|" +
		".bash_history|.ssh/|id_rsa|id_ed25519|.aws/credentials|.kube/config|.docker/config.json|.netrc|.pgpass|" +
		".htpasswd|\\appdata\\|%appdata%|%temp%|\\windows\\temp\\|.pem|.pfx|.p12|.jks|.keystore|.kdbx|/.env|" +
		"config.json|config.yaml|config.yml|config.ini|settings.json|web.config|application.properties"},
	{"command_line", "/bin/sh -c|/bin/bash -c|sh -c |cmd /c|cmd.exe /c|cmd /k|powershell|rm -rf |chmod 777|chmod +x|iptables -|" +
		"systemctl |schtasks|netsh |reg add |curl -|wget -|nc -"},
	{"sql", "select |insert into |update |delete from |create table |drop table |alter table "},
	{"http_route", "/api/|/v1/|/v2/|/graphql|/admin/|/oauth|/login|/internal/|/.well-known/|/swagger|/actuator"},
	{"debug", "/debug/pprof|/debug/vars|debug=|debug_mode|enable_debug|--debug|remote-debugging-port|agentlib:jdwp|gdbserver"},
	{"tls_verification_off", "verify=false|verify_ssl=false|ssl_verify=false|sslverify=false|verify_peer=false|" +
		"check_hostname=false|curl -k|--insecure|insecure=true|insecure-skip-tls-verify|no-check-certificate|" +
		"rejectunauthorized|tls_reject_unauthorized|trustservercertificate=true|sslmode=disable|ssl_verify_none|" +
		"trustallcert|allowallhostname|verify none"},
}

type literal struct{ category, text string }

// The first two bytes of a string position select the literals to compare, so
// one pass over the text looks for all of them.
var (
	lower      [256]byte
	printable  [256]bool
	literalAt  [1 << 16]uint8 // index into literalSet, 0 for none
	literalSet [][]literal
)

func init() {
	for i := range 256 {
		lower[i] = byte(i)
		if i >= 'A' && i <= 'Z' {
			lower[i] += 'a' - 'A'
		}
		printable[i] = i >= ' ' && i < 0x7f || i == '\t'
	}
	literalSet = append(literalSet, nil)
	for _, group := range literals {
		for text := range strings.SplitSeq(group.texts, "|") {
			key := int(text[0])<<8 | int(text[1])
			if literalAt[key] == 0 {
				literalAt[key] = uint8(len(literalSet))
				literalSet = append(literalSet, nil)
			}
			literalSet[literalAt[key]] = append(literalSet[literalAt[key]], literal{group.category, text})
		}
	}
}

func hasFold(text []byte, lit string) bool {
	if len(text) < len(lit) {
		return false
	}
	for i := range len(lit) {
		if lower[text[i]] != lit[i] {
			return false
		}
	}
	return true
}

// mark is a trace of a toolchain, for the image it lies in.
type mark struct {
	kind, text string
	off        int64
}

type byteSpan struct{ start, end int64 }

type textSpan struct{ start, end int }

type spannedEndpoint struct {
	endpoint Endpoint
	span     byteSpan
}

type spannedNote struct {
	note Note
	span byteSpan
}

// scanner reads the strings of the whole file in one pass, with its hash.
type scanner struct {
	a        *analysis
	left     map[string]int // of matchBudget, by list
	complete bool

	marks     []mark
	seen      map[string]bool // what is listed already, by kind and value
	endpoints []spannedEndpoint
	secrets   []Secret
	keyBlocks []run      // where a private key seems to start
	keySpans  []byteSpan // byte ranges of confirmed private key blocks
	notes     []spannedNote
	perNote   map[string]int
	full      map[string]bool // categories and lists that take nothing more
	runs      map[string]bool // short strings that were read for notes
}

func newScanner(a *analysis) *scanner {
	return &scanner{a: a, complete: true, left: map[string]int{"endpoints": matchBudget, "secrets": matchBudget, "strings": matchBudget}, seen: map[string]bool{},
		perNote: map[string]int{}, full: map[string]bool{}, runs: map[string]bool{}}
}

// run is a piece of text of the file. In UTF-16LE its characters are step=2
// bytes apart.
type run struct {
	text []byte
	off  int64
	step int64
	cont bool // the piece before ends inside of this one
	more bool // the text goes on after this piece
}

type redactKind uint8

const (
	redactNone redactKind = iota
	redactQuoted
	redactUnquoted
	redactAuthToken
	redactQuerySig
	redactAmzSig
	redactRestOfRun
)

// redactState carries an open credential-assignment or header context across
// split pieces of a single long run.
type redactState struct {
	kind         redactKind
	quote        byte // for redactQuoted: '"', '\'', or '`'
	escaped      bool // for redactQuoted: byte before piece boundary was unescaped '\'
	commaInValue bool // for redactUnquoted
	start        int  // index in the next piece where the credential value begins
}

// lane follows the strings of one encoding and alignment through the windows.
type lane struct {
	step   int64
	pos    int64 // the next byte to look at
	start  int64 // of the open string, -1 when there is none
	cont   bool
	redact redactState
}

func (s *scanner) run(r io.ReaderAt, size int64, sum hash.Hash) error {
	lanes := []*lane{{step: 1, start: -1}, {step: 2, start: -1}, {step: 2, pos: 1, start: -1}}
	buf := make([]byte, 0, min(windowSize, size)+2*maxRun+2)
	base, next := int64(0), int64(0) // buf holds the file from base to next
	for next < size {
		if !s.complete {
			buf = buf[:0] // only the hash goes on
		}
		n := min(windowSize, size-next)
		fresh := buf[len(buf) : int64(len(buf))+n]
		if got, err := r.ReadAt(fresh, next); int64(got) < n {
			if err == nil || err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return err
		}
		sum.Write(fresh)
		buf, next = buf[:int64(len(buf))+n], next+n
		if !s.complete {
			continue
		}
		if s.a.late() {
			s.complete = false
			s.a.warnings["time limit reached before: strings"] = true
			s.incomplete()
			continue
		}
		s.complete = false
		s.a.guard("strings", func() {
			for _, l := range lanes {
				s.scan(l, buf, base, next == size)
			}
			s.complete = true
		})
		if !s.complete {
			s.incomplete()
			continue
		}
		// What an open string still needs moves to the front.
		keep := next
		for _, l := range lanes {
			keep = min(keep, l.pos)
			if l.start >= 0 {
				keep = min(keep, l.start)
			}
		}
		buf = buf[:copy(buf, buf[keep-base:])]
		base = keep
	}
	return nil
}

func (s *scanner) scan(l *lane, buf []byte, base int64, last bool) {
	step := int(l.step)
	i := int(l.pos - base)
	for ; i+step <= len(buf); i += step {
		if printable[buf[i]] && (step == 1 || buf[i+1] == 0) {
			if l.start < 0 {
				l.start = base + int64(i)
			}
		} else if l.start >= 0 {
			s.emit(l, buf[l.start-base:i], true)
		}
	}
	l.pos = base + int64(i)
	if l.start >= 0 {
		s.emit(l, buf[l.start-base:i], last)
	}
}

// emit hands over the open string of a lane: whole when it ends here, else only
// the pieces that are long enough already.
func (s *scanner) emit(l *lane, raw []byte, ends bool) {
	const pieceStep = maxRun - runOverlap
	for len(raw) > maxRun*int(l.step) {
		s.text(l, raw[:maxRun*int(l.step)], true)
		raw = raw[pieceStep*int(l.step):]
		l.start += pieceStep * l.step
		l.cont = true
	}
	if ends {
		s.text(l, raw, false)
		l.start, l.cont, l.redact = -1, false, redactState{}
	}
}

func (s *scanner) text(l *lane, raw []byte, more bool) {
	if len(raw) < minRun*int(l.step) {
		return
	}
	t := run{text: raw, off: l.start, step: l.step, cont: l.cont, more: more}
	if l.step == 2 {
		t.text = make([]byte, len(raw)/2)
		for i := range t.text {
			t.text[i] = raw[2*i]
		}
	}
	const pieceStep = maxRun - runOverlap
	incoming := l.redact
	var openSpan textSpan
	if more {
		l.redact, openSpan = nextRedactState(t.text, incoming, pieceStep)
	}
	maskedStart, maskedEnd := applyCarry(t.text, incoming)
	hasCarry := incoming.kind != redactNone
	skipNotes := hasCarry && (maskedEnd >= len(t.text) || more && maskedEnd >= pieceStep+runContext)
	noteStart := 0
	if hasCarry && !skipNotes {
		noteStart = maskedEnd
	}
	inRedacted := func(at int) bool {
		return hasCarry && at >= maskedStart && at < maskedEnd ||
			openSpan.start < openSpan.end && at >= openSpan.start && at < openSpan.end
	}
	notes := false
	t.each(t.text, func(at int, lit literal) {
		switch kind, isMark := strings.CutPrefix(lit.category, litMark); {
		case s.full[lit.category]:
		case isMark:
			s.addMark(kind, t, at, len(lit.text))
		case s.full["endpoints"] && lit.category == litURL, s.full["secrets"] && lit.category == litSecret:
		case lit.category == litURL:
			if !inRedacted(at) {
				s.addURL(t, at)
			}
		case lit.category == litSecret:
			s.addSecret(t, at)
		case !s.full["strings"] && !skipNotes:
			if !hasCarry || at >= noteStart {
				notes = true
			}
		}
	})
	// When a carried credential closes before runContext, also inspect the
	// suffix up to runContext so a benign note immediately after the closing
	// quote/delimiter is never missed.
	if !notes && !skipNotes && hasCarry && noteStart < runContext && !s.full["strings"] {
		limit := min(runContext, len(t.text)-1)
		for i := noteStart; i < limit && !notes; i++ {
			set := literalAt[int(lower[t.text[i]])<<8|int(lower[t.text[i+1]])]
			if set == 0 {
				continue
			}
			for _, lit := range literalSet[set] {
				if lit.category != litURL && lit.category != litSecret && !strings.HasPrefix(lit.category, litMark) &&
					!s.full[lit.category] && hasFold(t.text[i:], lit.text) {
					notes = true
					break
				}
			}
		}
	}
	if notes {
		s.addNotes(t, hasCarry, noteStart, openSpan)
	}
	if !t.cont && !more && len(t.text) <= 260 && !s.full["endpoints"] {
		s.addAddress(t)
	}
}

// each calls f for every literal in text, which is t.text or the redacted form
// of it. A place that the next piece holds as well is left to that piece.
func (t run) each(text []byte, f func(at int, lit literal)) {
	from, to := 0, len(text)-1
	if t.cont {
		from = runContext
	}
	if t.more {
		to = min(to, len(text)-runOverlap+runContext)
	}
	for i := from; i < to; i++ {
		set := literalAt[int(lower[text[i]])<<8|int(lower[text[i+1]])]
		if set == 0 {
			continue
		}
		for _, lit := range literalSet[set] {
			if hasFold(text[i:], lit.text) {
				f(i, lit)
			}
		}
	}
}

// incomplete says that every list made from the strings can lack something.
func (s *scanner) incomplete() {
	for _, list := range []string{"endpoints", "secrets", "strings"} {
		s.a.cut(list)
	}
}

// spend takes n units of the budget of a list. When it is used up, nothing more
// is looked for.
func (s *scanner) spend(list string, n int) bool {
	if s.left[list] < 0 {
		s.full[list] = true
		s.a.cut(list)
		return false
	}
	s.left[list] -= n + 64
	return true
}

// first reports whether a value is new, and keeps it when the list has room.
func (s *scanner) first(list string, have, limit int, value string) bool {
	key := list + "\x00" + value
	if s.seen[key] {
		return false
	}
	if have >= limit {
		s.full[list] = true
		s.a.cut(list)
		return false
	}
	s.seen[key] = true
	return true
}

var (
	rustcRe = regexp.MustCompile(`^/rustc/[0-9a-f]{40}`)
	crateRe = regexp.MustCompile(`^cargo[/\\]registry[/\\]src[/\\][^/\\]{1,100}[/\\]{1,2}([A-Za-z0-9_-]{1,64}?)-(\d{1,6}\.\d{1,6}\.\d{1,6}[0-9A-Za-z.+-]{0,40})[/\\]`)
)

func (s *scanner) addMark(kind string, t run, at, size int) {
	rest := t.text[at:min(at+300, len(t.text))]
	text := "string " + string(rest[:size])
	switch kind {
	case "rust":
		found := rustcRe.Find(rest)
		if found == nil {
			return
		}
		text = string(found)
	case "crate":
		m := crateRe.FindSubmatch(rest)
		if m == nil {
			return
		}
		text = string(m[1]) + "@" + string(m[2])
	case "go":
		// A program that reads build information holds the mark as a constant too.
		text = strconv.FormatInt(t.off, 10)
	}
	if key := litMark + kind; s.seen[key+" "+text] {
		return
	} else if s.perNote[key] == maxMarks {
		s.full[key] = true
		s.a.cut("packages")
	} else {
		s.seen[key+" "+text] = true
		s.perNote[key]++
		s.marks = append(s.marks, mark{kind, text, t.off + int64(at)*t.step})
	}
}

func (s *scanner) marksIn(from, to int64) (list []mark) {
	for _, m := range s.marks {
		if m.off >= from && m.off < to {
			list = append(list, m)
		}
	}
	return list
}

// schemes in the order they are tried: a Go program keeps its strings without a
// separator, so the letters in front of "://" can belong to another one.
var schemes = strings.Fields(`https http wss ws ftps sftp ftp mqtts mqtt amqps amqp rediss redis postgresql postgres mysql
	mongodb+srv mongodb ldaps ldap grpcs grpc tcp udp tls ssh telnet smb rtsp rtmp nats kafka`)

// quietHosts are names in schemas, licences and documentation.
var quietHosts = strings.Fields(`w3.org xmlsoap.org schemas.microsoft.com schemas.android.com schemas.openxmlformats.org
	openxmlformats.org apache.org gnu.org opensource.org mozilla.org purl.org json-schema.org ns.adobe.com xmlpull.org
	example.com example.org example.net creativecommons.org ietf.org rfc-editor.org unicode.org`)

var revocationRe = regexp.MustCompile(`^(?:crl|ocsp)[0-9]*\.`)

// quietHost also skips the revocation addresses of certificates.
func quietHost(host string) bool {
	return revocationRe.MatchString(host) ||
		slices.ContainsFunc(quietHosts, func(q string) bool { return host == q || strings.HasSuffix(host, "."+q) })
}

var verbRe = regexp.MustCompile(`%(?:[^0-9a-fA-F]|.[^0-9a-fA-F]|.?$)`)

func (s *scanner) addURL(t run, at int) {
	scheme := ""
	for _, name := range schemes {
		if at >= len(name) && hasFold(t.text[at-len(name):at], name) {
			scheme = name
			break
		}
	}
	if scheme == "" {
		return
	}
	rest := t.text[at+3 : min(at+3+maxURL, len(t.text))]
	if end := bytes.IndexAny(rest, " \t\"'<>\\^`{|}"); end >= 0 {
		rest = rest[:end]
	}
	// The next string of a Go program can follow directly.
	for _, name := range []string{"https://", "http://"} {
		if i := bytes.Index(rest, []byte(name)); i > 0 && !strings.ContainsRune("/=?&#", rune(rest[i-1])) {
			rest = rest[:i]
		}
	}
	// So can a format verb: "https://host/items/%s".
	if loc := verbRe.FindIndex(rest); loc != nil {
		rest = rest[:loc[0]]
	}
	if len(rest) == 0 || s.seen["url "+scheme+string(rest)] || !s.spend("endpoints", redactCost) {
		return
	}
	u, err := url.Parse(scheme + "://" + strings.TrimRight(string(rest), ".,;:)]*"))
	if err != nil {
		return
	}
	host := strings.ToLower(u.Hostname())
	if !validHost(host) || quietHost(host) || !strings.ContainsAny(host, ".:") && u.Port() == "" && host != "localhost" {
		return
	}
	// In "scheme://name:12/34@host" the password holds a slash. Its parts would be
	// shown as a port and a path.
	if i := strings.IndexByte(u.Path, '@'); i > 0 && u.Path[i-1] != '/' && u.Port() != "" {
		return
	}
	_, password := u.User.Password()
	redactedHost := lowerRedactedHost(u.Host)
	var val string
	if redactedHost == strings.ToLower(u.Host) {
		clear := url.URL{Scheme: u.Scheme, Host: redactedHost, Path: u.Path, RawPath: u.RawPath}
		val = clear.String()
	} else {
		clear := url.URL{Path: u.Path, RawPath: u.RawPath}
		val = u.Scheme + "://" + redactedHost + clear.EscapedPath()
		host = lowerRedactedHost(u.Hostname())
	}
	s.seen["url "+scheme+string(rest)] = true // costs a unit of the budget each
	start := t.off + int64(at-len(scheme))*t.step
	end := t.off + int64(at+3+len(rest))*t.step
	s.addEndpoint(Endpoint{Kind: "url", Value: clean(val), Host: host, Credentials: password,
		Offset: start}, byteSpan{start, end})
}

func (s *scanner) addEndpoint(e Endpoint, sp byteSpan) {
	if s.first("endpoints", len(s.endpoints), maxEndpoints, e.Value) {
		e.Host = clean(e.Host)
		e.ThirdParty = android.IsThirdPartySDKHost(e.Host)
		s.endpoints = append(s.endpoints, spannedEndpoint{endpoint: e, span: sp})
	}
}

var hostRe = regexp.MustCompile(`^[a-z0-9_](?:[a-z0-9_-]{0,62}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,62}[a-z0-9])?)*$`)

func validHost(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	return len(host) <= 253 && hostRe.MatchString(host)
}

// addAddress takes a string that is nothing but a host with a port or an IP
// address. Versions and object identifiers have the form of an IPv4 address, so
// one without a port must look like an address in use.
func (s *scanner) addAddress(t run) {
	text := bytes.TrimSpace(t.text)
	if len(text) == 0 || text[len(text)-1] < '0' || text[len(text)-1] > '9' || !bytes.ContainsAny(text, ".:") || !s.spend("endpoints", len(text)) {
		return
	}
	sp := byteSpan{t.off, t.off + int64(len(t.text))*t.step}
	raw := string(text)
	value := strings.ToLower(raw)
	if ip, err := netip.ParseAddr(value); err == nil {
		if ip.Is4() && looksUsed(ip.As4()) || ip.Is6() && !ip.IsUnspecified() && strings.Count(value, ":") > 2 {
			s.addEndpoint(Endpoint{Kind: "ip", Value: value, Host: value, Offset: t.off}, sp)
		}
		return
	}
	i := strings.LastIndexByte(value, ':')
	if i <= 0 {
		return
	}
	host := strings.TrimSuffix(strings.TrimPrefix(value[:i], "["), "]")
	port, err := strconv.ParseUint(value[i+1:], 10, 16)
	if err != nil || port == 0 || !validHost(host) || quietHost(host) {
		return
	}
	// "file.c:120" is a place in source code.
	_, notIP := netip.ParseAddr(host)
	if dot := strings.LastIndexByte(host, '.'); notIP != nil && host != "localhost" && (dot < 0 || !topLevel(host[dot+1:])) {
		return
	}
	if redacted := lowerRedactedHost(raw); redacted != value {
		value = redacted
		rawHost := strings.TrimSuffix(strings.TrimPrefix(raw[:i], "["), "]")
		host = lowerRedactedHost(rawHost)
	}
	s.addEndpoint(Endpoint{Kind: "host_port", Value: value, Host: host, Offset: t.off}, sp)
}

func looksUsed(b [4]byte) bool {
	if b[0] == 1 && b[1] == 3 || b[0] == 2 && b[1] == 5 {
		return false // the start of common object identifiers
	}
	switch b[0] {
	case 0:
		return false
	case 10, 127, 169, 172, 192:
		return b[3] != 0
	}
	return b[0] < 224 && b[3] != 0 && (max(b[0], b[1], b[2], b[3]) >= 100 || b[0] == b[1] && b[1] == b[2] && b[2] == b[3])
}

// topLevel rejects the endings of source files and of versions.
func topLevel(label string) bool {
	switch label {
	case "c", "h", "cc", "cpp", "cxx", "hpp", "go", "rs", "py", "js", "ts", "java", "s", "m", "mm", "swift", "cs", "inc", "inl":
		return false
	}
	return len(label) >= 2 && !strings.ContainsAny(label, "0123456789_")
}

// The kinds and forms are those of the android surface, and addresses that are a
// credential as a whole.
var secretRes = []struct {
	kind, prefix string
	re           *regexp.Regexp
	webhook      bool
}{
	{"google_api_key", "AIza", regexp.MustCompile(`^AIza[0-9A-Za-z_\-]{35}`), false},
	{"aws_access_key_id", "AKIA", regexp.MustCompile(`^AKIA[0-9A-Z]{16}`), false},
	{"jwt", "eyJ", regexp.MustCompile(`^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), false},
	{"slack_token", "xox", regexp.MustCompile(`^xox[baprs]-[0-9A-Za-z-]{10,}`), false},
	{"github_token", "gh", regexp.MustCompile(`^gh[pousr]_[A-Za-z0-9]{36}`), false},
	{"stripe_live_key", "sk_live_", regexp.MustCompile(`^sk_live_[0-9A-Za-z]{24,}`), false},
	{"slack_webhook", "hooks.slack", regexp.MustCompile(`^hooks\.slack(?:-gov)?\.com/\w+/T\w+/\w+/(?:\w+/)?\w{16,}`), true},
	{"discord_webhook", "discord", regexp.MustCompile(`^discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/[\w-]{16,}`), true},
	{"telegram_bot_token", "api.telegram", regexp.MustCompile(`^api\.telegram\.org/(?:file/)?bot\d+:[\w-]{16,}`), true},
}

var webhookRe = regexp.MustCompile(`(hooks\.slack(?:-gov)?\.com/\w+/|discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/|` +
	`api\.telegram\.org/(?:file/)?bot\d+:)[^\s"'<>\\?#]+`)

// hideWebhooks leaves of such an address what is no secret.
func hideWebhooks(s string) string { return webhookRe.ReplaceAllString(s, "${1}[REDACTED]") }

func isJWTChar(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// hideSecretTokens masks every webhook token and every non-webhook token span
// recognized by addSecret, without requiring word boundaries.
func hideSecretTokens(s string) string {
	s = hideWebhooks(s)
	var spans []textSpan
	for _, p := range secretRes {
		if p.webhook {
			continue
		}
		jwtRunEnd, jwtLast2Dot := -1, -1
		for pos := 0; pos < len(s); {
			i := strings.Index(s[pos:], p.prefix)
			if i < 0 {
				break
			}
			at := pos + i
			if p.kind == "jwt" {
				if at >= jwtRunEnd {
					runEnd, lastDot, prevDot := at, -1, -1
					for runEnd < len(s) && (isJWTChar(s[runEnd]) || s[runEnd] == '.') {
						if s[runEnd] == '.' {
							prevDot, lastDot = lastDot, runEnd
						}
						runEnd++
					}
					jwtRunEnd, jwtLast2Dot = runEnd, prevDot
				}
				if jwtLast2Dot < 0 || at > jwtLast2Dot {
					pos = jwtRunEnd
					continue
				}
				if loc := p.re.FindStringIndex(s[at:jwtRunEnd]); loc != nil {
					end := at + loc[1]
					spans = append(spans, textSpan{at, end})
					if end < jwtRunEnd && s[end] == '.' {
						if dot := strings.IndexByte(s[at:end], '.'); dot >= 0 {
							pos = at + dot + 1
							continue
						}
					}
					pos = end
					continue
				}
				if dot := strings.IndexByte(s[at:jwtRunEnd], '.'); dot >= 0 {
					pos = at + dot + 1
				} else {
					pos = jwtRunEnd
				}
				continue
			}
			if loc := p.re.FindStringIndex(s[at:]); loc != nil {
				end := at + loc[1]
				spans = append(spans, textSpan{at, end})
				switch p.kind {
				case "slack_token", "stripe_live_key":
					pos = end
				default:
					pos = at + 1
				}
				continue
			}
			pos = at + 1
		}
	}
	if len(spans) == 0 {
		return s
	}
	slices.SortFunc(spans, func(a, b textSpan) int {
		return cmp.Or(cmp.Compare(a.start, b.start), cmp.Compare(a.end, b.end))
	})
	var b strings.Builder
	b.Grow(len(s))
	cur := 0
	for _, sp := range spans {
		if sp.start < cur {
			if sp.end > cur {
				cur = sp.end
			}
			continue
		}
		b.WriteString(s[cur:sp.start])
		b.WriteString("[REDACTED]")
		cur = sp.end
	}
	b.WriteString(s[cur:])
	return b.String()
}

// redactSecrets applies sourceintel redaction and then masks any remaining token
// spans recognized by addSecret (including tokens without word boundaries).
func redactSecrets(s string) string {
	return hideSecretTokens(sourceintel.RedactSecrets(s))
}

// lowerRedactedHost redacts secret tokens in a raw host (before lowercasing
// could alter case-sensitive token prefixes) and lowercases only the non-redacted parts.
func lowerRedactedHost(raw string) string {
	redacted := hideSecretTokens(raw)
	if redacted == raw {
		return strings.ToLower(raw)
	}
	parts := strings.Split(redacted, "[REDACTED]")
	for i, part := range parts {
		parts[i] = strings.ToLower(part)
	}
	return strings.Join(parts, "[REDACTED]")
}

var (
	assignPrefixRe    = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:secret|password|passwd|pwd|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?key|jwt[_-]?secret|db[_-]?pass(?:word)?|token)[a-z0-9_.-]*)\b["']?\s*(?::=|=|:)\s*`)
	authStructuredRe  = regexp.MustCompile(`(?i)\b(?:proxy-)?authorization\s*:\s*(?:Digest|Negotiate|AWS4-HMAC-SHA256|ApiKey|Mutual|Token)\s+`)
	sensitiveHeaderRe = regexp.MustCompile(`(?i)\b(?:(?:set-)?cookie|x-api-key|api-key|x-auth-token|x-amz-security-token|proxy-authorization)\s*:\s*`)
	authHeaderValRe   = regexp.MustCompile(`(?i)\b(?:Bearer|Basic)\s+([A-Za-z0-9._~+/=:,\-]{8,})`)
	amzSignatureRe    = regexp.MustCompile(`(?i)\bx-amz-signature["']?\s*[:=]\s*("?)([A-Za-z0-9%._~+/=-]{8,})`)
	querySignatureRe  = regexp.MustCompile(`(?i)[?&;](?:sig|signature|x-goog-signature|x-amz-signature)=([^&\s"'<>]{6,})`)
)

func isOrdinaryAssignKey(key []byte) bool {
	switch strings.ToLower(string(key)) {
	case "tokenizer", "tokenizers", "tokenize", "tokenizing":
		return true
	}
	return false
}

func isAssignStop(c byte, commaInValue bool) bool {
	switch c {
	case ' ', '\t', '\r', '\n', '&', ';', '"', '\'', '<', '>', ')', ']', '}', '[', '`':
		return true
	case ',':
		return !commaInValue
	}
	return false
}

func isAuthTokenByte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
		strings.IndexByte("._~+/=:,-", c) >= 0
}

func isQuerySigStop(c byte) bool {
	switch c {
	case '&', ' ', '\t', '\r', '\n', '"', '\'', '<', '>':
		return true
	}
	return false
}

func isAmzSigByte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
		strings.IndexByte("%._~+/=-", c) >= 0
}

func isCredentialShaped(val []byte) bool {
	if len(val) < 6 {
		return false
	}
	if len(val) >= 12 {
		return true
	}
	for _, c := range val {
		if c >= '0' && c <= '9' || strings.IndexByte("-_.+/=:!@$~^*?#%", c) >= 0 {
			return true
		}
	}
	return false
}

func scanQuoted(text []byte, start, limit int, quote byte, escaped bool) (int, bool, bool) {
	esc := escaped
	for i := start; i < limit; i++ {
		c := text[i]
		if esc {
			esc = false
			continue
		}
		if c == '\\' {
			esc = true
			continue
		}
		if c == quote {
			return i, false, true
		}
	}
	return limit, esc, false
}

// applyCarry returns the span [start, end) in text that belongs to a credential
// carried over from the preceding piece of the same run.
func applyCarry(text []byte, st redactState) (int, int) {
	if st.kind == redactNone {
		return 0, 0
	}
	if st.start >= len(text) {
		return len(text), len(text)
	}
	switch st.kind {
	case redactRestOfRun:
		return st.start, len(text)
	case redactQuoted:
		closeIdx, _, _ := scanQuoted(text, st.start, len(text), st.quote, st.escaped)
		return st.start, closeIdx
	case redactUnquoted:
		i := st.start
		for i < len(text) && !isAssignStop(text[i], st.commaInValue) {
			i++
		}
		return st.start, i
	case redactAuthToken:
		i := st.start
		for i < len(text) && isAuthTokenByte(text[i]) {
			i++
		}
		return st.start, i
	case redactQuerySig:
		i := st.start
		for i < len(text) && !isQuerySigStop(text[i]) {
			i++
		}
		return st.start, i
	case redactAmzSig:
		i := st.start
		for i < len(text) && isAmzSigByte(text[i]) {
			i++
		}
		return st.start, i
	}
	return 0, 0
}

func scanGapState(text []byte, gapStart, gapEnd, cut int) (redactState, textSpan) {
	if gapStart >= gapEnd || gapStart >= cut {
		return redactState{}, textSpan{}
	}
	gap := text[gapStart:gapEnd]
	if loc := sensitiveHeaderRe.FindIndex(gap); loc != nil && gapStart+loc[0] < cut {
		valStart := gapStart + loc[1]
		return redactState{kind: redactRestOfRun, start: max(0, valStart-cut)}, textSpan{valStart, len(text)}
	}
	if loc := authStructuredRe.FindIndex(gap); loc != nil && gapStart+loc[0] < cut {
		valStart := gapStart + loc[1]
		return redactState{kind: redactRestOfRun, start: max(0, valStart-cut)}, textSpan{valStart, len(text)}
	}
	if gapEnd < cut {
		return redactState{}, textSpan{}
	}
	for p := gapStart; p < cut; {
		loc := authHeaderValRe.FindSubmatchIndex(text[p:gapEnd])
		if loc == nil || p+loc[0] >= cut {
			break
		}
		valStart, valEnd := p+loc[2], p+loc[3]
		if valEnd >= cut {
			return redactState{kind: redactAuthToken, start: max(0, valStart-cut)}, textSpan{valStart, valEnd}
		}
		p = valEnd
	}
	for p := gapStart; p < cut; {
		loc := querySignatureRe.FindSubmatchIndex(text[p:gapEnd])
		if loc == nil || p+loc[0] >= cut {
			break
		}
		valStart, valEnd := p+loc[2], p+loc[3]
		if valEnd >= cut {
			return redactState{kind: redactQuerySig, start: max(0, valStart-cut)}, textSpan{valStart, valEnd}
		}
		p = valEnd
	}
	for p := gapStart; p < cut; {
		loc := amzSignatureRe.FindSubmatchIndex(text[p:gapEnd])
		if loc == nil || p+loc[0] >= cut {
			break
		}
		quoted := loc[3] > loc[2]
		valStart, valEnd := p+loc[4], p+loc[5]
		if quoted {
			closeIdx, esc, closed := scanQuoted(text, valStart, cut, '"', false)
			if !closed {
				end := len(text)
				if c2, _, ok := scanQuoted(text, max(cut, valStart), len(text), '"', esc); ok {
					end = c2
				}
				return redactState{kind: redactQuoted, quote: '"', escaped: esc, start: max(0, valStart-cut)}, textSpan{valStart, end}
			}
			p = closeIdx + 1
			continue
		}
		if valEnd >= cut {
			return redactState{kind: redactAmzSig, start: max(0, valStart-cut)}, textSpan{valStart, valEnd}
		}
		p = valEnd
	}
	return redactState{}, textSpan{}
}

// nextRedactState computes the credential-assignment state entering the next
// piece (which starts at offset cut in text), along with the span in text of
// any credential that remains open across cut.
func nextRedactState(text []byte, incoming redactState, cut int) (redactState, textSpan) {
	pos := 0
	if incoming.kind != redactNone {
		if incoming.kind == redactRestOfRun {
			return redactState{kind: redactRestOfRun}, textSpan{incoming.start, len(text)}
		}
		if incoming.start >= cut {
			st := incoming
			st.start -= cut
			return st, textSpan{incoming.start, len(text)}
		}
		switch incoming.kind {
		case redactQuoted:
			closeIdx, esc, closed := scanQuoted(text, incoming.start, cut, incoming.quote, incoming.escaped)
			if !closed {
				end := len(text)
				if c2, _, ok := scanQuoted(text, cut, len(text), incoming.quote, esc); ok {
					end = c2
				}
				return redactState{kind: redactQuoted, quote: incoming.quote, escaped: esc}, textSpan{incoming.start, end}
			}
			pos = closeIdx + 1
		case redactUnquoted:
			i := incoming.start
			for i < cut && !isAssignStop(text[i], incoming.commaInValue) {
				i++
			}
			if i == cut {
				end := cut
				for end < len(text) && !isAssignStop(text[end], incoming.commaInValue) {
					end++
				}
				return redactState{kind: redactUnquoted, commaInValue: incoming.commaInValue}, textSpan{incoming.start, end}
			}
			pos = i
		case redactAuthToken:
			i := incoming.start
			for i < cut && isAuthTokenByte(text[i]) {
				i++
			}
			if i == cut {
				end := cut
				for end < len(text) && isAuthTokenByte(text[end]) {
					end++
				}
				return redactState{kind: redactAuthToken}, textSpan{incoming.start, end}
			}
			pos = i
		case redactQuerySig:
			i := incoming.start
			for i < cut && !isQuerySigStop(text[i]) {
				i++
			}
			if i == cut {
				end := cut
				for end < len(text) && !isQuerySigStop(text[end]) {
					end++
				}
				return redactState{kind: redactQuerySig}, textSpan{incoming.start, end}
			}
			pos = i
		case redactAmzSig:
			i := incoming.start
			for i < cut && isAmzSigByte(text[i]) {
				i++
			}
			if i == cut {
				end := cut
				for end < len(text) && isAmzSigByte(text[end]) {
					end++
				}
				return redactState{kind: redactAmzSig}, textSpan{incoming.start, end}
			}
			pos = i
		}
	}
	if bytes.IndexByte(text[pos:], '=') < 0 && bytes.IndexByte(text[pos:], ':') < 0 &&
		bytes.IndexByte(text[pos:], 'b') < 0 && bytes.IndexByte(text[pos:], 'B') < 0 {
		return redactState{}, textSpan{}
	}
	for pos < cut {
		loc := assignPrefixRe.FindSubmatchIndex(text[pos:])
		matchStart := len(text)
		if loc != nil && pos+loc[0] < cut {
			matchStart = pos + loc[0]
		}
		if st, sp := scanGapState(text, pos, matchStart, cut); st.kind != redactNone {
			return st, sp
		}
		if matchStart >= cut {
			break
		}
		key := text[pos+loc[2] : pos+loc[3]]
		valStart := pos + loc[1]
		if valStart >= len(text) {
			break
		}
		switch q := text[valStart]; q {
		case '"', '\'', '`':
			v := valStart + 1
			if v >= cut {
				closeIdx, _, closed := scanQuoted(text, v, len(text), q, false)
				if closed && closeIdx-v < 4 {
					return redactState{}, textSpan{}
				}
				end := len(text)
				if closed {
					end = closeIdx
				}
				return redactState{kind: redactQuoted, quote: q, start: v - cut}, textSpan{v, end}
			}
			closeIdx, esc, closed := scanQuoted(text, v, cut, q, false)
			if !closed {
				end := len(text)
				if c2, _, ok := scanQuoted(text, cut, len(text), q, esc); ok {
					end = c2
				}
				return redactState{kind: redactQuoted, quote: q, escaped: esc}, textSpan{v, end}
			}
			pos = closeIdx + 1
		default:
			if isOrdinaryAssignKey(key) {
				pos = valStart
				continue
			}
			end := valStart
			for end < len(text) && !isAssignStop(text[end], true) {
				end++
			}
			if end < cut {
				pos = end
				continue
			}
			if end == len(text) || isCredentialShaped(text[valStart:end]) {
				return redactState{kind: redactUnquoted, commaInValue: true, start: max(0, valStart-cut)}, textSpan{valStart, end}
			}
			return redactState{}, textSpan{}
		}
	}
	return redactState{}, textSpan{}
}

var keyBeginRe = regexp.MustCompile(`^-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----`)

func (s *scanner) addSecret(t run, at int) {
	rest := t.text[at:]
	if rest[0] == '-' {
		if !s.spend("secrets", 64) || !keyBeginRe.Match(rest) {
			return
		}
		if len(s.keyBlocks) == maxSecrets {
			s.a.cut("secrets")
			return
		}
		s.keyBlocks = append(s.keyBlocks, run{off: t.off + int64(at)*t.step, step: t.step})
		return
	}
	for _, p := range secretRes {
		if !bytes.HasPrefix(rest, []byte(p.prefix)) || !s.spend("secrets", 256) {
			continue
		}
		if value := string(p.re.Find(rest)); value != "" {
			s.keepSecret(p.kind, value, value[:4]+"..."+value[len(value)-4:], t.off+int64(at)*t.step)
		}
	}
}

func (s *scanner) keepSecret(kind, value, preview string, off int64) {
	sum := sha256.Sum256([]byte(value))
	digest := hex.EncodeToString(sum[:])
	if s.first("secrets", len(s.secrets), maxSecrets, kind+digest) {
		s.secrets = append(s.secrets, Secret{Kind: kind, Preview: preview, SHA256: digest, Offset: off})
	}
}

// readKey takes a private key block when a body follows its first line. Every
// TLS library holds the first line alone, to compare it.
func (s *scanner) readKey(r io.ReaderAt, size int64, at run) {
	b := make([]byte, min(maxKeyBlock*at.step, size-at.off))
	if n, err := r.ReadAt(b, at.off); err != nil && err != io.EOF || n < len(b) {
		return
	}
	if at.step == 2 {
		for i := range len(b) / 2 {
			if b[2*i+1] != 0 {
				b[i] = 0
			} else {
				b[i] = b[2*i]
			}
		}
		b = b[:len(b)/2]
	}
	begin := len(keyBeginRe.Find(b))
	body := b[begin:]
	if len(body) < 2 || body[0] != '\n' && body[0] != '\r' && string(body[:2]) != `\n` && string(body[:2]) != `\r` {
		return
	}
	end := 0
	for end < len(body) && (printable[body[end]] || body[end] == '\n' || body[end] == '\r') {
		end++
	}
	body = body[:end]
	chars, last := 0, bytes.Index(body, []byte("-----END "))
	if last < 0 {
		last = len(body)
	} else if i := bytes.Index(body[last+9:], []byte("-----")); i >= 0 {
		body = body[:last+9+i+5]
	}
	for _, c := range body[:last] {
		if c >= '0' && c <= '9' || lower[c] >= 'a' && lower[c] <= 'z' || c == '+' || c == '/' {
			chars++
		}
	}
	if chars >= 64 {
		s.keySpans = append(s.keySpans, byteSpan{at.off, at.off + int64(begin+len(body))*at.step})
		s.keepSecret("private_key", string(b[:begin+len(body)]), string(b[:begin]), at.off)
	}
}

// noise are parts of paths that compilers and package managers leave behind.
var noise = strings.Fields(`/usr/include /usr/lib/gcc /rustc/ cargo/registry cargo\registry /go/src/ /pkg/mod/ /src/runtime/
	rpmbuild go-build /bits/`)

// addNotes lists the strings of a run that belong to a category. The text is
// redacted first, so a cut cannot leave a part of a secret behind.
func (s *scanner) addNotes(t run, hasCarry bool, noteStart int, openSpan textSpan) {
	work := t
	if hasCarry {
		work = run{
			text: t.text[noteStart:],
			off:  t.off + int64(noteStart)*t.step,
			step: t.step,
			cont: false,
			more: t.more,
		}
	}
	trimmedOpen := false
	if work.more && openSpan.end > 0 && openSpan.start >= noteStart {
		// An open credential in this piece already crosses pieceStep; everything
		// from openSpan.end onward belongs to the next piece, so trimming here
		// prevents redactions in the overlap tail from shrinking `to` too far.
		work.text = t.text[noteStart:openSpan.end]
		trimmedOpen = true
	}
	if len(work.text) < 2 {
		return
	}
	if short := len(work.text) <= maxText && !t.cont && !t.more; short && s.runs[string(work.text)] {
		return
	} else if short && len(s.runs) < maxRunsKept {
		s.runs[string(work.text)] = true
	}
	if !s.spend("strings", redactCost+16*len(work.text)) {
		return
	}
	text := []byte(redactSecrets(string(work.text)))
	same := len(text) == len(work.text)
	longRun := len(text) > maxText || t.cont || t.more
	from, to := 0, len(text)-1
	if work.cont {
		from = runContext
	}
	if work.more && !trimmedOpen {
		to = min(to, len(text)-runOverlap+runContext)
	}
	shown := map[string]int{} // where the last value of a category ends
	for at := from; at < to; at++ {
		set := literalAt[int(lower[text[at]])<<8|int(lower[text[at+1]])]
		if set == 0 {
			continue
		}
		for _, lit := range literalSet[set] {
			if lit.category == litURL || lit.category == litSecret || strings.HasPrefix(lit.category, litMark) ||
				!hasFold(text[at:], lit.text) || at < shown[lit.category] || !s.wanted(lit, text, at) {
				continue
			}
			value, off := text, work.off
			sp := byteSpan{work.off, work.off + int64(len(work.text))*work.step}
			if longRun {
				value = text[at:min(at+maxPiece, len(text))]
				if lit.category != "sql" && lit.category != "command_line" {
					if end := bytes.IndexAny(value, " \t\"'<>,;()"); end >= len(lit.text) {
						value = value[:end]
					}
				}
				shown[lit.category] = at + len(value)
				if same {
					off += int64(at) * work.step
					sp = byteSpan{off, off + int64(len(value))*work.step}
				}
			}
			v := clean(string(value))
			switch key := lit.category + " " + v; {
			case s.seen[key]:
			case s.perNote[lit.category] == maxNotes:
				s.full[lit.category] = true
				s.a.cut("strings")
			default:
				s.seen[key] = true
				s.perNote[lit.category]++
				s.notes = append(s.notes, spannedNote{note: Note{Category: lit.category, Value: v, Offset: off}, span: sp})
			}
		}
	}
}

// wanted judges a literal by what stands around it.
func (s *scanner) wanted(lit literal, text []byte, at int) bool {
	before, after := byte(' '), byte(' ')
	if at > 0 {
		before = lower[text[at-1]]
	}
	if end := at + len(lit.text); end < len(text) {
		after = lower[text[end]]
	}
	word := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' }
	switch lit.category {
	case "file_path":
		if word(lit.text[len(lit.text)-1]) && word(after) {
			return false // ".pem" in a longer word
		}
		from := bytes.LastIndexAny(text[:at], " \t\"'") + 1
		token := text[from:min(at+len(lit.text)+100, len(text))]
		return !slices.ContainsFunc(noise, func(n string) bool { return bytes.Contains(token, []byte(n)) })
	case "http_route":
		return !word(before) && !strings.ContainsRune("./-:", rune(before))
	case "command_line", "debug":
		return !word(before)
	case "sql":
		return !word(before) && sqlStatement(lit.text, text, at)
	}
	return true
}

// sqlStatement tells a statement from a sentence: the verb is in capitals, or
// starts a string with signs of a query, and the word that belongs to it follows.
func sqlStatement(verb string, text []byte, at int) bool {
	first, rest := text[at:at+len(verb)], text[at:min(at+500, len(text))]
	if !bytes.Equal(first, bytes.ToUpper(first)) && (at > 0 || !bytes.ContainsAny(rest, "*=?%(")) {
		return false
	}
	follow := map[string]string{"select ": " FROM ", "update ": " SET "}[verb]
	if follow == "" {
		return true
	}
	return bytes.Contains(rest, []byte(follow)) || bytes.Contains(rest, bytes.ToLower([]byte(follow)))
}

// drop forgets the endpoints of a part of the file: the addresses in the
// certificates of a signature are those of the certificate authority.
func (s *scanner) drop(from, to int64) {
	s.endpoints = slices.DeleteFunc(s.endpoints, func(e spannedEndpoint) bool { return e.endpoint.Offset >= from && e.endpoint.Offset < to })
}

func (s *scanner) overlapsKey(sp byteSpan) bool {
	return slices.ContainsFunc(s.keySpans, func(k byteSpan) bool {
		return sp.start < k.end && k.start < sp.end
	})
}

func (s *scanner) result(r io.ReaderAt, size int64) ([]Endpoint, []Secret, []Note) {
	if len(s.keyBlocks) > 0 {
		if s.a.late() {
			s.a.cut("secrets")
		}
		s.a.part("private keys", func() {
			for _, at := range s.keyBlocks {
				s.readKey(r, size, at)
			}
		})
	}
	endpoints := make([]Endpoint, 0, len(s.endpoints))
	for _, e := range s.endpoints {
		if !s.overlapsKey(e.span) {
			endpoints = append(endpoints, e.endpoint)
		}
	}
	notes := make([]Note, 0, len(s.notes))
	for _, n := range s.notes {
		if !s.overlapsKey(n.span) {
			notes = append(notes, n.note)
		}
	}
	slices.SortFunc(endpoints, func(x, y Endpoint) int {
		return cmp.Or(cmp.Compare(x.Host, y.Host), cmp.Compare(x.Value, y.Value))
	})
	slices.SortFunc(s.secrets, func(x, y Secret) int {
		return cmp.Or(cmp.Compare(x.Kind, y.Kind), cmp.Compare(x.SHA256, y.SHA256))
	})
	slices.SortFunc(notes, func(x, y Note) int {
		return cmp.Or(cmp.Compare(x.Category, y.Category), cmp.Compare(x.Value, y.Value))
	})
	return endpoints, s.secrets, notes
}
