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

// scanner reads the strings of the whole file in one pass, with its hash.
type scanner struct {
	a        *analysis
	left     map[string]int // of matchBudget, by list
	complete bool

	marks     []mark
	seen      map[string]bool // what is listed already, by kind and value
	endpoints []Endpoint
	secrets   []Secret
	keyBlocks []run // where a private key seems to start
	notes     []Note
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

// lane follows the strings of one encoding and alignment through the windows.
type lane struct {
	step  int64
	pos   int64 // the next byte to look at
	start int64 // of the open string, -1 when there is none
	cont  bool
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
		l.start, l.cont = -1, false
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
	notes := false
	t.each(t.text, func(at int, lit literal) {
		switch kind, isMark := strings.CutPrefix(lit.category, litMark); {
		case s.full[lit.category]:
		case isMark:
			s.addMark(kind, t, at, len(lit.text))
		case s.full["endpoints"] && lit.category == litURL, s.full["secrets"] && lit.category == litSecret:
		case lit.category == litURL:
			s.addURL(t, at)
		case lit.category == litSecret:
			s.addSecret(t, at)
		case !s.full["strings"]:
			notes = true
		}
	})
	if notes {
		s.addNotes(t)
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
	clear := url.URL{Scheme: u.Scheme, Host: strings.ToLower(u.Host), Path: u.Path, RawPath: u.RawPath}
	s.seen["url "+scheme+string(rest)] = true // costs a unit of the budget each
	s.addEndpoint(Endpoint{Kind: "url", Value: clean(clear.String()), Host: host, Credentials: password,
		Offset: t.off + int64(at-len(scheme))*t.step})
}

func (s *scanner) addEndpoint(e Endpoint) {
	if s.first("endpoints", len(s.endpoints), maxEndpoints, e.Value) {
		e.Host = clean(e.Host)
		e.ThirdParty = android.IsThirdPartySDKHost(e.Host)
		s.endpoints = append(s.endpoints, e)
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
	value := strings.ToLower(string(text))
	if ip, err := netip.ParseAddr(value); err == nil {
		if ip.Is4() && looksUsed(ip.As4()) || ip.Is6() && !ip.IsUnspecified() && strings.Count(value, ":") > 2 {
			s.addEndpoint(Endpoint{Kind: "ip", Value: value, Host: value, Offset: t.off})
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
	s.addEndpoint(Endpoint{Kind: "host_port", Value: value, Host: host, Offset: t.off})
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
}{
	{"google_api_key", "AIza", regexp.MustCompile(`^AIza[0-9A-Za-z_\-]{35}`)},
	{"aws_access_key_id", "AKIA", regexp.MustCompile(`^AKIA[0-9A-Z]{16}`)},
	{"jwt", "eyJ", regexp.MustCompile(`^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)},
	{"slack_token", "xox", regexp.MustCompile(`^xox[baprs]-[0-9A-Za-z-]{10,}`)},
	{"github_token", "gh", regexp.MustCompile(`^gh[pousr]_[A-Za-z0-9]{36}`)},
	{"stripe_live_key", "sk_live_", regexp.MustCompile(`^sk_live_[0-9A-Za-z]{24,}`)},
	{"slack_webhook", "hooks.slack", regexp.MustCompile(`^hooks\.slack(?:-gov)?\.com/\w+/T\w+/\w+/(?:\w+/)?\w{16,}`)},
	{"discord_webhook", "discord", regexp.MustCompile(`^discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/[\w-]{16,}`)},
	{"telegram_bot_token", "api.telegram", regexp.MustCompile(`^api\.telegram\.org/(?:file/)?bot\d+:[\w-]{16,}`)},
}

var webhookRe = regexp.MustCompile(`(hooks\.slack(?:-gov)?\.com/\w+/|discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/|` +
	`api\.telegram\.org/(?:file/)?bot\d+:)[^\s"'<>\\?#]+`)

// hideWebhooks leaves of such an address what is no secret.
func hideWebhooks(s string) string { return webhookRe.ReplaceAllString(s, "${1}[REDACTED]") }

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
			b[i] = b[2*i]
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
		s.keepSecret("private_key", string(b[:begin+len(body)]), string(b[:begin]), at.off)
	}
}

// noise are parts of paths that compilers and package managers leave behind.
var noise = strings.Fields(`/usr/include /usr/lib/gcc /rustc/ cargo/registry cargo\registry /go/src/ /pkg/mod/ /src/runtime/
	rpmbuild go-build /bits/`)

// addNotes lists the strings of a run that belong to a category. The text is
// redacted first, so a cut cannot leave a part of a secret behind.
func (s *scanner) addNotes(t run) {
	if short := len(t.text) <= maxText; short && s.runs[string(t.text)] {
		return
	} else if short && len(s.runs) < maxRunsKept {
		s.runs[string(t.text)] = true
	}
	if !s.spend("strings", redactCost+16*len(t.text)) {
		return
	}
	text := []byte(sourceintel.RedactSecrets(string(t.text)))
	same := len(text) == len(t.text)
	shown := map[string]int{} // where the last value of a category ends
	t.each(text, func(at int, lit literal) {
		if lit.category == litURL || lit.category == litSecret || strings.HasPrefix(lit.category, litMark) ||
			at < shown[lit.category] || !s.wanted(lit, text, at) {
			return
		}
		value, off := text, t.off
		if len(text) > maxText || t.cont || t.more {
			value = text[at:min(at+maxPiece, len(text))]
			if lit.category != "sql" && lit.category != "command_line" {
				if end := bytes.IndexAny(value, " \t\"'<>,;()"); end >= len(lit.text) {
					value = value[:end]
				}
			}
			shown[lit.category] = at + len(value)
			if same {
				off += int64(at) * t.step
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
			s.notes = append(s.notes, Note{Category: lit.category, Value: v, Offset: off})
		}
	})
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
	s.endpoints = slices.DeleteFunc(s.endpoints, func(e Endpoint) bool { return e.Offset >= from && e.Offset < to })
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
	slices.SortFunc(s.endpoints, func(x, y Endpoint) int {
		return cmp.Or(cmp.Compare(x.Host, y.Host), cmp.Compare(x.Value, y.Value))
	})
	slices.SortFunc(s.secrets, func(x, y Secret) int {
		return cmp.Or(cmp.Compare(x.Kind, y.Kind), cmp.Compare(x.SHA256, y.SHA256))
	})
	slices.SortFunc(s.notes, func(x, y Note) int {
		return cmp.Or(cmp.Compare(x.Category, y.Category), cmp.Compare(x.Value, y.Value))
	})
	return s.endpoints, s.secrets, s.notes
}
