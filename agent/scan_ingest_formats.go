package agent

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// Additional scanner formats beyond nmap XML / nuclei / httpx / ffuf. Each
// reader follows the same rules as the original ones: only typed fields are
// read, free text from the target stays inside one Go-quoted fact detail, and
// every dropped record is counted under a reason.

// scanLines calls fn for each bounded, trimmed non-blank line of r. A line over
// bbotMaxLineBytes is dropped and counted as oversized, like readJSONLines.
func scanLines(r io.Reader, s *scanIngest, fn func(line string)) error {
	br := bufio.NewReaderSize(r, bbotMaxLineBytes)
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = br.ReadSlice('\n')
			}
			s.Oversized++
			line = nil
		}
		// Emit only a complete line: on a read error (the byte cap) the final
		// fragment is cut and must not become a record. A clean EOF keeps a
		// final line without a newline.
		if (err == nil || errors.Is(err, io.EOF)) && len(bytes.TrimSpace(line)) > 0 {
			fn(string(bytes.TrimSpace(line)))
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// addHost records one host as an asset and returns its normalized form.
func (s *scanIngest) addHost(raw string) string {
	h := scanHost(raw)
	if h == "" || s.full() {
		return ""
	}
	s.hosts[h] = true
	if net.ParseIP(h) != nil {
		s.Assets = append(s.Assets, assetInputItem{Type: "ip", IP: h})
	} else {
		s.Assets = append(s.Assets, assetInputItem{Type: "subdomain", Domain: h})
	}
	return h
}

// addURL records an http(s) URL as a service asset.
func (s *scanIngest) addURL(raw string) (string, string) {
	u, host := scanURL(raw)
	if u == "" || s.full() {
		return "", ""
	}
	s.hosts[host] = true
	s.urls[u] = true
	s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u})
	return u, host
}

// portAdmit is the outcome of addPort so callers can tell malformed scanner
// input from a capacity rejection: invalid input is counted as a categorized
// skip, a cap rejection is counted once in OverCap.
type portAdmit int

const (
	portAdmitted portAdmit = iota
	portInvalid
	portOverCap
)

// domainServiceFor reports whether a port row appends a second, service asset
// for a domain host (a non-HTTP service, an unnamed port, or a UDP HTTP service
// where no HTTP URL asset is emitted).
func domainServiceFor(host, service string) bool {
	return domainServiceForProto(host, "tcp", service)
}

func domainServiceForProto(host, proto, service string) bool {
	if net.ParseIP(host) != nil {
		return false
	}
	if strings.EqualFold(proto, "udp") {
		return true
	}
	return service != "http" && service != "https" && service != "http-proxy"
}

// portAssetNeed reports how many assets addPort emits for raw and service, so
// a caller emitting an extra related asset (for example a web URL) can reserve
// the whole record before appending anything. It returns 0 for an invalid host.
func portAssetNeed(raw, service string) int {
	h := scanHost(raw)
	if h == "" {
		return 0
	}
	if domainServiceFor(h, service) {
		return 2
	}
	return 1
}

// addPort records host:port as a host asset and counts the port. The port
// itself is preserved structurally: an IP host carries it in OpenPorts, and a
// domain host with a known service also gets a service asset. service may be
// empty when the scanner named only the transport protocol. The assets the
// port produces are reserved together, so a domain service cannot exceed the
// item cap.
func (s *scanIngest) addPort(raw string, port int, proto, service string) portAdmit {
	h := scanHost(raw)
	if h == "" || port <= 0 || port > 65535 {
		return portInvalid
	}
	domainService := domainServiceForProto(h, proto, service)
	need := 1
	if domainService {
		need = 2
	}
	if s.reserve(need) {
		return portOverCap
	}
	s.Ports++
	s.hosts[h] = true
	if net.ParseIP(h) != nil {
		s.Assets = append(s.Assets, assetInputItem{Type: "ip", IP: h, OpenPorts: []db.PortService{{Port: port, Service: service}}})
	} else {
		s.Assets = append(s.Assets, assetInputItem{Type: "subdomain", Domain: h})
		if domainService {
			svcName := service
			if svcName == "" {
				svcName = "unknown"
			}
			s.Assets = append(s.Assets, assetInputItem{Type: "service", Domain: h, Port: port, ServiceName: svcName})
		}
	}
	_ = proto
	return portAdmitted
}

// cutHostPort splits host:port / [v6]:port, accepting only a valid port.
func cutHostPort(v string) (string, int, bool) {
	v = strings.TrimSpace(v)
	if h, p, err := net.SplitHostPort(v); err == nil {
		n, perr := strconv.Atoi(p)
		return h, n, perr == nil && n > 0 && n <= 65535
	}
	// A complete IP literal is a host, not host:port: "2001:db8::1:443" is a
	// valid bare IPv6 address, and splitting its last group off as a port
	// would corrupt it. Bracketed endpoints were handled by SplitHostPort.
	if net.ParseIP(v) != nil {
		return "", 0, false
	}
	i := strings.LastIndexByte(v, ':')
	if i <= 0 || i == len(v)-1 {
		return "", 0, false
	}
	n, err := strconv.Atoi(v[i+1:])
	if err != nil || n <= 0 || n > 65535 {
		return "", 0, false
	}
	h := strings.Trim(v[:i], "[]")
	if net.ParseIP(h) == nil && scanHost(h) == "" {
		return "", 0, false
	}
	return h, n, true
}

// capList keeps at most n items (the fact detail is bounded).
func capList(items []string, n int) []string {
	if len(items) > n {
		return items[:n]
	}
	return items
}

// boundedRaw truncates free-form scanner text to max bytes at a UTF-8
// boundary. The value stays inside the fact detail map, which is encoded
// downstream; it is never interpolated into a summary raw.
func boundedRaw(v string, max int) string {
	v = strings.TrimSpace(v)
	if len(v) > max {
		v = v[:max]
		for len(v) > 0 && !utf8.ValidString(v) {
			v = v[:len(v)-1]
		}
	}
	return v
}

// scanHostToken is scanHost with a stricter shape for free-form lists: a
// hostname needs a dot (or is an IP), so ordinary words are not turned into
// assets.
func scanHostToken(raw string) string {
	h := scanHost(raw)
	if h == "" {
		return ""
	}
	if net.ParseIP(h) != nil || strings.Contains(h, ".") {
		return h
	}
	return ""
}

// readHostLines ingests one host or URL per line (subfinder, amass, katana).
func readHostLines(r io.Reader, s *scanIngest, label string) error {
	var items []string
	urls := 0
	err := scanLines(r, s, func(line string) {
		if strings.HasPrefix(line, "#") {
			return
		}
		// Check admission once per record: addURL and addHost also count a
		// cap rejection, so probing again below would count one dropped
		// host twice.
		if s.full() {
			return
		}
		if u, _ := s.addURL(line); u != "" {
			urls++
			s.Events++
			items = append(items, u)
			return
		}
		if h := s.addHost(strings.TrimSuffix(line, ".")); h != "" {
			s.Events++
			items = append(items, h)
		} else {
			// Neither a URL nor a host: count it so an all-invalid file is
			// distinguishable from an empty one.
			s.skip("invalid_host")
		}
	})
	if len(items) > 0 {
		s.fact(fmt.Sprintf("%s: %d host(s)/URL(s) discovered", label, len(items)),
			map[string]any{"count": len(items), "urls": urls, "items": capList(items, 200)})
	}
	return err
}

func readSubfinder(r io.Reader, s *scanIngest) error { return readHostLines(r, s, "subfinder") }
func readAmass(r io.Reader, s *scanIngest) error     { return readHostLines(r, s, "amass") }
func readKatana(r io.Reader, s *scanIngest) error    { return readHostLines(r, s, "katana") }

// ---- nmap normal (-oN) ----

func readNmapNormal(r io.Reader, s *scanIngest) error {
	host := ""
	var ports []map[string]any
	flush := func() {
		if host != "" && len(ports) > 0 {
			s.fact(fmt.Sprintf("nmap: %d open port(s) on %s", len(ports), host),
				map[string]any{"host": host, "ports": ports})
		}
		ports = nil
	}
	err := scanLines(r, s, func(line string) {
		if strings.HasPrefix(line, "Nmap scan report for ") {
			flush()
			rest := strings.TrimPrefix(line, "Nmap scan report for ")
			name, ip := "", rest
			if i := strings.LastIndex(rest, " ("); i > 0 && strings.HasSuffix(rest, ")") {
				name, ip = rest[:i], rest[i+2:len(rest)-1]
			}
			// Pick the first valid candidate once: when the cap is full, one
			// rejected report line must count in OverCap only once.
			if scanHost(ip) != "" {
				host = s.addHost(ip)
			} else {
				host = s.addHost(name)
			}
			if host != "" {
				s.Events++
			}
			return
		}
		if host == "" {
			return
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.Contains(fields[0], "/") || fields[1] != "open" {
			return
		}
		pp := strings.SplitN(fields[0], "/", 2)
		port, perr := strconv.Atoi(pp[0])
		if perr != nil || port <= 0 || port > 65535 {
			return
		}
		svc := ""
		if len(fields) > 2 {
			svc = bbotToken(fields[2])
		}
		web := pp[1] == "tcp" && (svc == "http" || svc == "https" || svc == "http-proxy" || strings.Contains(line, "ssl/http"))
		// The port line emits its port asset and, for a web service, its URL
		// asset together: reserve both before appending either.
		need := portAssetNeed(host, svc)
		if web {
			need++
		}
		if need == 0 || s.reserve(need) {
			return
		}
		if s.addPort(host, port, pp[1], svc) != portAdmitted {
			return
		}
		ports = append(ports, map[string]any{"port": port, "proto": pp[1], "service": svc})
		if web {
			scheme := "http"
			if svc == "https" || strings.Contains(line, "ssl/http") {
				scheme = "https"
			}
			// JoinHostPort brackets an IPv6 host: http://[2001:db8::1]:80.
			_, _ = s.addURL(fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, strconv.Itoa(port))))
		}
	})
	flush()
	return err
}

// ---- nmap grepable (-oG) ----

func readNmapGrepable(r io.Reader, s *scanIngest) error {
	ports := 0
	err := scanLines(r, s, func(line string) {
		if !strings.HasPrefix(line, "Host: ") {
			return
		}
		rest := strings.TrimPrefix(line, "Host: ")
		head := rest
		tail := ""
		if i := strings.IndexByte(rest, '\t'); i >= 0 {
			head, tail = rest[:i], rest[i+1:]
		}
		fields := strings.Fields(head)
		if len(fields) == 0 {
			return
		}
		host := s.addHost(fields[0])
		if host == "" {
			return
		}
		s.Events++
		i := strings.Index(tail, "Ports: ")
		if i < 0 {
			return
		}
		for _, entry := range strings.Split(tail[i+len("Ports: "):], ", ") {
			f := strings.Split(entry, "/")
			if len(f) < 3 || f[1] != "open" {
				continue
			}
			port, perr := strconv.Atoi(f[0])
			if perr != nil {
				continue
			}
			svc := ""
			if len(f) > 4 {
				svc = f[4] // -oG fields: port/state/proto/rpc/service/...
			} else if len(f) > 3 {
				svc = f[3]
			}
			web := f[2] == "tcp" && (svc == "http" || svc == "https" || svc == "http-proxy" || strings.Contains(entry, "ssl/http"))
			need := portAssetNeed(host, svc)
			if web {
				need++
			}
			if need == 0 || s.reserve(need) {
				continue
			}
			if s.addPort(host, port, f[2], svc) == portAdmitted {
				ports++
				if web {
					scheme := "http"
					if svc == "https" || strings.Contains(entry, "ssl/http") {
						scheme = "https"
					}
					_, _ = s.addURL(fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, strconv.Itoa(port))))
				}
			}
		}
	})
	if ports > 0 {
		s.fact(fmt.Sprintf("nmap grepable: %d open port(s)", ports), map[string]any{"ports": ports})
	}
	return err
}

// ---- masscan ----

func readMasscan(r io.Reader, s *scanIngest) error {
	ports := 0
	type masscanPort struct {
		Port   int    `json:"port"`
		Proto  string `json:"proto"`
		Status string `json:"status"`
	}
	type masscanRec struct {
		IP    string        `json:"ip"`
		Ports []masscanPort `json:"ports"`
	}
	ingest := func(raw []byte) bool {
		var rec masscanRec
		if json.Unmarshal(raw, &rec) != nil {
			return false
		}
		invalid := false
		for _, p := range rec.Ports {
			if p.Status != "open" {
				continue // closed or filtered ports are intentionally ignored
			}
			switch s.addPort(rec.IP, p.Port, p.Proto, "") {
			case portAdmitted:
				ports++
			case portInvalid:
				invalid = true
			}
		}
		if invalid {
			s.skip("invalid_host_port")
		}
		return true
	}
	err := scanLines(r, s, func(line string) {
		if strings.HasPrefix(line, "#") {
			return
		}
		if strings.HasPrefix(line, "[") || line == "]" {
			// JSON array form: either the whole compact array on one line or
			// one object per line inside brackets. Decode the elements instead
			// of discarding every line that starts with '['.
			body := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(line, "[")), "]"))
			body = strings.TrimSuffix(body, ",")
			if body == "" {
				return
			}
			var arr []json.RawMessage
			if json.Unmarshal([]byte(strings.TrimSuffix(line, ",")), &arr) == nil {
				for _, raw := range arr {
					if !ingest(raw) {
						s.skip("invalid_json")
					}
				}
				return
			}
			if !ingest([]byte(body)) {
				s.skip("invalid_json")
			}
			return
		}
		// List form: open tcp 80 1.2.3.4 1699900000
		if f := strings.Fields(line); len(f) >= 4 && (f[0] == "open" || f[0] == "closed") {
			if f[0] != "open" {
				return
			}
			port, perr := strconv.Atoi(f[2])
			if perr != nil {
				s.skip("invalid_host_port")
				return
			}
			switch s.addPort(f[3], port, f[1], "") {
			case portAdmitted:
				ports++
			case portInvalid:
				s.skip("invalid_host_port")
			}
			return
		}
		// JSON array element (one object per line, trailing comma allowed).
		if !ingest([]byte(strings.TrimSuffix(line, ","))) {
			s.skip("invalid_json")
		}
	})
	if ports > 0 {
		s.fact(fmt.Sprintf("masscan: %d open port(s)", ports), map[string]any{"ports": ports})
	}
	return err
}

// ---- naabu ----

func readNaabu(r io.Reader, s *scanIngest) error {
	ports := 0
	err := scanLines(r, s, func(line string) {
		if strings.HasPrefix(line, "{") {
			var rec struct {
				Host string `json:"host"`
				IP   string `json:"ip"`
				Port int    `json:"port"`
			}
			if json.Unmarshal([]byte(line), &rec) != nil {
				s.skip("invalid_json")
				return
			}
			h := rec.Host
			if h == "" {
				h = rec.IP
			}
			switch s.addPort(h, rec.Port, "tcp", "") {
			case portAdmitted:
				ports++
			case portInvalid:
				s.skip("invalid_host_port")
			}
			return
		}
		h, p, ok := cutHostPort(line)
		if !ok {
			s.skip("invalid_host_port")
			return
		}
		switch s.addPort(h, p, "tcp", "") {
		case portAdmitted:
			ports++
		case portInvalid:
			s.skip("invalid_host_port")
		}
	})
	if ports > 0 {
		s.fact(fmt.Sprintf("naabu: %d open port(s)", ports), map[string]any{"ports": ports})
	}
	return err
}

// ---- dalfox ----

func readDalfox(r io.Reader, s *scanIngest) error {
	hits := 0
	err := scanLines(r, s, func(line string) {
		var rec struct {
			Type     string `json:"type"`
			URL      string `json:"url"`
			Data     string `json:"data"`
			Param    string `json:"param"`
			Payload  string `json:"payload"`
			Evidence string `json:"evidence"`
		}
		if strings.HasPrefix(line, "{") {
			if json.Unmarshal([]byte(line), &rec) != nil {
				s.skip("invalid_json")
				return
			}
			// Dalfox v3.2.4 emits vulnerability targets in "data" rather than "url".
			target := rec.URL
			if target == "" {
				target = rec.Data
			}
			if !strings.HasPrefix(strings.ToUpper(rec.Type), "V") || target == "" {
				return
			}
			u, host := scanURL(target)
			if u == "" {
				s.skip("invalid_url")
				return
			}
			// A hit emits its URL asset and its fact together.
			if s.reserve(2) {
				return
			}
			s.addURL(u)
			hits++
			s.fact("dalfox: possible XSS on "+host+"; unverified scanner result",
				map[string]any{"url": u, "param": rec.Param, "payload": rec.Payload, "evidence": rec.Evidence})
			return
		}
		if !strings.Contains(line, "[VULN]") && !strings.Contains(line, "[POC]") {
			return
		}
		for _, tok := range strings.Fields(line) {
			u, host := scanURL(tok)
			if u == "" {
				continue
			}
			if s.reserve(2) {
				return
			}
			s.addURL(u)
			hits++
			cleanTokens := strings.Fields(line)
			for i, ft := range cleanTokens {
				if strings.Contains(ft, "://") {
					cleanTokens[i] = stripUserinfo(ft)
				}
			}
			s.fact("dalfox: possible XSS on "+host+"; unverified scanner result",
				map[string]any{"url": u, "line": boundedRaw(strings.Join(cleanTokens, " "), 512)})
			return
		}
	})
	if hits > 0 {
		s.Events += hits
	}
	return err
}

// ---- sqlmap ----

// trimSQLMapPrefix removes sqlmap's optional log prefix ("[12:00:00]
// [INFO] testing URL ...") so dispatch sees the message itself. Only a
// timestamp or an upper-case level token is stripped; content brackets stay.
func trimSQLMapPrefix(line string) string {
	rest := strings.TrimSpace(line)
	for strings.HasPrefix(rest, "[") {
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			break
		}
		if !isSQLMapLogMeta(rest[1:end]) {
			break
		}
		rest = strings.TrimSpace(rest[end+1:])
	}
	return rest
}

func isSQLMapLogMeta(s string) bool {
	if len(s) == 8 && s[2] == ':' && s[5] == ':' {
		for i := 0; i < len(s); i++ {
			if i == 2 || i == 5 {
				continue
			}
			if s[i] < '0' || s[i] > '9' {
				return false
			}
		}
		return true
	}
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}

func readSQLMap(r io.Reader, s *scanIngest) error {
	const maxSQLMapTechniques = 16
	target, targetHost, param, typ, payload := "", "", "", "", ""
	var techniques []map[string]string
	pushTech := func() {
		if typ == "" && payload == "" {
			return
		}
		if len(techniques) < maxSQLMapTechniques {
			techniques = append(techniques, map[string]string{"type": typ, "payload": payload})
		}
	}
	flush := func() {
		defer func() { param, typ, payload, techniques = "", "", "", nil }()
		pushTech()
		if target == "" || param == "" {
			return
		}
		if s.reserve(2) {
			// A sqlmap report emits its fact and its target URL asset together;
			// the documented per-file cap covers both.
			return
		}
		// The summary carries only a validated token or a fixed label; the
		// raw type/payload stay in the detail map, bounded.
		firstType, firstPayload := "", ""
		if len(techniques) > 0 {
			firstType = techniques[0]["type"]
			firstPayload = techniques[0]["payload"]
		}
		summaryType := bbotToken(firstType)
		if summaryType == "" {
			summaryType = "reported injection"
		}
		detail := map[string]any{"target": stripUserinfo(target), "parameter": param, "type": firstType, "payload": firstPayload}
		if len(techniques) > 1 {
			detail["techniques"] = techniques
		}
		s.fact("sqlmap: parameter "+param+" on "+targetHost+" reported "+summaryType+"; unverified scanner result", detail)
		_, _ = s.addURL(target)
		s.Events++
	}
	err := scanLines(r, s, func(line string) {
		clean := trimSQLMapPrefix(line)
		switch {
		case strings.HasPrefix(clean, "testing URL '"):
			flush()
			target, targetHost = "", ""
			if u := strings.Trim(strings.TrimPrefix(clean, "testing URL '"), "'"); scanHostOf(u) != "" {
				target = u
				// The summary carries only the validated host: the URL path is
				// target text and stays in the quoted detail.
				targetHost = scanHostOf(u)
			}
		case strings.HasPrefix(clean, "Parameter: "):
			flush()
			if f := strings.Fields(strings.TrimPrefix(clean, "Parameter: ")); len(f) > 0 {
				param = bbotToken(f[0])
			}
		case strings.HasPrefix(clean, "Type: "):
			pushTech()
			typ = boundedRaw(strings.TrimPrefix(clean, "Type: "), 256)
			payload = ""
		case strings.HasPrefix(clean, "Payload: "):
			payload = boundedRaw(strings.TrimPrefix(clean, "Payload: "), 512)
		}
	})
	flush()
	return err
}

// ---- Burp XML export ----

type burpIssue struct {
	Name       string `xml:"name"`
	Host       string `xml:"host"`
	Location   string `xml:"location"`
	Severity   string `xml:"severity"`
	Confidence string `xml:"confidence"`
	Detail     string `xml:"issueDetail"`
}

func readBurpXML(r io.Reader, s *scanIngest) error {
	dec := xml.NewDecoder(r)
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "issue" {
			continue
		}
		var issue burpIssue
		if err := dec.DecodeElement(&issue, &se); err != nil {
			return err
		}
		host := scanHostOf(issue.Host)
		if host == "" {
			s.skip("burp_issue_without_host")
			continue
		}
		// A report emits its host asset, an optional URL asset and its fact.
		u, _ := scanURL(issue.Host + issue.Location)
		need := 2
		if u != "" {
			need = 3
		}
		if s.reserve(need) {
			continue
		}
		s.addHost(host)
		if u != "" {
			s.addURL(u)
		}
		s.Events++
		s.fact("burp: "+bbotToken(issue.Name)+" ("+bbotToken(issue.Severity)+") on "+host+"; unverified scanner result",
			map[string]any{"name": issue.Name, "host": stripUserinfo(issue.Host), "location": stripUserinfo(issue.Location), "confidence": issue.Confidence, "detail": issue.Detail})
	}
}

// ---- generic line / CSV ----

func readGenericLines(r io.Reader, s *scanIngest) error {
	hosts, urls := 0, 0
	err := scanLines(r, s, func(line string) {
		if strings.HasPrefix(line, "#") || s.full() {
			return
		}
		if u, _ := s.addURL(line); u != "" {
			urls++
			s.Events++
			return
		}
		if h, p, ok := cutHostPort(line); ok {
			switch s.addPort(h, p, "tcp", "") {
			case portAdmitted:
				hosts++
				s.Events++
			case portInvalid:
				s.skip("invalid_host_port")
			}
			return
		}
		if h := scanHostToken(line); h != "" {
			if s.addHost(h) != "" {
				hosts++
				s.Events++
			}
			return
		}
		s.skip("unrecognized_line")
	})
	if hosts+urls > 0 {
		s.fact(fmt.Sprintf("generic scan list: %d host(s), %d URL(s)", hosts, urls),
			map[string]any{"hosts": hosts, "urls": urls})
	}
	return err
}

func readGenericCSV(r io.Reader, s *scanIngest) error {
	const maxCSVFields = 256
	hosts, urls := 0, 0
	err := scanLines(r, s, func(line string) {
		if strings.Count(line, ",") >= maxCSVFields {
			s.skip("oversized_csv_record")
			return
		}
		cr := csv.NewReader(strings.NewReader(line))
		cr.FieldsPerRecord = -1
		cr.LazyQuotes = true
		row, rerr := cr.Read()
		if rerr != nil {
			s.skip("invalid_csv_record")
			return
		}
		for _, field := range row {
			field = strings.TrimSpace(field)
			if field == "" || field == "-" || s.full() {
				continue
			}
			if u, _ := s.addURL(field); u != "" {
				urls++
				s.Events++
				continue
			}
			if h, p, ok := cutHostPort(field); ok {
				switch s.addPort(h, p, "tcp", "") {
				case portAdmitted:
					hosts++
					s.Events++
				case portInvalid:
					s.skip("invalid_host_port")
				}
				continue
			}
			if h := scanHostToken(field); h != "" {
				if s.addHost(h) != "" {
					hosts++
					s.Events++
				}
			}
		}
	})
	if hosts+urls > 0 {
		s.fact(fmt.Sprintf("generic CSV: %d host(s), %d URL(s)", hosts, urls),
			map[string]any{"hosts": hosts, "urls": urls})
	}
	return err
}

// detectScanFormat guesses a scanner format from the first bytes and the file
// extension. Unknown text falls back to generic-lines, comma-heavy text to
// generic-csv, so "auto" always yields a working reader.
func detectScanFormat(head []byte, path string) string {
	text := strings.TrimSpace(string(head))
	// Inspect beyond leading metadata: grepable nmap starts with a Status
	// line and masscan with a # comment, neither of which names the format.
	first := ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "Status:") ||
			(strings.HasPrefix(line, "Host: ") && strings.Contains(line, "Status:") && !strings.Contains(line, "Ports:")) {
			continue
		}
		first = line
		break
	}
	if first == "" {
		first = text
		if i := strings.IndexByte(first, '\n'); i >= 0 {
			first = first[:i]
		}
	}
	switch {
	case strings.Contains(text, "<nmaprun"), strings.HasPrefix(text, "<?xml") && strings.Contains(text, "<nmaprun"):
		return "nmap-xml"
	case strings.Contains(text, "<issues") || strings.Contains(text, "<issue>"):
		return "burp-xml"
	case strings.HasPrefix(first, "Nmap scan report"):
		return "nmap-normal"
	case strings.HasPrefix(first, "Host: ") && strings.Contains(first, "Ports:"):
		return "nmap-grepable"
	case strings.HasPrefix(first, "open tcp") || strings.HasPrefix(first, "open udp"):
		return "masscan"
	case strings.Contains(first, "[VULN]") || strings.Contains(first, "[POC]"):
		return "dalfox"
	case strings.HasPrefix(first, "["):
		// A timestamped or leveled SQLMap log line ("[12:00:00] [INFO] ...")
		// starts with '[' but is not a JSON array.
		if trimSQLMapPrefix(first) != first {
			return "sqlmap"
		}
		return "masscan" // JSON array form; per-object lines are parsed
	case strings.HasPrefix(first, "{"):
		switch {
		case strings.Contains(first, `"template-id"`):
			return "nuclei-jsonl"
		case strings.Contains(text, `"results"`) && strings.Contains(text, `"input"`):
			// ffuf wraps its records in a document whose first line is only
			// "{", so inspect the whole bounded head, not just line one.
			return "ffuf-json"
		case strings.Contains(strings.ReplaceAll(first, " ", ""), `"type":"V"`):
			return "dalfox"
		// HTTP fields win over the generic port: httpx declares port as a
		// string, so a naabu-first check would discard its records as invalid.
		case strings.Contains(first, `"url"`) || strings.Contains(first, `"status_code"`):
			return "httpx-jsonl"
		case strings.Contains(first, `"port"`):
			return "naabu"
		default:
			return "nuclei-jsonl"
		}
	case strings.Contains(first, "[VULN]") || strings.Contains(first, "[POC]"):
		return "dalfox"
	case strings.Contains(first, "testing URL '") || strings.Contains(first, "sqlmap"):
		return "sqlmap"
	case strings.Contains(first, "://"):
		// A .csv row can embed a URL; the extension still decides the format.
		// Route non-CSV URL-first lists to generic-lines so host:port or bare IP
		// lines appearing past the initial peek window are still accepted.
		if strings.EqualFold(filepath.Ext(path), ".csv") {
			return "generic-csv"
		}
		return "generic-lines"
	}
	if strings.EqualFold(filepath.Ext(path), ".csv") || strings.Count(first, ",") >= 2 {
		return "generic-csv"
	}
	if _, _, ok := cutHostPort(first); ok {
		allEndpoints := true
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if _, _, ok := cutHostPort(line); !ok {
				allEndpoints = false
				break
			}
		}
		if allEndpoints {
			return "naabu"
		}
	}
	return "generic-lines"
}
