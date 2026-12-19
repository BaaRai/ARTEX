package agent

import (
	"encoding/xml"
	"errors"
	"io"
	"testing"
)

const burpFixture = `<?xml version="1.0"?>
<issues burpVersion="2024">
<issue>
  <serialNumber>1</serialNumber>
  <name>SQL injection</name>
  <host>https://app.example.com</host>
  <location>/login</location>
  <severity>High</severity>
  <confidence>Certain</confidence>
  <issueDetail>error in SQL syntax</issueDetail>
</issue>
</issues>`

// Each newly supported scanner format yields assets/facts and never leaks
// target text into a summary (H4).
func TestScanIngestNewFormats(t *testing.T) {
	cases := []struct {
		format    string
		content   string
		wantHosts int
		wantPorts int
		wantFacts bool
	}{
		{"nmap-normal", "Nmap scan report for scan.example.com (198.51.100.20)\nHost is up (0.0010s latency).\nPORT   STATE SERVICE VERSION\n22/tcp open  ssh     OpenSSH 9.6\n80/tcp open  http    nginx 1.18\n443/tcp open  ssl/http nginx\n", 1, 3, true},
		{"nmap-grepable", "Host: 198.51.100.9 (g.example.com)\tStatus: Up\nHost: 198.51.100.9 (g.example.com)\tPorts: 80/open/tcp//http//nginx/, 22/open/tcp//ssh//OpenSSH/\n", 1, 2, true},
		{"masscan", "#masscan\nopen tcp 443 198.51.100.10 1700000000\n", 1, 1, true},
		{"naabu", "198.51.100.11:8080\n{\"host\":\"api.example.com\",\"port\":8443}\n", 2, 2, true},
		{"subfinder", "a.example.com\nb.example.com\n", 2, 0, true},
		{"amass", "c.example.com\n", 1, 0, true},
		{"katana", "https://app.example.com/a\nhttps://app.example.com/b\n", 1, 0, true},
		{"dalfox", `{"type":"V","url":"https://app.example.com/s?q=1","param":"q","payload":"<script>","evidence":"x"}` + "\n", 1, 0, true},
		{"sqlmap", "testing URL 'http://app.example.com/item?id=1'\nParameter: id (GET)\nType: boolean-based blind\nPayload: 1 AND 1=1\n", 1, 0, true},
		{"burp-xml", burpFixture, 1, 0, true},
		{"generic-lines", "198.51.100.12\n198.51.100.13:22\nhttps://svc.example.com/x\n", 3, 1, true},
		{"generic-csv", "name,value\nfirst,198.51.100.14:80\nsecond,https://svc.example.com/x\n", 2, 1, true},
	}
	for _, tc := range cases {
		t.Run(tc.format, func(t *testing.T) {
			s := parseScan(t, tc.format, tc.content)
			checkScanFacts(t, s)
			if len(s.hosts) != tc.wantHosts {
				t.Fatalf("hosts = %v, want %d", s.hosts, tc.wantHosts)
			}
			if s.Ports != tc.wantPorts {
				t.Fatalf("ports = %d, want %d", s.Ports, tc.wantPorts)
			}
			if tc.wantFacts && len(s.Facts) == 0 {
				t.Fatal("no fact recorded")
			}
		})
	}
}

func TestDetectScanFormat(t *testing.T) {
	for _, tc := range []struct{ head, path, want string }{
		{`<?xml version="1.0"?><nmaprun>`, "x.xml", "nmap-xml"},
		{`<?xml version="1.0"?><issues><issue>`, "burp.xml", "burp-xml"},
		{"Nmap scan report for x", "x.txt", "nmap-normal"},
		{"Host: 1.2.3.4 (x)\tPorts: 80/open/tcp//http//", "x.gnmap", "nmap-grepable"},
		{"open tcp 80 1.2.3.4", "x.txt", "masscan"},
		{`{"template-id":"x"}`, "n.jsonl", "nuclei-jsonl"},
		{"1.2.3.4:80", "x.txt", "naabu"},
		{"https://a.example/x", "x.txt", "katana"},
		{"a.example.com", "x.txt", "generic-lines"},
		{"a,b,c\nd,e,f", "x.csv", "generic-csv"},
	} {
		if got := detectScanFormat([]byte(tc.head), tc.path); got != tc.want {
			t.Errorf("detectScanFormat(%q, %q) = %q, want %q", tc.head, tc.path, got, tc.want)
		}
	}
}

func TestIsTruncatedScanError(t *testing.T) {
	if !isTruncatedScanError(io.ErrUnexpectedEOF) {
		t.Fatal("io.ErrUnexpectedEOF is a truncation")
	}
	if !isTruncatedScanError(&xml.SyntaxError{Msg: "unexpected EOF"}) {
		t.Fatal("xml unexpected EOF is a truncation")
	}
	if isTruncatedScanError(errors.New("malformed document")) {
		t.Fatal("a complete malformed file is not a truncation")
	}
	if isTruncatedScanError(nil) {
		t.Fatal("nil is not a truncation")
	}
}

func TestScanIngestSkipReasons(t *testing.T) {
	s := parseScan(t, "nuclei-jsonl", "not json\n{\"template-id\":\"\"}\n")
	if s.Skipped != 2 || s.SkipReasons["unparsed_record"] != 2 {
		t.Fatalf("skipped=%d reasons=%+v", s.Skipped, s.SkipReasons)
	}
}
