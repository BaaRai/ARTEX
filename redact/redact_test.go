package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

// Fixture values, built at run time so no scanner mistakes this file for a
// leak.
var (
	jwt      = "eyJ" + strings.Repeat("hbGciOiJIUzI1", 2) + ".eyJ" + strings.Repeat("zdWIiOiIx", 2) + "." + strings.Repeat("SflKxwRJ", 3)
	ghToken  = "ghp_" + strings.Repeat("A1b2C3d4E5", 4)
	awsKey   = "AKIA" + strings.Repeat("Q7ZX", 4)
	random   = "q8Vt3ZpL0xR7mN2bK9wY4cF6hJ1sD5gA" // 32 chars, mixed, no repeats
	driverTk = "artexdrv_" + strings.Repeat("0123456789abcdef", 4)
)

func TestTextMasksCredentialShapes(t *testing.T) {
	cases := []struct {
		name, in, secret, keep string
	}{
		{"url userinfo", "curl https://alice:pw-Secret-1@host.example/x", "pw-Secret-1", "https://[redacted]@host.example/x"},
		{"authorization header", `curl -H 'Authorization: Bearer abcdef123456' https://h/ ; echo next`, "abcdef123456", "; echo next"},
		{"basic header", "Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA==", "Authorization"},
		{"api key header", `-H "X-Api-Key: k3yv4lu3zz" -d x`, "k3yv4lu3zz", "-d x"},
		{"cookie header", "Cookie: session=abc123xyz; theme=dark", "abc123xyz", "Cookie: session="},
		{"set-cookie", "Set-Cookie: PHPSESSID=qwerty987; Path=/", "qwerty987", "Set-Cookie: PHPSESSID="},
		{"bearer word", "token is bearer zzzzzzzzzzzz9", "zzzzzzzzzzzz9", "token"},
		{"curl -u", "curl -u admin:hunter2pass https://h/", "hunter2pass", "https://h/"},
		{"password option", "mysql --password s3cr3tpass -h db", "s3cr3tpass", "-h db"},
		{"sshpass", "sshpass -p 'p@ssw0rd!' ssh u@h", "p@ssw0rd!", "ssh u@h"},
		{"jwt", "got " + jwt + " back", jwt, "got "},
		{"github token", "export GH=" + ghToken, ghToken, "export GH="},
		{"aws key", "id " + awsKey, awsKey, "id "},
		{"driver token", "X: " + driverTk, driverTk, "X: "},
		{"key=value", "db_password=Tr0ub4dor&x=1", "Tr0ub4dor", "x=1"},
		{"json pair in text", `{"api_key": "abcd-efgh-ijkl", "user": "bob"}`, "abcd-efgh-ijkl", `"user": "bob"`},
		{"random run", "key " + random + " end", random, " end"},
		{"private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\nafter", "MIIEow", "after"},
	}
	for _, c := range cases {
		out := Text(c.in)
		if strings.Contains(out, c.secret) || !strings.Contains(out, Mark) || !strings.Contains(out, c.keep) {
			t.Errorf("%s: %q -> %q (secret %q must go, %q must stay)", c.name, c.in, out, c.secret, c.keep)
		}
	}
}

func TestTextKeepsOrdinaryText(t *testing.T) {
	for _, in := range []string{
		"echo driver",
		"nmap -sV -p 80,443 scanme.example",
		"sha256 " + strings.Repeat("9f86d081884c7d65", 4), // hex digest: no upper case
		"id 123e4567-e89b-12d3-a456-426614174000",
		"/usr/lib/x86_64-linux-gnu/libc.so.6",
		"HTTP/1.1 200 OK\nContent-Type: text/html",
		"call driver_0123456789abcdef01234567",
	} {
		if out := Text(in); out != in {
			t.Errorf("%q changed to %q", in, out)
		}
	}
}

func TestKnownValues(t *testing.T) {
	m := New("Summer2026!x", "abc", "  ")
	out := m.Text("login with Summer2026!x and abc, not abcd")
	if out != "login with "+Mark+" and "+Mark+", not abcd" {
		t.Fatalf("known values: %q", out)
	}
}

func TestJSONMasksBySecretKeyAndKeepsOrder(t *testing.T) {
	in := `{"url":"https://u:pw-123456@h/","headers":{"Authorization":"Bearer q1w2e3r4t5y6","Accept":"*/*"},` +
		`"password":"Hunter2Hunter2","n":3,"creds":[{"token":"t0k3nv4lu3","ok":true}],"auth":{"password":"x1y2z3w4v5","b":7},"client_secret":42,"empty_token":"","note":null}`
	out := JSON([]byte(in))
	if !json.Valid(out) {
		t.Fatalf("not JSON: %s", out)
	}
	for _, s := range []string{"pw-123456", "q1w2e3r4t5y6", "Hunter2Hunter2", "t0k3nv4lu3", "x1y2z3w4v5"} {
		if strings.Contains(string(out), s) {
			t.Errorf("%q kept in %s", s, out)
		}
	}
	keys := []string{`"url"`, `"headers"`, `"Accept":"*/*"`, `"password"`, `"n":3`, `"creds"`, `"ok":true`, `"auth"`, `"b":"[redacted]"`, `"client_secret":"[redacted]"`, `"empty_token":""`, `"note":null`}
	last := -1
	for _, k := range keys {
		i := strings.Index(string(out), k)
		if i <= last {
			t.Fatalf("key %s missing or out of order in %s", k, out)
		}
		last = i
	}
}

// Everything nested under a secret-named key keeps that key's policy, in
// objects and arrays at any depth: strings and numbers are replaced, keys,
// booleans and nulls are kept. The policy ends where the container ends.
func TestJSONNestedUnderSecretKey(t *testing.T) {
	in := `{"token":{"value":"v4lu3one","meta":{"kid":"k1d-two","exp":12345,"ok":true,"n":null}},` +
		`"passwords":["plainpw1",["deep-pw2",{"x":"deep-pw3"}],76543],` +
		`"list":[{"secret":{"a":["s3cr3t-four"]}},"plain-item"],"after":"visible","count":9}`
	out := string(New().JSON([]byte(in)))
	if !json.Valid([]byte(out)) {
		t.Fatalf("not JSON: %s", out)
	}
	for _, s := range []string{"v4lu3one", "k1d-two", "12345", "plainpw1", "deep-pw2", "deep-pw3", "76543", "s3cr3t-four"} {
		if strings.Contains(out, s) {
			t.Errorf("%q kept in %s", s, out)
		}
	}
	keys := []string{`"token":{"value":"[redacted]"`, `"meta":{"kid":"[redacted]"`, `"exp":"[redacted]"`, `"ok":true`, `"n":null`,
		`"passwords":["[redacted]",["[redacted]",{"x":"[redacted]"}],"[redacted]"]`, `"list":[{"secret":{"a":["[redacted]"]}},"plain-item"]`,
		`"after":"visible"`, `"count":9`}
	last := -1
	for _, k := range keys {
		i := strings.Index(out, k)
		if i <= last {
			t.Fatalf("%s missing or out of order in %s", k, out)
		}
		last = i
	}
}

// Log masks known values and the shapes, and refuses a text it cannot vouch
// for: no masker, or a known value too short to mask still in it.
func TestLog(t *testing.T) {
	if _, ok := (*Masker)(nil).Log("pq: password authentication failed"); ok {
		t.Fatal("a nil masker vouched for a text")
	}
	m := New("plainlongpw", "qZjw")
	if out, ok := m.Log("login with plainlongpw failed: " + jwt); !ok || strings.Contains(out, "plainlongpw") || strings.Contains(out, jwt) || !strings.Contains(out, "login with [redacted] failed") {
		t.Fatalf("known value: %q %v", out, ok)
	}
	if out, ok := m.Log("auth failed for qZjw"); ok || out != "" {
		t.Fatalf("short known value logged: %q %v", out, ok)
	}
	if out, ok := m.Log("connection refused"); !ok || out != "connection refused" {
		t.Fatalf("ordinary text: %q %v", out, ok)
	}
	// A known value that Mark contains cannot be masked: a text that holds
	// Mark after masking is refused.
	if _, ok := New("redacted").Log("token=abcdefgh1"); ok {
		t.Fatal("a value inside the mark was vouched for")
	}
}

// A short known value is masked as a word of its own and kept inside a longer
// one, and masking it never hides a word the credential shapes key on.
func TestShortKnownValues(t *testing.T) {
	m := New("qZjw", "token", "!x1", "redacted")
	for in, want := range map[string]string{
		"login qZjw":            "login [redacted]",
		"-p'qZjw' x:qZjw@h":     "-p'[redacted]' x:[redacted]@h",
		"aqZjw qZjw2 qZjw_":     "aqZjw qZjw2 qZjw_",
		"é qZjwé":               "é qZjwé",
		"token=abcdefgh1":       "[redacted]=[redacted]",
		"pw !x1, !x12":          "pw [redacted], !x12",
		"password=abcdefgh1 ok": "password=[redacted] ok",
	} {
		if got := m.Text(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

// Known values are masked as JSON keys and numbers too. The key as sent still
// decides whether its value is a secret, and two masked keys stay apart.
func TestJSONKnownKeysAndNumbers(t *testing.T) {
	m := New("correct horse", "48291375", "4711")
	in := `{"correct horse":1,"n":48291375,"pin":4711,"port":4712,"correct horse x":{"password":"abc"},"password":"hunter2"}`
	want := `{"[redacted]":1,"n":"[redacted]","pin":"[redacted]","port":4712,"[redacted] x#2":{"password":"[redacted]"},"password":"[redacted]"}`
	if got := string(m.JSON([]byte(in))); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestJSONInvalidAndOversized(t *testing.T) {
	out := JSON([]byte(`{"command":"echo password=abcdefg`))
	var s string
	if json.Unmarshal(out, &s) != nil || strings.Contains(s, "abcdefg") {
		t.Fatalf("invalid input: %s", out)
	}
	long := strings.Repeat("a", 20*1024)
	out = JSON([]byte(`{"command":"` + long + `"}`))
	if !json.Valid(out) || len(out) > stringLimit+200 || !strings.Contains(string(out), "cut for the record") {
		t.Fatalf("long string: %d bytes", len(out))
	}
	many := make([]string, 10)
	for i := range many {
		many[i] = `"k` + string(rune('a'+i)) + `":"` + long + `"`
	}
	out = JSON([]byte("{" + strings.Join(many, ",") + "}"))
	if !json.Valid(out) || len(out) > RecordLimit || !strings.Contains(string(out), "artex_record_cut") {
		t.Fatalf("oversized document: %d bytes", len(out))
	}
}

func TestOutputAndCap(t *testing.T) {
	out := New().Output(`{"accounts":[{"domain":"h","username":"bob","password":"Pa55word!!"}]}`)
	if strings.Contains(out, "Pa55word!!") || !json.Valid([]byte(out)) || !strings.Contains(out, `"username":"bob"`) {
		t.Fatalf("json output: %s", out)
	}
	// list_task_credentials answers under "credentials": all of it is masked.
	out = New().Output(`{"credentials":[{"domain":"h","username":"bob","password":"Pa55word!!"}]}`)
	if strings.Contains(out, "Pa55word!!") || strings.Contains(out, "bob") || !json.Valid([]byte(out)) || !strings.Contains(out, `"username":"[redacted]"`) {
		t.Fatalf("json output under credentials: %s", out)
	}
	big := strings.Repeat("é", RecordLimit)
	c := New().Output(big)
	if len(c) > RecordLimit || !strings.Contains(c, "cut for the record") || !strings.HasPrefix(c, "é") {
		t.Fatalf("cap: %d bytes", len(c))
	}
	if Cap("short", 10) != "short" {
		t.Fatal("cap changed a short text")
	}
}
