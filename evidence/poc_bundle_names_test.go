package evidence

import (
	"bytes"
	"mime/multipart"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Values of nested form names and of key headers are parameters in the bundle,
// wherever the request carries them.
func TestPoCBundleNestedFieldAndKeyHeaderNames(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)
	fields := []string{
		"user[password]", "auth[token]", "payload[api_key]", "user[credentials][pin]", "accounts[0][secret_key]",
		"tokens[]", "user[new-password]", "app[privateKey]", "session[value]", "login[pwd",
	}
	value := func(i int) string { return "plain value " + string(rune('a'+i)) + " 7q" }
	pairs := func(name func(string) string) string {
		out := []string{"page[number]=2", "filter[status]=open"}
		for i, f := range fields {
			out = append(out, name(f)+"="+url.QueryEscape(value(i)))
		}
		return strings.Join(out, "&")
	}
	raw := func(s string) string { return s }
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	_ = mw.SetBoundary("names")
	_ = mw.WriteField("filter[status]", "open")
	for i, f := range fields {
		_ = mw.WriteField(f, value(i))
	}
	_ = mw.Close()
	var secrets []string
	for i := range fields {
		secrets = append(secrets, value(i), url.QueryEscape(value(i)))
	}

	const formType, head = "application/x-www-form-urlencoded", "Host: names.example.test\r\n"
	for i, tc := range []struct{ name, query, contentType, body string }{
		{"query", pairs(raw), "", ""},
		{"escaped query", pairs(url.QueryEscape), "", ""},
		{"form", "", formType, pairs(raw)},
		{"escaped form", "", formType, pairs(url.QueryEscape)},
		{"multipart", "", "multipart/form-data; boundary=names", form.String()},
	} {
		target, headers := "/items", head
		if tc.query != "" {
			target += "?" + tc.query
		}
		if tc.contentType != "" {
			headers += "Content-Type: " + tc.contentType + "\r\n"
		}
		id := int64(900 + i)
		binding := makePoCBinding(t, dir, id, 1, "proof", "POST", "https://names.example.test"+target,
			"POST "+target+" HTTP/1.1\r\n"+headers+"\r\n", "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n", 200, "text/plain", []byte(tc.body), []byte("ok"))
		bundle, err := BuildPoCBundle(&db.DBFinding{ID: id, Name: tc.name, Severity: "high", TrafficBindings: []db.FindingTrafficBinding{binding}}, store, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		assertNoSecretInBundleArtifacts(t, tc.name, bundle, secrets...)
		step := bundle.Steps[0]
		if step.NonReplayable || len(bundle.Parameters) != len(fields) {
			t.Errorf("%s: non-replayable = %v, %d parameters, want %d: %+v", tc.name, step.NonReplayable, len(bundle.Parameters), len(fields), step)
		}
		if sent, err := url.QueryUnescape(step.Path + step.BodyText); err != nil || !strings.Contains(sent, "filter[status]") || !strings.Contains(sent, "open") {
			t.Errorf("%s: the ordinary field is gone: %q (%v)", tc.name, sent, err)
		}
	}
}

// The same names in a form without its media type, and in the text of a finding.
func TestPoCBundleNestedFieldNamesInText(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)
	for i, body := range []string{"user[name]=eve&user[password]=plain-7q&auth[token]=plain-8q", "user[password]=plain-7q[x]&auth[token]=plain-8q"} {
		for j, contentType := range []string{"", "Content-Type: text/plain\r\n"} {
			id := int64(920 + 2*i + j)
			binding := makePoCBinding(t, dir, id, 1, "proof", "POST", "https://names.example.test/login",
				"POST /login HTTP/1.1\r\nHost: names.example.test\r\n"+contentType+"\r\n", "HTTP/1.1 200 OK\r\n\r\n", 200, "text/plain", []byte(body), []byte("ok"))
			bundle, err := BuildPoCBundle(&db.DBFinding{
				ID: id, Name: "text", Severity: "high", Summary: "sent user[password]=plain-7q",
				TrafficBindings: []db.FindingTrafficBinding{binding},
			}, store, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			assertNoSecretInBundleArtifacts(t, body, bundle, "plain-7q", "plain-8q")
			if bundle.Steps[0].NonReplayable || len(bundle.Parameters) != 2 {
				t.Errorf("%q: step %+v, %d parameters, want 2", body, bundle.Steps[0], len(bundle.Parameters))
			}
		}
	}
}

func TestPoCBundleKeyHeaderNames(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)
	keys := []string{
		"X-Access-Key", "X-AccessKey", "Access_Key", "X-Private-Key", "PrivateKey", "X_Api_Key", "Api_Key", "X-Secret-Key", "X_SecretKey",
		"X-Signing-Key", "X-Master-Key", "X-Encryption-Key", "X-Subscription-Key", "X-Passphrase", "X-User-Pwd", "X-Sync-Access-Key-Id",
	}
	ordinary := []string{"X-Request-Id", "Idempotency-Key", "X-Cache-Key", "X-Partition-Key", "X-Passenger", "X-Page"}
	head, secrets := "GET /keys HTTP/1.1\r\nHost: names.example.test\r\n", []string{}
	for i, name := range keys {
		secrets = append(secrets, "plain-"+string(rune('a'+i))+"-7q")
		head += name + ": " + secrets[i] + "\r\n"
	}
	for _, name := range ordinary {
		head += name + ": ordinary-" + name + "\r\n"
	}
	binding := makePoCBinding(t, dir, 940, 1, "proof", "GET", "https://names.example.test/keys", head+"\r\n", "HTTP/1.1 200 OK\r\n\r\n", 200, "text/plain", nil, []byte("ok"))
	bundle, err := BuildPoCBundle(&db.DBFinding{ID: 940, Name: "keys", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{binding}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecretInBundleArtifacts(t, "key headers", bundle, secrets...)
	sent := map[string]PoCHeader{}
	for _, h := range bundle.Steps[0].Headers {
		sent[h.Name] = h
	}
	for _, name := range keys {
		if !sent[name].Parameterized {
			t.Errorf("header %s is not a parameter: %+v", name, sent[name])
		}
	}
	for _, name := range ordinary {
		if sent[name].Value != "ordinary-"+name {
			t.Errorf("ordinary header %s = %+v", name, sent[name])
		}
	}
}

func TestNestedFieldNames(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"user[password]": true, "auth[token]": true, "payload[api_key]": true, "a[b][0][clientSecret]": true, "password[]": true, "[password]": true,
		"user[name]": false, "items[0][id]": false, "page[next_token]": false, "page[nextToken]": false, "limits[maxTokens]": false, "rules[passwordPolicy]": false, "[]": false,
	} {
		if got := isSensitiveFieldName(name); got != want {
			t.Errorf("isSensitiveFieldName(%q) = %v, want %v", name, got, want)
		}
	}
	for body, want := range map[string]bool{
		"user[name]=eve&page=2": true, "a=1": true, "items=[1,2]": false, `a[0]="x"`: false, `a[0]=\x41`: false, "a b[c]=1": false, "user[name]": false,
	} {
		if got := looksLikeFormBody(body); got != want {
			t.Errorf("looksLikeFormBody(%q) = %v, want %v", body, got, want)
		}
	}
}
