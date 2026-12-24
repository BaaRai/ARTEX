package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

func cite(role, rawURL string, status int, body string, headers ...string) citedExchange {
	x := citedExchange{role: role, AccessExchange: traffic.AccessExchange{ID: "x-1", Method: "GET", URL: rawURL,
		Answer: traffic.AccessAnswer{Status: status, Body: []byte(body), Whole: true}}}
	for i := 0; i+1 < len(headers); i += 2 {
		h := traffic.HARHeader{Name: headers[i], Value: headers[i+1]}
		if name, ok := strings.CutPrefix(h.Name, "req:"); ok {
			h.Name = name
			x.Headers = append(x.Headers, h)
		} else {
			x.Answer.Headers = append(x.Answer.Headers, h)
		}
	}
	return x
}

func TestImpactOracle(t *testing.T) {
	const at = "https://app.test/go?next=x"
	const ok, doubt, refuse = "ok", "doubt", "refuse"
	for _, tc := range []struct {
		name, class, want string
		cited             []citedExchange
	}{
		{"redirect to another host", "Open Redirect", ok, []citedExchange{cite("proof", at, 302, "", "location", "https://evil.test/")}},
		{"scheme-relative", "open_redirect", ok, []citedExchange{cite("proof", at, 302, "", "Location", "//evil.test")}},
		{"backslashes", "CWE-601", ok, []citedExchange{cite("proof", at, 302, "", "Location", `/\evil.test`)}},
		{"more slashes", "CWE-601", ok, []citedExchange{cite("proof", at, 302, "", "Location", "////evil.test")}},
		{"tab in the slashes", "CWE-601", ok, []citedExchange{cite("proof", at, 302, "", "Location", "/\t/evil.test")}},
		{"user info", "open-redirect", ok, []citedExchange{cite("proof", at, 302, "", "Location", "https://app.test@evil.test/")}},
		{"scheme without slashes", "open-redirect", ok, []citedExchange{cite("proof", at, 302, "", "Location", "https:evil.test")}},
		{"script scheme", "open-redirect", ok, []citedExchange{cite("proof", at, 302, "", "Location", "javascript:alert(1)")}},
		{"refresh header", "open redirect", ok, []citedExchange{cite("proof", at, 200, "", "Refresh", "0;url=https://evil.test")}},
		{"redirect in the page", "open redirect", ok, []citedExchange{cite("proof", at, 200, `<META http-equiv="Refresh" content="0;url=//evil.test">`)}},
		{"script on an error page", "open redirect", ok, []citedExchange{cite("proof", at, 404, `<script src=/r.js>`)}},
		{"second hop", "open redirect", ok, []citedExchange{cite("proof", at, 302, "", "Location", "/next"), cite("proof", at, 302, "", "Location", "https://evil.test")}},
		{"same host", "Open Redirect", refuse, []citedExchange{cite("proof", at, 302, "", "Location", "https://APP.test/evil.test")}},
		{"same host with a final dot", "Open Redirect", refuse, []citedExchange{cite("proof", at, 302, "", "Location", "https://app.test./x")}},
		{"relative", "Open Redirect", refuse, []citedExchange{cite("", at, 302, "", "Location", "/home?u=https://evil.test")}},
		{"tab in a path of the site", "Open Redirect", refuse, []citedExchange{cite("proof", at, 302, "", "Location", "/ho\tme")}},
		{"script behind a redirect", "Open Redirect", refuse, []citedExchange{cite("proof", at, 302, "<script>location='//evil.test'</script>", "Location", "/home")}},
		{"script of a redirect without a target", "Open Redirect", ok, []citedExchange{cite("proof", at, 302, "<script>location='//evil.test'</script>")}},
		{"no location", "Open Redirect", refuse, []citedExchange{cite("proof", at, 302, "moved")}},
		{"rejected", "Open Redirect", refuse, []citedExchange{cite("proof", at, 400, "bad next")}},
		{"empty page", "Open Redirect", refuse, []citedExchange{cite("proof", at, 200, " \n")}},
		{"proof outweighs supporting", "Open Redirect", refuse, []citedExchange{cite("proof", at, 302, "", "Location", "/"), cite("supporting", at, 302, "", "Location", "https://evil.test")}},
		{"plain page", "Open Redirect", doubt, []citedExchange{cite("proof", at, 200, "you are leaving")}},
		{"only a baseline", "Open Redirect", doubt, []citedExchange{cite("baseline", at, 302, "", "Location", "/")}},

		{"page with a payload", "Reflected XSS", ok, []citedExchange{cite("proof", at, 200, "<svg onload=alert(1)>")}},
		{"stored, then shown", "stored_xss", ok, []citedExchange{cite("proof", at, 302, "", "Location", "/list"), cite("verification", at, 200, "<svg>")}},
		{"error page", "xss", ok, []citedExchange{cite("proof", at, 500, "<svg>")}},
		{"redirect without a target", "xss", ok, []citedExchange{cite("proof", at, 302, "<svg>")}},
		{"empty redirect", "Cross-Site Scripting", refuse, []citedExchange{cite("proof", at, 302, "", "Location", "/?q=<svg>")}},
		{"no content", "CWE-79", refuse, []citedExchange{cite("proof", at, 204, "")}},
		{"redirect with a body", "XSS", doubt, []citedExchange{cite("proof", at, 302, `<a href="<svg>">`, "Location", "/")}},
		{"xss, only a baseline", "XSS", doubt, []citedExchange{cite("baseline", at, 200, "page")}},

		{"two accounts", "IDOR", ok, []citedExchange{cite("baseline", at, 200, "a", "req:Cookie", "s=owner"), cite("proof", at, 200, "a", "req:Cookie", "s=other")}},
		{"no account", "BFLA", ok, []citedExchange{cite("baseline", at, 200, "a", "req:Cookie", "s=owner"), cite("proof", at, 200, "a")}},
		{"two objects", "BOLA", ok, []citedExchange{cite("proof", "https://app.test/o/1", 200, "a", "req:Cookie", "s=me"), cite("proof", "https://app.test/o/2", 200, "b", "req:Cookie", "s=me")}},
		{"one of two refused", "IDOR", ok, []citedExchange{cite("proof", at, 403, "", "req:Cookie", "s=a"), cite("proof", at, 200, "b", "req:Cookie", "s=b")}},
		{"the other of two refused", "IDOR", ok, []citedExchange{cite("proof", at, 200, "b", "req:Cookie", "s=b"), cite("proof", at, 403, "", "req:Cookie", "s=a")}},
		{"access, only a baseline", "IDOR", doubt, []citedExchange{cite("baseline", at, 403, "")}},
		{"all refused", "IDOR", refuse, []citedExchange{cite("baseline", at, 200, "a", "req:Cookie", "s=owner"), cite("proof", at, 403, "no", "req:Cookie", "s=other")}},
		{"sent to the login", "Insecure Direct Object Reference", refuse, []citedExchange{cite("proof", at, 302, "", "Location", "/account/sign-in?next=/o")}},
		{"elsewhere is no refusal", "IDOR", doubt, []citedExchange{cite("proof", at, 302, "", "Location", "/orders")}},
		{"login page itself", "IDOR", doubt, []citedExchange{cite("proof", "https://app.test/login/step1", 302, "", "Location", "/login/step2")}},
		{"one exchange", "Broken Object-Level Authorization", doubt, []citedExchange{cite("proof", at, 200, "a")}},
		{"same request twice", "IDOR", doubt, []citedExchange{cite("baseline", at, 200, "a", "req:Cookie", "a=1; b=2"), cite("proof", at, 200, "a", "req:Cookie", "b=2; a=1")}},
		{"two routes", "IDOR", doubt, []citedExchange{cite("baseline", at, 200, "a"), cite("proof", "https://app.test/other", 200, "a")}},
		{"two hosts", "IDOR", doubt, []citedExchange{cite("baseline", at, 200, "a"), cite("proof", "https://api.test/go?next=x", 200, "a")}},

		{"another class", "SQL injection", ok, []citedExchange{cite("proof", at, 403, "")}},
		{"two classes", "Open Redirect to XSS", ok, []citedExchange{cite("proof", at, 403, "")}},
	} {
		got := ok
		if judge := impactJudge(db.RecordFindingInput{VulnClass: tc.class, Name: "on /go"}); judge != nil {
			switch v := judge(tc.cited); {
			case v.refuse != "" && v.doubt != "":
				t.Errorf("%s: refused and doubted", tc.name)
			case v.refuse != "":
				got = refuse
			case v.doubt != "":
				got = doubt
			}
		}
		if got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
	// The name counts when the class says little.
	if impactJudge(db.RecordFindingInput{VulnClass: "web", Name: "Reflected XSS in search"}) == nil {
		t.Error("the class in the name was not read")
	}
}

type exchangeRecorder struct {
	failingFindingRecorder
	x   traffic.AccessExchange
	err error
}

func (r exchangeRecorder) FindingExchange(context.Context, int64, string) (traffic.AccessExchange, error) {
	return r.x, r.err
}

// What cannot be read contradicts nothing.
func TestImpactOracleNeedsWholeExchanges(t *testing.T) {
	in, refs := db.RecordFindingInput{VulnClass: "xss", Name: "x"}, []db.TrafficRef{{TrafficID: "x-1", Role: "proof"}}
	empty := cite("", "https://app.test/", 302, "").AccessExchange
	ts := NewToolSet(nil, "worker")
	run := func(r FindingRecorder, refs []db.TrafficRef) string {
		ts.SetFindingRecorder(r)
		v := ts.checkFindingImpact(t.Context(), in, refs)
		return v.refuse + v.doubt
	}
	if run(exchangeRecorder{x: empty}, refs) == "" {
		t.Fatal("the empty answer was not refused")
	}
	cut, unanswered := empty, empty
	cut.Answer.Whole, unanswered.Answer.Status = false, 0
	for name, got := range map[string]string{
		"no reference": run(exchangeRecorder{x: empty}, nil),
		"unreadable":   run(exchangeRecorder{x: empty, err: errors.New("gone")}, refs),
		"cut off":      run(exchangeRecorder{x: cut}, refs),
		"no answer":    run(exchangeRecorder{x: unanswered}, refs),
		"no reader":    run(failingFindingRecorder{}, refs),
	} {
		if got != "" {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestReportFindingImpactCheck(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	ensureTestSecrets(t, d)
	task, err := d.CreateTask("impact", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	previous := FindingTrafficBindingEnabled()
	SetFindingTrafficBindingEnabled(func() bool { return true })
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(previous) })
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	record := func(path, head, body string) string {
		t.Helper()
		id, err := tr.RecordWireExchange(traffic.WireExchange{TaskID: strconv.FormatInt(task.ID, 10), Method: "GET", URL: "https://app.test" + path,
			RequestHead: []byte("GET " + path + " HTTP/1.1\r\nHost: app.test\r\n\r\n"), ResponseHead: []byte("HTTP/1.1 " + head + "\r\n\r\n"), ResponseBody: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	ts.SetFindingRecorder(evidence.New(d, tr, t.TempDir()))
	woken := 0
	ts.SetNotifyFinding(func(int64, string) { woken++ })
	report := func(class, path, refs string) actool.Result {
		t.Helper()
		return callGuardTool(t, ts.addFinding(), fmt.Sprintf(`{"vulnclass":%q,"name":"%s on %s","severity":"high","summary":"GET https://app.test%s","counterevidence":"tried two encodings"%s}`, class, class, path, path, refs))
	}
	ref := func(id string) string { return `,"traffic_refs":[{"traffic_id":"` + id + `","role":"proof"}]` }

	inside := record("/go", "302 Found\r\nLocation: /home", "")
	res := report("Open Redirect", "/go", ref(inside))
	if !res.IsError || !strings.Contains(res.Flatten(), "NOT registered") || !strings.Contains(res.Flatten(), inside+" is a 302 with an empty body") || len(findingNodes(t, ts)) != 0 || woken != 0 {
		t.Fatalf("a redirect inside the site was registered: %s", res.Flatten())
	}
	// The same claim without references is the operator's to judge, as before.
	if res = report("Open Redirect", "/go", ""); res.IsError || strings.Contains(res.Flatten(), "impact_check") {
		t.Fatalf("a report without traffic: %s", res.Flatten())
	}
	// A claim the traffic does not show is kept, with the doubt on record.
	res = report("IDOR", "/orders/7", ref(record("/orders/7", "200 OK", `{"id":7}`)))
	if res.IsError || !strings.Contains(res.Flatten(), `"impact_check":"the cited exchanges hold no pair`) || !strings.Contains(res.Flatten(), `"evidence_status":"bound"`) {
		t.Fatalf("an unproven claim: %s", res.Flatten())
	}
	var out db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &out); err != nil {
		t.Fatal(err)
	}
	f, err := d.GetFinding(out.FindingID)
	if err != nil || !strings.HasPrefix(f.Counterevidence, "tried two encodings\nImpact check: ") || f.Severity != "high" {
		t.Fatalf("counterevidence %q, severity %q, %v", f.Counterevidence, f.Severity, err)
	}
	res = report("Open Redirect", "/out", ref(record("/out", "302 Found\r\nLocation: https://evil.test/", "")))
	if res.IsError || strings.Contains(res.Flatten(), "impact_check") || woken != 3 {
		t.Fatalf("a proven redirect: %s", res.Flatten())
	}
}

func TestSystemicFindingsAreOnePerHost(t *testing.T) {
	in := func(name, summary string) db.RecordFindingInput {
		return db.RecordFindingInput{VulnClass: "misconfiguration", Name: name, Summary: summary}
	}
	first := FindingFingerprint(in("Missing HSTS header", "GET https://app.test/login has no Strict-Transport-Security"))
	for _, same := range []db.RecordFindingInput{
		in("Strict-Transport-Security not set on /api", "https://APP.test:443/api/v1/users answers without it"),
		{VulnClass: "CWE-319", Name: "HSTS header missing", Summary: "https://app.test/", AssetIDs: []int64{4}},
	} {
		if got := FindingFingerprint(same); first == "" || got != first {
			t.Errorf("%q is another finding than the first", same.Name)
		}
	}
	for _, other := range []db.RecordFindingInput{
		in("Missing HSTS header", "https://api.app.test/login"),
		in("Missing HSTS header", "https://app.test:8443/login"),
		in("Missing HSTS header", "https://app.test/login and https://api.app.test/login"),
		in("Missing HSTS header", "https://api.app.test/login and https://app.test/login"),
		in("Missing HSTS header", "no address"),
		in("Missing CSP header", "https://app.test/login"),
		in("Missing HSTS and CSP headers", "https://app.test/login"),
		in("Missing security headers", "https://app.test/login"),
		in("HSTS max-age is short", "https://app.test/login"),
		in("HSTS missing lets an attacker steal passwords", "https://app.test/login"),
	} {
		if got := FindingFingerprint(other); got == first {
			t.Errorf("%q (%s) was merged with the first", other.Name, other.Summary)
		}
	}
	corpus := "https://app.test/a"
	for name, want := range map[string]string{
		"Missing HTTP security headers":                    "headers",
		"Session cookie without HttpOnly and Secure flags": "httponly,secure",
		"Missing HTTP security header HSTS":                "hsts",
		"Cookie lacks SameSite":                            "samesite",
		"No X-Frame-Options":                               "xfo",
		"Missing X-Content-Type-Options: nosniff":          "nosniff",
		"Referrer-Policy and Permissions-Policy missing":   "referrer,permissions",
		"Server version disclosure":                        "banner",
		"X-Powered-By reveals PHP 8.1":                     "banner",
		"Weak TLS configuration":                           "tls",
		"Missing CSP allows stored XSS":                    "",
		"CSP bypass through missing nonce":                 "",
		"Clickjacking, X-Frame-Options missing":            "",
		"Missing authorization on /admin":                  "",
		"SQL injection in search":                          "",
	} {
		key := systemicFindingKey(in(name, corpus), corpus)
		if want != "" {
			want = "systemic\x00" + want + "\x00app.test"
		}
		if key != want {
			t.Errorf("%q: key %q, want %q", name, key, want)
		}
	}
}

// The wire tools ask the guard before they send, for everything they are about
// to send.
func TestWireToolsKeepPredefinedAccountsFromLocking(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Error(w, "wrong", http.StatusUnauthorized)
	}))
	defer srv.Close()
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	tr.SetTaskLogins(func(int64) ([]traffic.TaskLogin, error) {
		return []traffic.TaskLogin{{Username: "alice", Password: "right", Predefined: true}}, nil
	})
	ctx := wireTestContext("7", []string{"127.0.0.0/8"}, tr)
	ts := NewToolSet(nil, "worker")
	login := fmt.Sprintf(`{"method":"POST","url":"%s/login","headers":[{"name":"Content-Type","value":"application/x-www-form-urlencoded"}],"body":"user=alice&password=guess"}`, srv.URL)
	page := fmt.Sprintf(`{"method":"GET","url":"%s/"}`, srv.URL)
	body := "user=alice&password=guess"
	raw, _ := json.Marshal(map[string]string{"url": srv.URL, "raw_wire": fmt.Sprintf("POST /login HTTP/1.1\r\nHost: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", strings.TrimPrefix(srv.URL, "http://"), len(body), body)})
	call := func(tool actool.CoreTool, input string) actool.Result {
		t.Helper()
		res, err := tool.Call(ctx, json.RawMessage(input), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	held := func(name string, tool actool.CoreTool, input, why string) {
		t.Helper()
		before := hits
		if res := call(tool, input); !res.IsError || !strings.Contains(res.Flatten(), why) || hits != before {
			t.Fatalf("%s: %d requests sent, %s", name, hits-before, res.Flatten())
		}
	}
	const many = "logins at once for the predefined account alice"
	held("race", ts.raceHTTPTool(), `{"single":`+login+`,"count":3}`, many)
	held("race in rounds", ts.raceHTTPTool(), `{"single":`+login+`,"count":2,"rounds":2}`, many)
	held("sequence", ts.rawHTTPTool(), `{"requests":[`+login+`,`+login+`,`+login+`]}`, many)
	held("filter variants", ts.rawHTTPTool(), `{"waf_differential":{"benign_baseline":`+page+`,"blocked_probe":`+login+`}}`, many)
	held("framing variants", ts.rawHTTPTool(), `{"desync_probe":{"carrier":`+page+`,"smuggled":`+login+`,"follower":`+page+`}}`, many)
	// What travels inside the carrier reaches the host of the carrier.
	elsewhere := strings.Replace(login, "127.0.0.1", "127.0.0.2", 1)
	held("framing variants for another host", ts.rawHTTPTool(), `{"desync_probe":{"carrier":`+page+`,"smuggled":`+elsewhere+`,"follower":`+page+`}}`, "whose password "+strings.TrimPrefix(srv.URL, "http://")+" has not")
	for range 2 {
		call(ts.rawHTTPTool(), string(raw))
	}
	if hits != 2 {
		t.Fatalf("%d logins reached the target, want 2", hits)
	}
	held("third login", ts.rawHTTPTool(), string(raw), "refused 2 times in a row on 127.0.0.1")
	if call(ts.rawHTTPTool(), page); hits != 3 {
		t.Fatal("a page that is no login was held")
	}
}
