package traffic

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"slices"
	"strings"
	"testing"
)

func accessJWT(sub, sig string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256"}`)) + "." + enc([]byte(`{"sub":"`+sub+`"}`)) + "." + sig
}

func answer(status int, body string, headers ...HARHeader) AccessAnswer {
	return NewAccessAnswer(status, headers, []byte(body), true)
}

func TestCompareAccessClasses(t *testing.T) {
	const order = `{"id":1001,"owner":"alice","email":"alice@shop.test","total":"129.90","note":"leave at the door"}`
	const catalog = `{"items":[{"sku":"A-100","title":"Blue lamp"},{"sku":"A-200","title":"Red chair"}]}`
	const page = `<html><script>var build = "x99 y99 z99"</script><h1>Invoice INV-2041</h1><p>alice@shop.test paid 129.90 on 2026-04-02</p></html>`
	const dash = `<p>Welcome alice, invoices 12.50 and 99.10, ref 2041, alice@shop.test</p>`
	denied, same := &AccessDelta{Outcome: "denied"}, &AccessDelta{Outcome: "same"}
	for _, c := range []struct {
		name, method         string
		object               bool
		recorded, owner, got AccessAnswer
		anon                 *AccessDelta
		class, reason        string
	}{
		{"another account reads the object", "GET", true, answer(200, order), answer(200, order), answer(200, order), denied, "access_gap", "anonymous_is_denied"},
		{"order of the keys", "GET", true, answer(200, order), answer(200, order), answer(200, `{"note":"leave at the door","total":"129.90","email":"alice@shop.test","owner":"alice","id":1001}`), denied, "access_gap", "object_route"},
		{"anonymous reads private fields", "GET", true, answer(200, order), answer(200, order), answer(200, order), nil, "access_gap", "private_fields"},
		{"public list", "GET", false, answer(200, catalog), answer(200, catalog), answer(200, catalog), nil, "public_identical", "same_content"},
		{"public list for an account", "GET", false, answer(200, catalog), answer(200, catalog), answer(200, catalog), same, "public_identical", "anonymous_gets_it_too"},
		{"anonymous answer unknown", "GET", true, answer(200, order), answer(200, order), answer(200, order), &AccessDelta{Outcome: "unclear"}, "inconclusive", "anonymous_answer_unclear"},
		{"own data", "GET", false, answer(200, order), answer(200, order), answer(200, `{"id":1002,"owner":"bobby","email":"bob@shop.test","total":"10.00","note":"none given"}`), denied, "inconclusive", "same_fields_other_values"},
		{"error object", "GET", true, answer(200, order), answer(200, order), answer(200, `{"data":null,"warn":"nothing here"}`), denied, "inconclusive", "other_content"},
		{"forbidden", "GET", true, answer(200, order), answer(200, order), answer(403, `{}`), nil, "denied", "status_403"},
		{"hidden", "GET", true, answer(200, order), answer(200, order), answer(404, order), nil, "denied", "status_404"},
		{"login redirect", "GET", true, answer(200, order), answer(200, order), answer(302, "", HARHeader{"Location", "/signin?next=x"}), nil, "denied", "redirect_to_login"},
		{"server error", "GET", true, answer(200, order), answer(200, order), answer(500, order), nil, "inconclusive", "status_500"},
		{"bad request", "GET", true, answer(200, order), answer(200, order), answer(400, order), nil, "inconclusive", "status_400"},
		{"refused with 200", "GET", true, answer(200, order), answer(200, order), answer(200, `{"success":false,"message":"Access denied"}`), nil, "denied", "denial_in_body"},
		{"login page with 200", "GET", true, answer(200, page), answer(200, page), answer(200, `<form><input name=p type="password"></form>`), nil, "denied", "denial_in_body"},
		{"page", "GET", true, answer(200, page), answer(200, page), answer(200, strings.Replace(page, "x99 y99 z99", "x42 y42 z42", 1)), denied, "access_gap", "same_content"},
		{"own page", "GET", false, answer(200, dash), answer(200, dash), answer(200, `<p>Welcome bobby, invoices 12.51 and 7.10, ref 2077, bob@shop.test</p>`), denied, "inconclusive", "other_content"},
		{"few data words", "GET", false, answer(200, "<p>Hello alice</p>"), answer(200, "<p>Hello alice</p>"), answer(200, "<p>Hello bobby</p>"), denied, "inconclusive", "other_content"},
		{"HEAD", "HEAD", true, answer(200, ""), answer(200, ""), answer(200, ""), nil, "inconclusive", "method_without_content"},
		{"empty", "GET", true, answer(200, ""), answer(200, ""), answer(200, ""), nil, "inconclusive", "owner_body_empty"},
		{"short object", "GET", true, answer(200, `{"id":7,"name":"Bob"}`), answer(200, `{"id":7,"name":"Bob"}`), answer(200, `{"id":7,"name":"Bob"}`), denied, "access_gap", "same_content"},
		{"short counters", "GET", false, answer(200, `{"new":0,"all":0}`), answer(200, `{"new":0,"all":0}`), answer(200, `{"new":0,"all":0}`), denied, "inconclusive", "no_distinctive_value"},
		{"values that change by themselves", "GET", true, answer(200, `{"doc":"contract 77","nonce":"aaaa1111"}`), answer(200, `{"doc":"contract 77","nonce":"bbbb2222"}`), answer(200, `{"doc":"contract 77","nonce":"cccc3333"}`), denied, "access_gap", "same_content"},
		{"common words", "GET", false, answer(200, `{"status":"active","message":"done"}`), answer(200, `{"status":"active","message":"done"}`), answer(200, `{"status":"active","message":"done"}`), denied, "inconclusive", "no_distinctive_value"},
		{"file", "GET", true, answer(200, "%PDF\xff\x00 1"), answer(200, "%PDF\xff\x00 1"), answer(200, "%PDF\xff\x00 1"), denied, "access_gap", "same_content"},
		{"other file", "GET", true, answer(200, "%PDF\xff\x00 1"), answer(200, "%PDF\xff\x00 1"), answer(200, "%PDF\xff\x00 2"), denied, "inconclusive", "other_content"},
		{"cut answer", "GET", true, answer(200, order), answer(200, order), NewAccessAnswer(200, nil, []byte(order), false), denied, "inconclusive", "body_incomplete"},
	} {
		d := CompareAccess(c.method, c.object, c.recorded, c.owner, c.got)
		class, reasons := ClassifyAccess(d, c.anon, c.object)
		if class != c.class || !slices.Contains(reasons, c.reason) {
			t.Errorf("%s: %s %v, want %s with %s", c.name, class, reasons, c.class, c.reason)
		}
		for _, f := range d.ChangedFields {
			if strings.Contains(f, "alice") || strings.Contains(f, "bob") {
				t.Errorf("%s: a changed field holds a value: %q", c.name, f)
			}
		}
	}
}

func TestCompareMutation(t *testing.T) {
	toList := HARHeader{"Location", "/orders?done=1"}
	to := func(l string) AccessAnswer { return answer(302, "", HARHeader{"Location", l}) }
	for _, c := range []struct {
		name            string
		recorded, got   AccessAnswer
		outcome, reason string
	}{
		{"accepted", answer(200, `{"ok":true}`), answer(204, ""), "accepted", "mutation_accepted"},
		{"same redirect", answer(302, "", toList), to("https://a.test/orders?done=1"), "accepted", "same_redirect_as_owner"},
		{"redirect with an error", answer(302, "", toList), to("/orders?error=forbidden"), "denied", "redirect_with_error"},
		{"redirect to a new object", to("/orders/7"), to("/orders/8"), "unclear", "other_redirect"},
		{"redirect to another host", answer(302, "", toList), to("https://b.test/orders?done=1"), "unclear", "other_redirect"},
		{"redirect instead of a result", answer(200, `{"ok":true}`), to("/"), "denied", "status_302"},
		{"redirects without a target", answer(302, ""), answer(302, ""), "unclear", "other_redirect"},
		{"cut answer", answer(200, `{"ok":true}`), NewAccessAnswer(200, nil, []byte(`{"ok"`), false), "unclear", "body_incomplete"},
		{"login redirect", answer(302, "", toList), answer(302, "", HARHeader{"Location", "/login"}), "denied", "redirect_to_login"},
		{"login route itself", answer(302, "", HARHeader{"Location", "/login"}), answer(302, "", HARHeader{"Location", "/login"}), "denied", "redirect_to_login"},
		{"refused with 200", answer(200, `{"ok":true}`), answer(200, `{"error":"not authorized"}`), "denied", "denial_in_body"},
		{"forbidden", answer(200, `{"ok":true}`), answer(403, ""), "denied", "status_403"},
		{"invalid", answer(200, `{"ok":true}`), answer(422, ""), "unclear", "status_422"},
	} {
		if d := CompareMutation("https://a.test/orders/7", c.recorded, c.got); d.Outcome != c.outcome || d.Reason != c.reason {
			t.Errorf("%s: %+v", c.name, d)
		}
	}
	if class, _ := ClassifyAccess(AccessDelta{Outcome: "accepted"}, nil, false); class != "access_gap" {
		t.Errorf("an accepted mutation is %s", class)
	}
}

func TestAccessBaselineProblem(t *testing.T) {
	for want, a := range map[string]AccessAnswer{
		"":                       answer(200, "x"),
		"owner_status_401":       answer(401, "x"),
		"owner_body_incomplete":  NewAccessAnswer(200, nil, nil, false),
		"owner_got_a_login_page": answer(200, `<INPUT id=1 type='password'>`),
	} {
		if got := AccessBaselineProblem(a); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestNewAccessAnswerDecodes(t *testing.T) {
	var zipped bytes.Buffer
	w := gzip.NewWriter(&zipped)
	_, _ = w.Write([]byte("hello"))
	_ = w.Close()
	enc := HARHeader{"content-encoding", "gzip"}
	if a := NewAccessAnswer(200, []HARHeader{enc}, zipped.Bytes(), true); !a.Whole || string(a.Body) != "hello" {
		t.Errorf("gzip: %+v", a)
	}
	if a := NewAccessAnswer(200, []HARHeader{enc}, []byte("not gzip"), true); a.Whole {
		t.Error("a body that cannot be decoded counts as whole")
	}
	if a := NewAccessAnswer(200, []HARHeader{{"Transfer-Encoding", "chunked"}}, []byte("5\r\nhello\r\n0\r\n\r\n"), true); string(a.Body) != "hello" {
		t.Errorf("chunked: %q", a.Body)
	}
}

func TestSplitAccessHeaders(t *testing.T) {
	credentials, carried := SplitAccessHeaders([]HARHeader{
		{"Host", "a.test"}, {"Cookie", "sid=1"}, {"authorization", "Bearer x"}, {"X-Api-Key", "k"}, {"X-CSRF-Token", "c"},
		{"X-User-Id", "5"}, {"X-Custom", accessJWT("alice", "c2ln")}, {"User-Agent", "ua"}, {"Accept", "*/*"}, {"referer", "https://a.test/"}, {"Sec-Fetch-User", "?1"},
		{"Content-Length", "4"}, {"Transfer-Encoding", "chunked"}, {"If-None-Match", "x"}, {"Range", "bytes=0-1"},
		{"X-HTTP-Method-Override", "DELETE"}, {"X-Forwarded-Host", "b.test"}, {"Referer", "https://a.test/?t=1"}, {":authority", "a.test"}, {"X-Empty", " "},
	})
	names := func(hs []HARHeader) string {
		var out []string
		for _, h := range hs {
			out = append(out, h.Name)
		}
		return strings.Join(out, " ")
	}
	if got := names(credentials); got != "Cookie authorization X-Api-Key X-CSRF-Token X-User-Id X-Custom" {
		t.Errorf("credentials = %s", got)
	}
	if got := names(carried); got != "User-Agent Accept referer Sec-Fetch-User" {
		t.Errorf("carried = %s", got)
	}
}

func TestSameAccessAccount(t *testing.T) {
	alice := []HARHeader{{"Authorization", "Bearer " + accessJWT("alice", "c2lnMQ")}}
	if !SameAccessAccount(alice, []HARHeader{{"Cookie", "a=1; jwt=" + accessJWT("alice", "c2lnMg")}}) {
		t.Error("a renewed token of one subject is another account")
	}
	if SameAccessAccount(alice, []HARHeader{{"Authorization", "Bearer " + accessJWT("bob", "c2lnMQ")}}) {
		t.Error("two subjects are one account")
	}
	if !SameAccessAccount([]HARHeader{{"Cookie", "s=1"}, {"X-Key", "2"}}, []HARHeader{{"x-key", "2"}, {"cookie", "s=1"}}) {
		t.Error("the same values are two accounts")
	}
	if !SameAccessAccount([]HARHeader{{"Cookie", "a=1; b=2"}}, []HARHeader{{"cookie", "b=2;a=1;"}}) {
		t.Error("the order of the cookies makes another account")
	}
	if SameAccessAccount([]HARHeader{{"Cookie", "a=1; b=2"}}, []HARHeader{{"Cookie", "a=1; b=3"}}) {
		t.Error("two cookie values are one account")
	}
	if SameAccessAccount(nil, alice) {
		t.Error("anonymous is an account")
	}
}

func TestAccessReplayRefusal(t *testing.T) {
	owner := []HARHeader{{"Cookie", "sid=0123456789abcdef; theme=dark"}}
	form := []HARHeader{{"Content-Type", "application/x-www-form-urlencoded"}}
	jsonType := []HARHeader{{"Content-Type", "application/json"}}
	for _, c := range []struct {
		name, method, url string
		headers           []HARHeader
		body, refusal     string
		mutates           bool
	}{
		{"read", "GET", "https://a.test/api/orders/7?keyword=lamp&author=x&start=0&sort=design", nil, "", "", false},
		{"action word in a search", "GET", "https://a.test/orders?q=delete&status=start", nil, "", "", false},
		{"own host", "GET", "https://a.test/x", []HARHeader{{"Host", "A.test:443"}}, "", "", false},
		{"other host", "GET", "https://a.test/x", []HARHeader{{"Host", "b.test"}}, "", "other_host_header", false},
		{"post", "POST", "https://a.test/api/orders", jsonType, `{"qty":1}`, "", true},
		{"patch", "PATCH", "https://a.test/api/orders/7", jsonType, `{"qty":1}`, "", true},
		{"get that deletes", "GET", "https://a.test/orders/7/delete", nil, "", "", true},
		{"camel case", "GET", "https://a.test/deleteOrder?id=7", nil, "", "", true},
		{"action parameter", "GET", "https://a.test/orders?action=remove&id=7", nil, "", "", true},
		{"method parameter", "GET", "https://a.test/orders?_method=DELETE", nil, "", "", true},
		{"bare parameter", "GET", "https://a.test/orders?delete=7", nil, "", "", true},
		{"method header", "GET", "https://a.test/orders/7", []HARHeader{{"x-http-method-override", "PUT"}}, "", "method_override", false},
		{"preflight", "OPTIONS", "https://a.test/orders/7", []HARHeader{{"Access-Control-Request-Method", "PUT"}}, "", "", false},
		{"logout", "POST", "https://a.test/user/logout", nil, "", "logout_route", false},
		{"logout action", "GET", "https://a.test/index?do=logout", nil, "", "logout_route", false},
		{"logout parameter", "GET", "https://a.test/?logout=1", nil, "", "logout_route", false},
		{"trace", "TRACE", "https://a.test/", nil, "", "unsupported_method", false},
		{"token in url", "GET", "https://a.test/x?access_token=zzz", nil, "", "credential_in_url", false},
		{"jwt in path", "GET", "https://a.test/x/" + accessJWT("a", "c2ln"), nil, "", "credential_in_url", false},
		{"cookie value in url", "GET", "https://a.test/x?q=0123456789abcdef", nil, "", "credential_in_url", false},
		{"userinfo", "GET", "https://u:p@a.test/x", nil, "", "credential_in_url", false},
		{"password in form", "POST", "https://a.test/x", form, "name=a&password=b", "credential_in_body", true},
		{"csrf in json", "POST", "https://a.test/x", jsonType, `{"a":{"csrfToken":"b"}}`, "credential_in_body", true},
		{"multipart", "POST", "https://a.test/x", nil, "--b\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\nx\r\n--b--", "credential_in_body", true},
		{"cookie value in body", "POST", "https://a.test/x", nil, "<v>0123456789abcdef</v>", "credential_in_body", true},
	} {
		refusal, mutates := AccessReplayRefusal(AccessExchange{Method: c.method, URL: c.url, Headers: c.headers, Body: []byte(c.body)}, owner)
		if refusal != c.refusal || mutates != c.mutates {
			t.Errorf("%s: %q %v, want %q %v", c.name, refusal, mutates, c.refusal, c.mutates)
		}
	}
}

func TestParseAccessCookies(t *testing.T) {
	got := parseAccessCookies([]HARHeader{
		{Name: "Accept", Value: "application/json"},
		{Name: "Cookie", Value: " sid=alice-123 ; XSRF-TOKEN=abc+def== ; malformed ; =novalue ; trailing=1; "},
		{Name: "cookie", Value: "csrftoken=tok-99999999"},
	})
	want := []HARHeader{
		{Name: "sid", Value: "alice-123"},
		{Name: "XSRF-TOKEN", Value: "abc+def=="},
		{Name: "trailing", Value: "1"},
		{Name: "csrftoken", Value: "tok-99999999"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("parseAccessCookies = %+v, want %+v", got, want)
	}
}

func TestAccessCookieSwaps(t *testing.T) {
	owner := []HARHeader{
		{Name: "Cookie", Value: "theme=dark; same=sameval12345; onlyowner=onlyowner1234; XSRF-TOKEN=tok%2Balice%3D1234; csrftoken=short12345678; bad=%ZZbadtoken12"},
	}
	target := []HARHeader{
		{Name: "Cookie", Value: "theme=light; same=sameval12345; XSRF-TOKEN=tok%2Bbob%3D9999; csrftoken=targetval9999; bad=%ZZtargetval9"},
	}
	swaps := AccessCookieSwaps(owner, target)
	if len(swaps) == 0 {
		t.Fatal("expected non-empty cookie swaps")
	}
	// Longest From first so substring replacement never partially collides.
	for i := 1; i < len(swaps); i++ {
		if len(swaps[i-1].From) < len(swaps[i].From) {
			t.Errorf("swaps not sorted longest-first at %d: %+v", i, swaps)
		}
	}
	byFrom := map[string]AccessCookieSwap{}
	for _, sw := range swaps {
		byFrom[sw.From] = sw
	}
	for from, wantTo := range map[string]string{
		"tok%252Balice%253D1234": "tok%252Bbob%253D9999",
		"tok%2Balice%3D1234":     "tok%2Bbob%3D9999",
		"tok+alice=1234":         "tok+bob=9999",
		"short12345678":          "targetval9999",
		"%ZZbadtoken12":          "%ZZtargetval9",
	} {
		if sw, ok := byFrom[from]; !ok || sw.To != wantTo {
			t.Errorf("swap[%q] = %+v (ok=%v), want To=%q", from, sw, ok, wantTo)
		}
	}
	for _, excluded := range []string{"dark", "sameval12345", "onlyowner1234"} {
		if _, ok := byFrom[excluded]; ok {
			t.Errorf("unexpected swap for %q", excluded)
		}
	}
}

func TestAnalyzeAndApplyAccessCookieCSRF(t *testing.T) {
	t.Run("header raw and decoded forms", func(t *testing.T) {
		owner := []HARHeader{
			{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=eyJpdiI6IkFCQyJ9%3D; csrftoken=django-alice-12345678"},
			{Name: "X-XSRF-TOKEN", Value: "eyJpdiI6IkFCQyJ9="},
			{Name: "X-CSRFToken", Value: "django-alice-12345678"},
		}
		x := AccessExchange{
			Method: "POST",
			URL:    "https://a.test/api/orders/1001/cancel",
			Headers: append(slices.Clone(owner),
				HARHeader{Name: "Content-Type", Value: "application/json"},
			),
			Body: []byte(`{"reason":"dup"}`),
		}
		csrf := AnalyzeAccessCookieCSRF(x, owner)
		if !csrf.HasCSRF() || len(csrf.Headers) != 2 || len(csrf.Bodies) != 0 {
			t.Fatalf("csrf = %+v", csrf)
		}
		carried := []HARHeader{{Name: "Content-Type", Value: "application/json"}}
		// Anon: no CSRF headers attached, body unchanged.
		extra, body, ok := ApplyAccessCookieCSRF(csrf, carried, nil, x.Body)
		if !ok || len(extra) != 0 || string(body) != string(x.Body) {
			t.Errorf("anon: extra=%+v body=%q ok=%v", extra, body, ok)
		}
		// Bob has cookies only (from a GET): both headers synthesized in matching encoding form.
		bob := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=eyJpdiI6IkRZRiJ9%3D; csrftoken=django-bob-87654321"}}
		extra, body, ok = ApplyAccessCookieCSRF(csrf, carried, bob, x.Body)
		wantExtra := []HARHeader{
			{Name: "X-XSRF-TOKEN", Value: "eyJpdiI6IkRZRiJ9="},
			{Name: "X-CSRFToken", Value: "django-bob-87654321"},
		}
		if !ok || !slices.Equal(extra, wantExtra) || string(body) != string(x.Body) {
			t.Errorf("bob: extra=%+v (want %+v) body=%q ok=%v", extra, wantExtra, body, ok)
		}
		// Target already includes x-xsrf-token (case-insensitive): only missing header synthesized.
		bobWithHdr := append(slices.Clone(bob), HARHeader{Name: "x-xsrf-token", Value: "eyJpdiI6IkRZRiJ9="})
		extra, _, ok = ApplyAccessCookieCSRF(csrf, carried, bobWithHdr, x.Body)
		if !ok || !slices.Equal(extra, []HARHeader{{Name: "X-CSRFToken", Value: "django-bob-87654321"}}) {
			t.Errorf("bob with existing header: extra=%+v ok=%v", extra, ok)
		}
		// Charlie lacks XSRF-TOKEN cookie: fails closed without leaking owner's token.
		charlie := []HARHeader{{Name: "Cookie", Value: "sid=sess-charlie-00000000; csrftoken=django-charlie-0000"}}
		extra, body, ok = ApplyAccessCookieCSRF(csrf, carried, charlie, x.Body)
		if ok || len(extra) != 0 || len(body) != 0 {
			t.Errorf("charlie missing cookie: extra=%+v body=%q ok=%v", extra, body, ok)
		}
	})

	t.Run("form body swap and anon stripping", func(t *testing.T) {
		owner := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; csrftoken=tok+alice/1=="}}
		carried := []HARHeader{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}
		x := AccessExchange{
			Method:  "POST",
			URL:     "https://a.test/api/orders/1001/cancel",
			Headers: slices.Concat(owner, carried),
			Body:    []byte("order_id=1001&_csrf=tok%2Balice%2F1%3D%3D&reason=dup"),
		}
		if refusal, mutates := AccessReplayRefusal(x, owner); refusal != "" || !mutates {
			t.Fatalf("AccessReplayRefusal = %q %v, want allowed mutation", refusal, mutates)
		}
		csrf := AnalyzeAccessCookieCSRF(x, owner)
		if len(csrf.Bodies) != 1 || csrf.Bodies[0].CookieName != "csrftoken" {
			t.Fatalf("csrf = %+v", csrf)
		}
		// Anon: owner CSRF value blanked.
		extra, body, ok := ApplyAccessCookieCSRF(csrf, carried, nil, x.Body)
		if !ok || len(extra) != 0 || string(body) != "order_id=1001&_csrf=&reason=dup" {
			t.Errorf("anon: extra=%+v body=%q ok=%v", extra, body, ok)
		}
		// Bob: swapped preserving URL encoding.
		bob := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; csrftoken=tok+bob/99=="}}
		extra, body, ok = ApplyAccessCookieCSRF(csrf, carried, bob, x.Body)
		if !ok || len(extra) != 0 || string(body) != "order_id=1001&_csrf=tok%2Bbob%2F99%3D%3D&reason=dup" {
			t.Errorf("bob: extra=%+v body=%q ok=%v", extra, body, ok)
		}
		// Charlie without csrftoken cookie: refused via ok=false.
		charlie := []HARHeader{{Name: "Cookie", Value: "sid=sess-charlie-00000000"}}
		if _, _, ok := ApplyAccessCookieCSRF(csrf, carried, charlie, x.Body); ok {
			t.Error("expected ok=false when target lacks body CSRF cookie")
		}
	})

	t.Run("json body plus header swap", func(t *testing.T) {
		owner := []HARHeader{
			{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice-token%2B1%3D"},
			{Name: "X-XSRF-TOKEN", Value: "alice-token+1="},
		}
		carried := []HARHeader{{Name: "Content-Type", Value: "application/json"}}
		x := AccessExchange{
			Method:  "POST",
			URL:     "https://a.test/api/orders/1001/cancel",
			Headers: slices.Concat(owner, carried),
			Body:    []byte(`{"order_id":1001,"csrf_token":"alice-token+1="}`),
		}
		if refusal, mutates := AccessReplayRefusal(x, owner); refusal != "" || !mutates {
			t.Fatalf("AccessReplayRefusal = %q %v, want allowed mutation", refusal, mutates)
		}
		csrf := AnalyzeAccessCookieCSRF(x, owner)
		if len(csrf.Headers) != 1 || len(csrf.Bodies) != 1 {
			t.Fatalf("csrf = %+v", csrf)
		}
		extra, body, ok := ApplyAccessCookieCSRF(csrf, carried, nil, x.Body)
		if !ok || len(extra) != 0 || string(body) != `{"order_id":1001,"csrf_token":""}` {
			t.Errorf("anon: extra=%+v body=%q ok=%v", extra, body, ok)
		}
		bob := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=bob-token%2B99%3D"}}
		extra, body, ok = ApplyAccessCookieCSRF(csrf, carried, bob, x.Body)
		if !ok || !slices.Equal(extra, []HARHeader{{Name: "X-XSRF-TOKEN", Value: "bob-token+99="}}) ||
			string(body) != `{"order_id":1001,"csrf_token":"bob-token+99="}` {
			t.Errorf("bob: extra=%+v body=%q ok=%v", extra, body, ok)
		}
	})
}

func TestAccessReplayRefusalCookieCSRFSecurity(t *testing.T) {
	owner := []HARHeader{
		{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=csrf-alice-12345678; csrftoken=django-alice-9988; short=abc123; custom=customval123456"},
		{Name: "X-Api-Key", Value: "apikey-alice-00112233"},
	}
	form := []HARHeader{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}
	jsonType := []HARHeader{{Name: "Content-Type", Value: "application/json"}}
	multipartType := []HARHeader{{Name: "Content-Type", Value: "multipart/form-data; boundary=b"}}

	for _, c := range []struct {
		name    string
		url     string
		headers []HARHeader
		body    string
		owner   []HARHeader
		want    string
	}{
		{"allowed form _csrf matching cookie", "https://a.test/x", form, "a=1&_csrf=csrf-alice-12345678", owner, ""},
		{"allowed form laravel _token matching XSRF-TOKEN cookie", "https://a.test/x", form, "a=1&_token=csrf-alice-12345678", owner, ""},
		{"allowed json nested csrfToken matching cookie", "https://a.test/x", jsonType, `{"meta":{"csrfToken":"django-alice-9988"}}`, owner, ""},
		{"allowed multipart csrf_token matching cookie", "https://a.test/x", multipartType, "--b\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\ncsrf-alice-12345678\r\n--b--", owner, ""},
		{"refused non-cookie csrf in form", "https://a.test/x", form, "a=1&_csrf=static-val-not-a-cookie", owner, "credential_in_body"},
		{"refused non-cookie csrf in json", "https://a.test/x", jsonType, `{"csrf_token":"static-val-not-a-cookie"}`, owner, "credential_in_body"},
		{"refused short csrf cookie", "https://a.test/x", form, "a=1&_csrf=abc123", owner, "credential_in_body"},
		{"refused generic _token with non-csrf cookie", "https://a.test/x", form, "a=1&_token=customval123456", owner, "credential_in_body"},
		{"refused csrf plus password in form", "https://a.test/x", form, "_csrf=csrf-alice-12345678&password=hunter2", owner, "credential_in_body"},
		{"refused csrf plus password in json", "https://a.test/x", jsonType, `{"csrf_token":"csrf-alice-12345678","password":"hunter2"}`, owner, "credential_in_body"},
		{"refused csrf plus api_key", "https://a.test/x", jsonType, `{"csrf_token":"csrf-alice-12345678","api_key":"k12345"}`, owner, "credential_in_body"},
		{"refused csrf plus jwt in json", "https://a.test/x", jsonType, `{"csrf_token":"csrf-alice-12345678","note":"` + accessJWT("alice", "c2ln") + `"}`, owner, "credential_in_body"},
		{"refused csrf plus session cookie leaked in note", "https://a.test/x", jsonType, `{"csrf_token":"csrf-alice-12345678","note":"sess-alice-9f8e7d6c5b4a"}`, owner, "credential_in_body"},
		{"refused csrf plus api key value leaked in note", "https://a.test/x", jsonType, `{"csrf_token":"csrf-alice-12345678","note":"apikey-alice-00112233"}`, owner, "credential_in_body"},
		{"refused session cookie echoed in _csrf", "https://a.test/x", jsonType, `{"_csrf":"sess-alice-9f8e7d6c5b4a"}`, owner, "credential_in_body"},
		{"refused session cookie echoed in sid", "https://a.test/x", jsonType, `{"sid":"sess-alice-9f8e7d6c5b4a"}`, owner, "credential_in_body"},
		{"refused csrf cookie colliding with session cookie value", "https://a.test/x", jsonType, `{"_csrf":"same-secret-12345678"}`, []HARHeader{{Name: "Cookie", Value: "sid=same-secret-12345678; XSRF-TOKEN=same-secret-12345678"}}, "credential_in_body"},
		{"refused csrf cookie in non-csrf json field", "https://a.test/x", jsonType, `{"note":"csrf-alice-12345678"}`, owner, "credential_in_body"},
		{"refused unicode-escaped csrf in json", "https://a.test/x", jsonType, `{"_csrf":"csrf-alice-\u00312345678"}`, owner, "credential_in_body"},
		{"refused partial hex-escaped csrf in form", "https://a.test/x", form, "_csrf=%63srf-alice-12345678", owner, "credential_in_body"},
		{"refused multiple _csrf values where one does not match", "https://a.test/x", form, "_csrf=csrf-alice-12345678&_csrf=other", owner, "credential_in_body"},
		{"refused csrf cookie in URL unconditionally", "https://a.test/x?_csrf=csrf-alice-12345678", nil, "", owner, "credential_in_url"},
		{"refused csrf cookie value in URL query unconditionally", "https://a.test/x?q=csrf-alice-12345678", nil, "", owner, "credential_in_url"},
	} {
		refusal, _ := AccessReplayRefusal(AccessExchange{Method: "POST", URL: c.url, Headers: c.headers, Body: []byte(c.body)}, c.owner)
		if refusal != c.want {
			t.Errorf("%s: refusal = %q, want %q", c.name, refusal, c.want)
		}
	}
}

func TestAccessRoutesHoldNoSecret(t *testing.T) {
	if o := AccessOrigin("HTTPS://A.test./x"); o != "https://a.test:443" {
		t.Errorf("origin = %q", o)
	}
	if AccessOrigin("ftp://a.test/") != "" || AccessOrigin("/x") != "" {
		t.Error("a URL without a web origin has one")
	}
	route, object := AccessRoute("https://a.test/api/orders/1001?token=SECRET")
	if route != "/api/orders/{id}" || !object {
		t.Errorf("route = %q %v", route, object)
	}
	to := func(l string) string {
		return AccessRedirect("https://a.test/x", answer(302, "", HARHeader{"Location", l}))
	}
	if got := to("/signin?next=/x&ticket=SECRET"); got != "/signin" {
		t.Errorf("redirect = %q", got)
	}
	if got := to("https://b.test/cb?code=SECRET"); got != "another origin: /cb" {
		t.Errorf("redirect = %q", got)
	}
}

func TestAccessExchangeStaysInTheTask(t *testing.T) {
	tr, _ := openTraffic(t)
	record := func(task string, incomplete bool) string {
		id, err := tr.RecordWireExchange(WireExchange{TaskID: task, Method: "POST", URL: "http://a.test/x?q=1", Status: 200, Incomplete: incomplete,
			RequestHead: []byte("POST /x?q=1 HTTP/1.1\r\nHost: a.test\r\nCookie: sid=1\r\n\r\n"), RequestBody: []byte("in"),
			ResponseHead: []byte("HTTP/1.1 200 OK\r\nX-A: b\r\n\r\n"), ResponseBody: []byte("out")})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	mine, other, cut := record("42", false), record("43", false), record("42", true)
	x, err := tr.AccessExchange(t.Context(), 42, " "+mine+" ")
	if err != nil || x.ID != mine || x.Method != "POST" || x.URL != "http://a.test/x?q=1" || string(x.Body) != "in" ||
		x.Answer.Status != 200 || string(x.Answer.Body) != "out" || !x.Answer.Whole ||
		findHeaderValue(x.Headers, "Cookie") != "sid=1" || findHeaderValue(x.Answer.Headers, "X-A") != "b" {
		t.Errorf("exchange = %+v, %v", x, err)
	}
	for sent, want := range map[string]string{"2\r\nin\r\n1;x=y\r\n!\r\n0\r\n\r\n": "in!", "0\r\n\r\n": "", `{"stored":"plain"}`: `{"stored":"plain"}`} {
		id, err := tr.RecordWireExchange(WireExchange{TaskID: "42", Method: "POST", URL: "http://a.test/x", Status: 200,
			RequestHead: []byte("POST /x HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n"), RequestBody: []byte(sent),
			ResponseHead: []byte("HTTP/1.1 200 OK\r\n\r\n")})
		if err != nil {
			t.Fatal(err)
		}
		if x, err := tr.AccessExchange(t.Context(), 42, id); err != nil || string(x.Body) != want {
			t.Errorf("request body %q is read as %q, %v", sent, x.Body, err)
		}
	}
	for _, id := range []string{other, cut, "", "1-1"} {
		if _, err := tr.AccessExchange(t.Context(), 42, id); err == nil {
			t.Errorf("exchange %q can be read", id)
		}
	}
}
