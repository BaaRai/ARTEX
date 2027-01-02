package traffic

import "testing"

func TestAccessReplayRefusalChecksAllHostAndMethodOverrideHeaders(t *testing.T) {
	dupHost := AccessExchange{
		Method: "GET",
		URL:    "https://app.example/items",
		Headers: []HARHeader{
			{Name: "Host", Value: "app.example"},
			{Name: "Host", Value: "other.example"},
		},
	}
	if got, _ := AccessReplayRefusal(dupHost, nil); got != "other_host_header" {
		t.Fatalf("dup Host got %q, want other_host_header", got)
	}

	dupOverride := AccessExchange{
		Method: "POST",
		URL:    "https://app.example/items",
		Headers: []HARHeader{
			{Name: "X-HTTP-Method-Override", Value: ""},
			{Name: "X-HTTP-Method-Override", Value: "DELETE"},
		},
	}
	if got, _ := AccessReplayRefusal(dupOverride, nil); got != "method_override" {
		t.Fatalf("dup X-HTTP-Method-Override got %q, want method_override", got)
	}
}

// Every identity sends the carried headers as they were recorded, so a request
// that repeats the owner's session in one of them is not sent again.
func TestAccessReplayRefusalChecksCarriedHeadersForOwnerSession(t *testing.T) {
	const bearer, session = "opaque-alice-7f3c9b21d4e8", "s%3Aalice.9f8e7d6c5b4a"
	const sessionDecoded = "s:alice.9f8e7d6c5b4a"
	owner := []HARHeader{
		{Name: "Authorization", Value: "Bearer " + bearer},
		{Name: "Cookie", Value: "theme=dark; connect.sid=" + session},
	}
	refusal := func(owner []HARHeader, headers ...HARHeader) string {
		x := AccessExchange{Method: "GET", URL: "https://app.example/api/orders/1001", Headers: append(append([]HARHeader{}, owner...), headers...)}
		got, mutates := AccessReplayRefusal(x, owner)
		if mutates {
			t.Errorf("%+v: a GET was reported as a change", headers)
		}
		return got
	}

	for _, h := range []HARHeader{
		{Name: "X-Correlation-ID", Value: bearer},
		{Name: "X-Debug-Trace", Value: "step=2;auth=" + bearer + ";ok"},
		{Name: "Referer", Value: "https://app.example/sso/" + bearer + "/home"},
		{Name: "User-Agent", Value: "App/1.0 (" + bearer + ")"},
		{Name: "X-Correlation-ID", Value: session},
		{Name: "X-Correlation-ID", Value: sessionDecoded},
		{Name: "X-Debug-Trace", Value: "sid:" + sessionDecoded},
		{Name: "Referer", Value: "https://app.example/s/" + session + "/home"},
		{Name: "User-Agent", Value: "App/1.0 (" + sessionDecoded + ")"},
		{Name: "Accept-Language", Value: "en;x=" + session},
	} {
		if got := refusal(owner, HARHeader{Name: "Accept", Value: "application/json"}, h); got != "credential_in_header" {
			t.Errorf("%s: %s: refusal = %q, want credential_in_header", h.Name, h.Value, got)
		}
	}

	// The same headers without the owner's session, and the headers a browser
	// sends next to cookies that only look like a session by their name.
	for name, tc := range map[string]struct {
		owner   []HARHeader
		headers []HARHeader
	}{
		"ordinary headers": {owner, []HARHeader{
			{Name: "X-Correlation-ID", Value: "3f2a9c1e-77b0-4c55-9d0e-1b2c3d4e5f60"},
			{Name: "Referer", Value: "https://app.example/orders"},
			{Name: "User-Agent", Value: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"},
		}},
		"double-submit header": {
			[]HARHeader{{Name: "Cookie", Value: "connect.sid=" + session + "; nonce=alice-nonce-1234"}},
			[]HARHeader{{Name: "X-Nonce", Value: "alice-nonce-1234"}},
		},
		"page to return to": {
			[]HARHeader{{Name: "Cookie", Value: "connect.sid=" + session + "; __Secure-next-auth.callback-url=https%3A%2F%2Fapp.example"}},
			[]HARHeader{{Name: "Origin", Value: "https://app.example"}, {Name: "Referer", Value: "https://app.example/orders"}},
		},
		"flag": {
			[]HARHeader{{Name: "Cookie", Value: "connect.sid=" + session + "; is_authenticated=true"}},
			[]HARHeader{{Name: "HX-Request", Value: "true"}},
		},
		"client name": {
			[]HARHeader{{Name: "X-User-Agent", Value: "App/1.0 (linux; build 42)"}},
			[]HARHeader{{Name: "User-Agent", Value: "App/1.0 (linux; build 42)"}},
		},
		"account in the path of the page": {
			[]HARHeader{{Name: "X-Account-Id", Value: "acct-5521983301"}, {Name: "Authorization", Value: "Bearer " + bearer}},
			[]HARHeader{{Name: "Referer", Value: "https://app.example/accounts/acct-5521983301/orders"}},
		},
	} {
		if got := refusal(tc.owner, tc.headers...); got != "" {
			t.Errorf("%s: refusal = %q, want none", name, got)
		}
	}
}
