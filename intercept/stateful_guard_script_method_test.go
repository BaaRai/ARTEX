package intercept

import (
	"encoding/json"
	"testing"
)

// TestClassifyHTTPActionScriptPositionalMethodMutations pins the mutation
// lease for script HTTP calls that carry the method as a positional string
// or behind a Perl arrow call. requests.request("POST", url) is the
// canonical requests spelling, http.client and aiohttp take the same shape,
// and LWP::UserAgent sends $ua->post(...) with no dot for the dotted
// pattern to see. Each mutating command here was classified read-only, so
// it could run beside another intent's mutation of the same stateful host
// and be recorded as that host's read-only baseline.
func TestClassifyHTTPActionScriptPositionalMethodMutations(t *testing.T) {
	cases := []struct {
		name    string
		command string
		wantMut bool
	}{
		{"python_requests_request_post", `python3 -c 'import requests; requests.request("POST", "https://target.lab.local/api", json={"a": 1})'`, true},
		{"python_requests_request_lower_delete", `python3 -c 'import requests; requests.request("delete", "https://target.lab.local/api/1")'`, true},
		{"python_session_request_put", `python3 -c 'import requests; s = requests.Session(); s.request("PUT", "https://target.lab.local/api")'`, true},
		{"python_httpx_request_patch", `python3 -c 'import httpx; httpx.request("PATCH", "https://target.lab.local/api")'`, true},
		{"python_requests_request_patch", `python3 -c 'import requests; requests.request("PATCH", "https://target.lab.local/api")'`, true},
		{"python_http_client_request_patch", `python3 -c 'import http.client; c = http.client.HTTPSConnection("target.lab.local"); c.request("PATCH", "/api", body="a=1")'`, true},
		{"python_aiohttp_request_post", `python3 -c 'import aiohttp; s.request("POST", "https://target.lab.local/api")'`, true},
		{"python_http_client_request_post", `python3 -c 'import http.client; c = http.client.HTTPSConnection("target.lab.local"); c.request("POST", "/api", body="a=1")'`, true},
		{"python_requests_request_get", `python3 -c 'import requests; requests.request("GET", "https://target.lab.local/api")'`, false},
		{"python_session_request_head", `python3 -c 'import requests; s.request("HEAD", "https://target.lab.local/api")'`, false},
		{"perl_lwp_post", `perl -MLWP::UserAgent -e '$ua = LWP::UserAgent->new; $ua->post("https://target.lab.local/api", [a => 1])'`, true},
		{"perl_lwp_delete", `perl -MLWP::UserAgent -e '$ua->delete("https://target.lab.local/api/1")'`, true},
		{"perl_lwp_get", `perl -MLWP::UserAgent -e '$ua->get("https://target.lab.local/api")'`, false},
		{"python_urllib_request_data", `python3 -c 'import urllib.request as u; req = u.Request("https://target.lab.local/api", data=b"a=1"); u.urlopen(req)'`, true},
		{"python_urllib_request_positional_data", `python3 -c 'import urllib.request as u; req = u.Request("https://target.lab.local/api", b"a=1"); u.urlopen(req)'`, true},
		{"python_urllib_request_no_data", `python3 -c 'import urllib.request as u; req = u.Request("https://target.lab.local/api"); u.urlopen(req)'`, false},
		{"python_urllib_request_data_none", `python3 -c 'import urllib.request as u; req = u.Request("https://target.lab.local/api", data=None); u.urlopen(req)'`, false},
		{"python_requests_prepared_request_post", `python3 -c 'import requests; req = requests.Request("POST", "https://target.lab.local/api"); requests.Session().send(req.prepare())'`, true},
		{"python_printed_documentation", `python3 -c 'print("requests.request(\"POST\", url) sends a body")'`, false},
		// A data= inside the quoted URL is query text, not a body: the
		// request stays a GET.
		{"python_urllib_request_url_data_query", `python3 -c 'import urllib.request as u; u.urlopen(u.Request("https://target.lab.local/api?data=abc"))'`, false},
		{"python_urllib_request_url_data_query_and_body", `python3 -c 'import urllib.request as u; u.urlopen(u.Request("https://target.lab.local/api?data=abc", data=b"a=1"))'`, true},
		// The data= keyword sits after a nested call building the URL, so
		// a scan that stops at the first closing paren never reaches it.
		{"python_urllib_request_nested_url_data", `python3 -c 'import urllib.request as u; req = u.Request(build(url), data=body); u.urlopen(req)'`, true},
		{"python_urllib_request_deep_nested_url_data", `python3 -c 'import urllib.request as u; req = u.Request(f(g(x)), data=body); u.urlopen(req)'`, true},
		{"python_urllib_request_nested_url_data_none", `python3 -c 'import urllib.request as u; req = u.Request(build(url), data=None); u.urlopen(req)'`, false},
		// Positional urllib bodies supplied through variables send a POST
		// even though neither the URL nor the body is a literal.
		{"python_urllib_request_positional_var_body", `python3 -c 'import urllib.request as u; req = u.Request("https://target.lab.local/api", body); u.urlopen(req)'`, true},
		{"python_urllib_request_positional_var_url_and_body", `python3 -c 'import urllib.request as u; url_var = "https://target.lab.local/api"; req = u.Request(url_var, body); u.urlopen(req)'`, true},
		{"python_urllib_request_positional_none", `python3 -c 'import urllib.request as u; req = u.Request(url, None); u.urlopen(req)'`, false},
		{"python_urllib_request_positional_literal_url_none", `python3 -c 'import urllib.request as u; req = u.Request("https://target.lab.local/api", None); u.urlopen(req)'`, false},
		{"python_urllib_from_import_positional_vars", `python3 -c 'from urllib.request import Request; url = "https://target.lab.local/api"; req = Request(url, payload)'`, true},
		// urlopen takes the body the same way, and its quoted URL query
		// text is not a data= argument either.
		{"python_urllib_urlopen_data_kwarg", `python3 -c 'import urllib.request as u; u.urlopen("https://target.lab.local/api", data=body)'`, true},
		{"python_urllib_urlopen_positional_body", `python3 -c 'import urllib.request as u; u.urlopen(url, body)'`, true},
		{"python_urllib_urlopen_data_none", `python3 -c 'import urllib.request as u; u.urlopen("https://target.lab.local/api", data=None)'`, false},
		{"python_urllib_urlopen_url_data_query", `python3 -c 'import urllib.request as u; u.urlopen("https://target.lab.local/api?data=abc")'`, false},
		// A data= nested inside another argument is not the constructor
		// body argument.
		{"python_urllib_request_nested_data_kwarg", `python3 -c 'import urllib.request as u; req = u.Request("https://target.lab.local/api", headers=make(data=body)); u.urlopen(req)'`, false},
		// requests.Request takes (method, url): the same two-identifier
		// shape is a read there, even when urllib is also imported.
		{"python_requests_request_var_method_get", `python3 -c 'import requests; method = "GET"; url = "https://target.lab.local/api"; req = requests.Request(method, url)'`, false},
		{"python_requests_request_var_method_with_urllib_import", `python3 -c 'import urllib.request as u; import requests; req = requests.Request(method, url)'`, false},
		{"python_requests_request_literal_get_with_urllib_import", `python3 -c 'import urllib.request as u; import requests; req = requests.Request("GET", "https://target.lab.local/api")'`, false},
		// Printed documentation keeps its exclusion when the literal
		// carries statement punctuation before the call shape.
		{"python_printed_documentation_semicolon", "python3 <<'EOF'\nprint(\"example; requests.request('POST', 'https://target.lab.local/api')\")\nEOF", false},
		{"python_printed_documentation_brace", "python3 <<'EOF'\nprint(\"example { requests.request('POST', 'https://target.lab.local/api') }\")\nEOF", false},
		{"python_printed_request_data_documentation", "python3 <<'EOF'\nprint(\"example; Request(url, data=body)\")\nEOF", false},
		// A real call after a printed literal with punctuation is code.
		{"python_printed_semicolon_then_post", `python3 -c 'import requests; print("a;b"); requests.request("POST", "https://target.lab.local/api")'`, true},
		{"python_printed_documentation_after_import_line", "python3 <<'EOF'\nimport requests\nprint(\"example; requests.request('POST', 'https://target.lab.local/api')\")\nEOF", false},
		// An apostrophe in a trailing comment is comment text, not the
		// start of a literal that swallows the next statement.
		{"python_comment_apostrophe_then_patch", "python3 <<'EOF'\nimport requests\nprint(\"ok\")  # don't\nrequests.request(\"PATCH\", \"https://target.lab.local/api\")\nEOF", true},
		// A comment between arguments is not part of the next argument,
		// so the data= after it still counts as the body.
		{"python_urllib_urlopen_comment_before_data", "python3 <<'EOF'\nimport urllib.request as u\nu.urlopen(url=\"https://target.lab.local/api\", # body follows\n          data=b\"a=1\")\nEOF", true},
		{"python_urllib_request_comment_before_data", "python3 <<'EOF'\nimport urllib.request as u\nreq = u.Request(url=\"https://target.lab.local/api\", # body follows\n                data=b\"a=1\")\nEOF", true},
		// A hash inside a quoted URL is fragment text, not a comment, and
		// data=None after a comment is still the no-body form.
		{"python_urllib_urlopen_hash_url_data_none", `python3 -c 'import urllib.request as u; u.urlopen("https://target.lab.local/api#frag", data=None)'`, false},
		{"python_urllib_urlopen_comment_before_data_none", "python3 <<'EOF'\nimport urllib.request as u\nu.urlopen(\"https://target.lab.local/api\", # no body\n          data=None)\nEOF", false},
		// Only the Python constant None is an absent body. Names that
		// spell the same idea in other languages can hold bytes here.
		{"python_urllib_urlopen_data_nil", `python3 -c 'import urllib.request as u; nil = b"a=1"; u.urlopen("https://target.lab.local/api", data=nil)'`, true},
		{"python_urllib_urlopen_data_null", `python3 -c 'import urllib.request as u; null = b"a=1"; u.urlopen("https://target.lab.local/api", data=null)'`, true},
		{"python_urllib_request_data_none_upper", `python3 -c 'import urllib.request as u; NONE = b"a=1"; req = u.Request("https://target.lab.local/api", data=NONE)'`, true},
		{"python_urllib_request_positional_nil", `python3 -c 'import urllib.request as u; nil = b"a=1"; req = u.Request("https://target.lab.local/api", nil)'`, true},
		// An alias that only changes the case of urlopen is the same
		// call, and its data=None form is still the no-body read.
		{"python_urllib_urlopen_case_alias_data", "python3 <<'EOF'\nfrom urllib.request import urlopen as URLopen\nURLopen(\"https://target.lab.local/api\", data=b\"a=1\")\nEOF", true},
		{"python_urllib_urlopen_case_alias_data_none", "python3 <<'EOF'\nfrom urllib.request import urlopen as URLopen\nURLopen(\"https://target.lab.local/api\", data=None)\nEOF", false},
		// A backslash-newline continuation between arguments is not
		// part of the next argument, so the data= after it counts
		// for urlopen and Request alike, and data=None after one is
		// still the no-body form.
		{"python_urllib_urlopen_continuation_before_data", "python3 <<'EOF'\nimport urllib.request as u\nu.urlopen(url=\"https://target.lab.local/api\", \\\n          data=b\"a=1\")\nEOF", true},
		{"python_urllib_request_continuation_before_data", "python3 <<'EOF'\nimport urllib.request as u\nreq = u.Request(url=\"https://target.lab.local/api\", \\\n                data=b\"a=1\")\nEOF", true},
		{"python_urllib_urlopen_continuation_before_data_none", "python3 <<'EOF'\nimport urllib.request as u\nu.urlopen(\"https://target.lab.local/api\", \\\n          data=None)\nEOF", false},
		{"python_urllib_request_continuation_before_data_none", "python3 <<'EOF'\nimport urllib.request as u\nreq = u.Request(\"https://target.lab.local/api\", \\\n                data=None)\nEOF", false},
		// The continuation joins the lines, so it can also split the
		// keyword itself.
		{"python_urllib_urlopen_continuation_in_data_keyword", "python3 <<'EOF'\nimport urllib.request as u\nu.urlopen(\"https://target.lab.local/api\", da\\\nta=b\"a=1\")\nEOF", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input, _ := json.Marshal(map[string]string{"command": tc.command})
			hosts, mutating := ClassifyHTTPAction("Bash", input, "", "")
			if mutating != tc.wantMut {
				t.Errorf("ClassifyHTTPAction(%q) mutating = %v, want %v (hosts %v)", tc.command, mutating, tc.wantMut, hosts)
			}
		})
	}
}

// TestClassifyHTTPActionShellEscapedFallback pins the unparseable-text
// fallback for a shell-escaped script. The trailing syntax error stops
// the shell parse, but Bash runs the complete first line before it
// rejects the second, so the escaped quotes in the raw text must not
// hide the body argument from the scan. A data= inside the quoted URL
// and a printed example stay reads under the same decoding.
func TestClassifyHTTPActionShellEscapedFallback(t *testing.T) {
	cases := []struct {
		name    string
		command string
		wantMut bool
	}{
		{"urlopen_data", "python3 -c \"import urllib.request as r; r.urlopen(\\\"http://h/x\\\", data=b\\\"a=1\\\")\"\n(", true},
		{"urlopen_url_data_query", "python3 -c \"import urllib.request as r; r.urlopen(\\\"http://h/x?data=abc\\\")\"\n(", false},
		{"printed_request_data", "python3 -c \"print(\\\"example; Request(url, data=body)\\\")\"", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input, _ := json.Marshal(map[string]string{"command": tc.command})
			hosts, mutating := ClassifyHTTPAction("Bash", input, tc.command, "")
			if mutating != tc.wantMut {
				t.Errorf("ClassifyHTTPAction(%q) mutating = %v, want %v (hosts %v)", tc.command, mutating, tc.wantMut, hosts)
			}
		})
	}
}
