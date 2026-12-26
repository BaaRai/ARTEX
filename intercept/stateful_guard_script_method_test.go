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
