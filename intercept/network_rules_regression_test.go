package intercept

import (
	"strings"
	"testing"
)

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// A method-looking value inside a header, a request body or an option value
// is data: only the argv position of -X/--request names the request method.
func TestCurlMethodArgumentsUseArgvPositions(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	cases := []struct {
		name string
		cmd  string
		deny bool
	}{
		{"header value", `curl -H 'X-Note: -X DELETE' https://t.example/api`, false},
		{"long header value", `curl --header 'X-Note: -X DELETE' https://t.example/api`, false},
		{"attached data value", `curl -d' -X DELETE' https://t.example/api`, false},
		{"data value", `curl --data 'x -X DELETE' https://t.example/api`, false},
		{"output argument named X", `curl -oX DELETE http://t`, false},
		{"real method after header", `curl -H 'X-Note: -X DELETE' -X DELETE https://t.example/api`, true},
		{"attached short method", `curl -sXDELETE https://t.example/api`, true},
		{"long request method", `curl --request DELETE https://t.example/api`, true},
	}
	for _, c := range cases {
		dec, ok := ic.Match("Bash", bashInput(c.cmd))
		if c.deny {
			if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] curl/wget DELETE" {
				t.Errorf("%s: got ok=%v dec=%+v, want curl/wget DELETE", c.name, ok, dec)
			}
			continue
		}
		if ok && isHTTPNetworkRule(dec.RuleName) {
			t.Errorf("%s: false positive from %q: %q", c.name, dec.RuleName, dec.Message)
		}
	}
}

// curl uses the last -X value of each transfer; --next starts another
// transfer, and a DELETE before it still reaches its own URL.
func TestCurlLastMethodPerTransferWins(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	cases := []struct {
		name string
		cmd  string
		deny bool
	}{
		{"last method GET", `curl -X DELETE -X GET https://t.example/api`, false},
		{"last long method GET", `curl --request=DELETE --request=GET https://t.example/api`, false},
		{"GET then next without method", `curl -X GET --next https://t.example/api`, false},
		{"last method DELETE", `curl -X GET -X DELETE https://t.example/api`, true},
		{"DELETE before next", `curl -X DELETE --next -X GET https://t.example/api https://u.example/api`, true},
		{"DELETE in second transfer", `curl -X GET --next -X DELETE https://t.example/api https://u.example/api`, true},
		{"DELETE before short next", `curl -X DELETE -: -X GET https://t.example/api https://u.example/api`, true},
		{"DELETE with default next transfer", `curl -X DELETE --next https://t.example/api https://u.example/api`, true},
	}
	for _, c := range cases {
		dec, ok := ic.Match("Bash", bashInput(c.cmd))
		if c.deny {
			if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] curl/wget DELETE" {
				t.Errorf("%s: got ok=%v dec=%+v, want curl/wget DELETE", c.name, ok, dec)
			}
			continue
		}
		if ok && isHTTPNetworkRule(dec.RuleName) {
			t.Errorf("%s: false positive from %q: %q", c.name, dec.RuleName, dec.Message)
		}
	}
}

// Request options are read as arguments, so method may appear after headers or
// other options; a method inside a nested body object stays data.
func TestScriptRequestOptionsAnyOrder(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	cases := []struct {
		name string
		cmd  string
		deny bool
	}{
		{"fetch after headers", `node -e 'fetch("http://t.example/api", {headers: {}, method: "DELETE"})'`, true},
		{"fetch quoted key", `node -e 'fetch("http://t.example/api", {"method": "DELETE"})'`, true},
		{"python method after url", `python3 -c 'import requests; requests.request(url="http://t.example/api", method="DELETE")'`, true},
		{"python method after positional url", `python3 -c 'import requests; requests.request("http://t.example/api", method="DELETE")'`, true},
		{"fetch nested body method", `node -e 'fetch("http://t.example/api", {body: {method: "DELETE"}})'`, false},
		{"python nested json method", `python3 -c 'import requests; requests.request("POST", url, json={"method": "DELETE"})'`, false},
		{"fetch GET method", `node -e 'fetch("http://t.example/api", {headers: {}, method: "GET"})'`, false},
	}
	for _, c := range cases {
		dec, ok := ic.Match("Bash", bashInput(c.cmd))
		if c.deny {
			if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] JS HTTP DELETE" {
				t.Errorf("%s: got ok=%v dec=%+v, want JS HTTP DELETE", c.name, ok, dec)
			}
			continue
		}
		if ok && isHTTPNetworkRule(dec.RuleName) {
			t.Errorf("%s: false positive from %q: %q", c.name, dec.RuleName, dec.Message)
		}
	}
}

// A client call spelling inside a script string or comment performs no
// request and must not be read as one.
func TestScriptMethodDetectionSkipsStringsAndComments(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	cases := []struct {
		name string
		cmd  string
		deny bool
	}{
		{"python print string", `python3 -c 'print("requests.delete(")'`, false},
		{"python axios string", `python3 -c 'print("axios.delete(")'`, false},
		{"python comment", "python3 -c '# requests.delete(\"http://t.example/x\")\nprint(\"ok\")'", false},
		{"node print string", `node -e 'console.log("fetch(u, {method: \"DELETE\"})")'`, false},
		{"python variable string", `python3 -c 's = "requests.delete("; print(s)'`, false},
		{"real python delete", `python3 -c 'import requests; requests.delete("http://t.example/api")'`, true},
		{"real node fetch", `node -e 'fetch("http://t.example/api", {method: "DELETE"})'`, true},
	}
	for _, c := range cases {
		dec, ok := ic.Match("Bash", bashInput(c.cmd))
		if c.deny {
			if !ok || dec.Action != "deny" {
				t.Errorf("%s: got ok=%v dec=%+v, want deny", c.name, ok, dec)
			}
			continue
		}
		if ok && isHTTPNetworkRule(dec.RuleName) {
			t.Errorf("%s: false positive from %q: %q", c.name, dec.RuleName, dec.Message)
		}
	}
}

func TestNestedShellDepthKeepsDelete(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	cmd := `curl -X DELETE https://t.example/api`
	for i := 0; i < 4; i++ {
		cmd = "bash -c " + shellQuote(cmd)
	}
	dec, ok := ic.Match("Bash", bashInput(cmd))
	if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] curl/wget DELETE" {
		t.Fatalf("nested DELETE was not seen: ok=%v dec=%+v", ok, dec)
	}
}

func TestUnwrapSimpleCommandMissingOptionValuesDoesNotPanic(t *testing.T) {
	empty := New(nil)
	empty.SetRulesForTest(nil)
	commands := []string{"env -u", "env --unset", "timeout -k", "timeout -s", "nice -n", "sudo -u", "stdbuf -i", "ssh -p", "adb shell -e"}
	for _, cmd := range commands {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%q panicked: %v", cmd, r)
				}
			}()
			methods, _ := shellNetworkArguments(cmd, 0)
			if len(methods) != 0 {
				t.Errorf("%q declared methods %+v", cmd, methods)
			}
			if _, ok := empty.Match("Bash", bashInput(cmd)); ok {
				t.Errorf("%q matched a rule", cmd)
			}
		}()
	}
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	for _, cmd := range []string{
		`env -u FOO curl -X DELETE https://t.example/api`,
		`timeout -k 5 30 curl -X DELETE https://t.example/api`,
		`nice -n 5 curl -X DELETE https://t.example/api`,
		`sudo -u root curl -X DELETE https://t.example/api`,
		`stdbuf -i 0 curl -X DELETE https://t.example/api`,
	} {
		if dec, ok := ic.Match("Bash", bashInput(cmd)); !ok || dec.RuleName != "[built-in] curl/wget DELETE" {
			t.Errorf("%q: got ok=%v dec=%+v", cmd, ok, dec)
		}
	}
}

func TestHTTPClientExeSuffix(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	cases := []struct {
		cmd  string
		rule string
	}{
		{`curl.exe -X DELETE https://t.example/api`, "[built-in] curl/wget DELETE"},
		{`wget.exe --method=DELETE https://t.example/api`, "[built-in] curl/wget DELETE"},
		{`python.exe -c 'import requests; requests.delete("http://t.example/api")'`, "[built-in] Python HTTP DELETE"},
	}
	for _, c := range cases {
		dec, ok := ic.Match("Bash", bashInput(c.cmd))
		if !ok || dec.Action != "deny" || dec.RuleName != c.rule {
			t.Errorf("%q: got ok=%v dec=%+v, want %q", c.cmd, ok, dec, c.rule)
		}
	}
}

func TestRemoteWrappersKeepDeleteMethod(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	cases := []struct {
		cmd  string
		rule string
	}{
		{`ssh host curl -X DELETE https://t.example/api`, "[built-in] curl/wget DELETE"},
		{`ssh -p 22 user@host 'curl -X DELETE https://t.example/api'`, "[built-in] curl/wget DELETE"},
		{`ssh -i key host wget --method=DELETE https://t.example/api`, "[built-in] curl/wget DELETE"},
		{`adb shell curl -X DELETE https://t.example/api`, "[built-in] curl/wget DELETE"},
		{`adb -s emulator-5554 exec-out curl -X DELETE https://t.example/api`, "[built-in] curl/wget DELETE"},
	}
	for _, c := range cases {
		dec, ok := ic.Match("Bash", bashInput(c.cmd))
		if !ok || dec.Action != "deny" || dec.RuleName != c.rule {
			t.Errorf("%q: got ok=%v dec=%+v, want %q", c.cmd, ok, dec, c.rule)
		}
	}
	if dec, ok := ic.Match("Bash", bashInput(`ssh host echo https://t.example/delete`)); ok && isHTTPNetworkRule(dec.RuleName) {
		t.Fatalf("remote echo was read as a request: %q", dec.Message)
	}
}

// URL paths come from HTTP client arguments, not from a conservative scan of
// echoed text or request bodies.
func TestHTTPRulesUseClientArgumentsNotEchoedText(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	cases := []struct {
		name string
		cmd  string
		deny bool
	}{
		{"echo URL", `echo https://t.example/delete`, false},
		{"printf URL", `printf '%s' 'https://t.example/delete'`, false},
		{"data URL", `curl -d 'https://t.example/delete' http://t.example/api`, false},
		{"referer header", `curl -H 'Referer: https://t.example/delete' http://t.example/api`, false},
		{"python print URL", `python3 -c 'print("https://t.example/delete")'`, false},
		{"curl URL", `curl https://t.example/delete`, true},
		{"python get URL", `python3 -c 'import requests; requests.get("https://t.example/delete")'`, true},
	}
	for _, c := range cases {
		dec, ok := ic.Match("Bash", bashInput(c.cmd))
		if c.deny {
			if !ok || dec.Action != "deny" || !strings.Contains(dec.Message, "/delete") {
				t.Errorf("%s: got ok=%v dec=%+v, want /delete denial", c.name, ok, dec)
			}
			continue
		}
		if ok && isHTTPNetworkRule(dec.RuleName) {
			t.Errorf("%s: false positive from %q: %q", c.name, dec.RuleName, dec.Message)
		}
	}
}

func TestExplicitNamespaceRequestStillSubjectToEndpointRule(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	dec, ok := ic.Match("Bash", bashInput(`curl https://www.w3.org/delete`))
	if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] Delete-style paths" {
		t.Fatalf("explicit namespace-host request was not denied: ok=%v dec=%+v", ok, dec)
	}
	if dec, ok := ic.Match("Bash", bashInput(`curl -d '<x xmlns="http://www.w3.org/2001/XMLSchema">/delete</x>' http://t.example/api`)); ok && isHTTPNetworkRule(dec.RuleName) {
		t.Fatalf("namespace data was read as a request path: %q", dec.Message)
	}
	var dataList targetList
	dataList.scan(`xml = "<x xmlns=\"http://www.w3.org/2001/XMLSchema\">"`)
	for _, tgt := range dataList.targets {
		if namespaceHosts[tgt.Host] {
			t.Fatalf("XML namespace attribute %q was read as a target", tgt.Host)
		}
	}
}
