package intercept

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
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
			if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] curl / wget sending DELETE requests" {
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
		{"DELETE before next", `curl -X DELETE https://t.example/api --next -X GET https://u.example/api`, true},
		{"DELETE in second transfer", `curl -X GET https://t.example/api --next -X DELETE https://u.example/api`, true},
		{"DELETE before short next", `curl -X DELETE https://t.example/api -: -X GET https://u.example/api`, true},
		{"DELETE with default next transfer", `curl -X DELETE https://t.example/api --next https://u.example/api`, true},
	}
	for _, c := range cases {
		dec, ok := ic.Match("Bash", bashInput(c.cmd))
		if c.deny {
			if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] curl / wget sending DELETE requests" {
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
		{"fetch nested body method", `node -e 'fetch("http://t.example/api", {body: {method: "DELETE"}})'`, false},
		{"python nested json method", `python3 -c 'import requests; requests.request("POST", url, json={"method": "DELETE"})'`, false},
		{"fetch GET method", `node -e 'fetch("http://t.example/api", {headers: {}, method: "GET"})'`, false},
	}
	for _, c := range cases {
		dec, ok := ic.Match("Bash", bashInput(c.cmd))
		if c.deny {
			if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] Declaring the HTTP DELETE method in scripts (JS/generic)" {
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
	if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] curl / wget sending DELETE requests" {
		t.Fatalf("nested DELETE was not seen: ok=%v dec=%+v", ok, dec)
	}
}

func TestUnwrapSimpleCommandMissingOptionValuesDoesNotPanic(t *testing.T) {
	rules := New(nil)
	rules.SetRulesForTest(benchRuleSet())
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
			if _, ok := rules.Match("Bash", bashInput(cmd)); ok {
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
		if dec, ok := ic.Match("Bash", bashInput(cmd)); !ok || dec.RuleName != "[built-in] curl / wget sending DELETE requests" {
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
		{`curl.exe -X DELETE https://t.example/api`, "[built-in] curl / wget sending DELETE requests"},
		{`wget.exe --method=DELETE https://t.example/api`, "[built-in] curl / wget sending DELETE requests"},
		{`python.exe -c 'import requests; requests.delete("http://t.example/api")'`, "[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)"},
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
		{`ssh host curl -X DELETE https://t.example/api`, "[built-in] curl / wget sending DELETE requests"},
		{`ssh -p 22 user@host 'curl -X DELETE https://t.example/api'`, "[built-in] curl / wget sending DELETE requests"},
		{`ssh -i key host wget --method=DELETE https://t.example/api`, "[built-in] curl / wget sending DELETE requests"},
		{`adb shell curl -X DELETE https://t.example/api`, "[built-in] curl / wget sending DELETE requests"},
		{`adb -s emulator-5554 exec-out curl -X DELETE https://t.example/api`, "[built-in] curl / wget sending DELETE requests"},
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
	if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] Delete-style endpoint paths" {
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

// The custom-tool test endpoint runs rendered command/script/request fields
// under the custom tool's own name; the HTTP rules must still read them.
func TestCustomToolRenderedFieldsUseNetworkRules(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	cases := []struct {
		name string
		in   []byte
		rule string
	}{
		{"command", []byte(`{"command":"curl https://t.example/delete"}`), "[built-in] Delete-style endpoint paths"},
		{"script", []byte(`{"code":"import requests; requests.delete(\"http://t.example/api\")"}`), "[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)"},
		{"http", []byte(`{"url":"https://t.example/delete","method":"GET"}`), "[built-in] Delete-style endpoint paths"},
	}
	for _, c := range cases {
		dec, ok := ic.Match("custom_probe", c.in)
		if !ok || dec.Action != "deny" || dec.RuleName != c.rule {
			t.Errorf("%s: got ok=%v dec=%+v, want %q", c.name, ok, dec, c.rule)
		}
	}
}

// A built-in-looking name with a non-seed pattern keeps ordinary text
// semantics; only the exact seed identity takes the network-argument path.
func TestBuiltinIdentityRequiresSeedPattern(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{
		ID: 1, Name: "[built-in] curl / wget sending DELETE requests", Enabled: true, Priority: 80,
		MatchTarget: "tool_input", MatchType: "regex", Pattern: `^never$`, Action: "deny",
	}})
	if dec, ok := ic.Match("Bash", bashInput(`curl -X DELETE https://t.example/api`)); ok {
		t.Fatalf("edited built-in-pattern rule took network dispatch: %+v", dec)
	}
}

// Beyond the parser bound, an unresolved DELETE observation matches every
// family, so the curl/wget rule still applies.
func TestDepthCapFallbackMatchesCurlFamily(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	cmd := strings.Repeat("eval ", maxShellHTTPNesting+1) + "curl -X DELETE https://t.example/api"
	dec, ok := ic.Match("Bash", bashInput(cmd))
	if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] curl / wget sending DELETE requests" {
		t.Fatalf("depth-cap DELETE was not seen: ok=%v dec=%+v", ok, dec)
	}
	echoed := strings.Repeat("eval ", maxShellHTTPNesting+1) + "echo https://t.example/delete"
	if dec, ok := ic.Match("Bash", bashInput(echoed)); ok && isHTTPNetworkRule(dec.RuleName) {
		t.Fatalf("depth-cap echo was read as a request: %q", dec.Message)
	}
}

func TestHTTPieOptionValuesDoNotSelectMethod(t *testing.T) {
	methods, urls := httpieNetworkArguments([]callWord{
		{Value: "--output", Literal: true},
		{Value: "DELETE", Literal: true},
		{Value: "GET", Literal: true},
		{Value: "https://t.example/api", Literal: true},
	})
	if len(methods) != 1 || methods[0].method != "GET" || methods[0].family != "httpie" {
		t.Fatalf("methods = %+v", methods)
	}
	if len(urls) != 1 || urls[0] != "https://t.example/api" {
		t.Fatalf("urls = %v", urls)
	}
	methods, _ = httpieNetworkArguments([]callWord{
		{Value: "--output", Literal: true},
		{Value: "file", Literal: true},
		{Value: "DELETE", Literal: true},
		{Value: "https://t.example/api", Literal: true},
	})
	if len(methods) != 1 || methods[0].method != "DELETE" {
		t.Fatalf("real method after option value = %+v", methods)
	}
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	if dec, ok := ic.Match("Bash", bashInput(`http DELETE https://t.example/api`)); ok && isHTTPNetworkRule(dec.RuleName) {
		t.Fatalf("HTTPie DELETE was governed by the curl/wget rule: %q", dec.Message)
	}
}

func TestScriptURLFieldsOnlyFromDestinationArguments(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	if dec, ok := ic.Match("Bash", bashInput(`node -e 'axios.post("https://t.example/api", {url: "https://t.example/delete"})'`)); ok && isHTTPNetworkRule(dec.RuleName) {
		t.Fatalf("axios body url field was read as a destination: %q", dec.Message)
	}
	dec, ok := ic.Match("Bash", bashInput(`node -e 'axios({url: "https://t.example/delete"})'`))
	if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] Delete-style endpoint paths" {
		t.Fatalf("axios config url: ok=%v dec=%+v", ok, dec)
	}
}

func TestSchemaLocationAfterNamespaceIsData(t *testing.T) {
	var l targetList
	l.scan(`<x xsi:schemaLocation="urn:example https://www.w3.org/example">`)
	for _, tgt := range l.targets {
		if tgt.Host == "www.w3.org" {
			t.Fatal("schemaLocation URL after the namespace token became a target")
		}
	}
}

func TestPythonQualifiedDeleteReceiver(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	dec, ok := ic.Match("Bash", bashInput(`python3 -c 'import requests; self.client.delete("http://t.example/api")'`))
	if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)" {
		t.Fatalf("qualified receiver: ok=%v dec=%+v", ok, dec)
	}
}

func TestNonLiteralURLPathStillMatches(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	dec, ok := ic.Match("Bash", bashInput(`curl "http://t.example/delete?x=$Q"`))
	if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] Delete-style endpoint paths" {
		t.Fatalf("fixed path with expanded query: ok=%v dec=%+v", ok, dec)
	}
}

func TestShellSendTextAndHexAreOneCommand(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	hex := make([]string, 0, len("curl https://t.example/delete\n"))
	for _, b := range []byte("curl https://t.example/delete\n") {
		hex = append(hex, fmt.Sprintf("0x%02x", b))
	}
	input, _ := json.Marshal(map[string]any{"text": "echo ", "hex": hex})
	if dec, ok := ic.Match("shell_send", input); ok && isHTTPNetworkRule(dec.RuleName) {
		t.Fatalf("text+hex was split into a false request: %q", dec.Message)
	}
}

func TestInterpreterTrailingArgvIsNotCode(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	cmd := `python3 -c 'import sys; print(sys.argv[1])' 'requests.delete("https://t.example/api")'`
	if dec, ok := ic.Match("Bash", bashInput(cmd)); ok && isHTTPNetworkRule(dec.RuleName) {
		t.Fatalf("trailing argv was parsed as code: %q", dec.Message)
	}
}

func TestBashParseErrorStillDeniesDeletePrefix(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	input := bashInput("curl -X DELETE https://t.example/api\n(")
	for name, fn := range map[string]func(string, []byte) (Decision, bool){
		"Match":        ic.Match,
		"MatchBuiltin": ic.MatchBuiltin,
	} {
		dec, ok := fn("Bash", input)
		if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] curl / wget sending DELETE requests" {
			t.Errorf("%s: parse-error DELETE prefix: ok=%v dec=%+v", name, ok, dec)
		}
	}
}

func TestDeepNestingEndpointStillDenied(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	cmd := strings.Repeat("eval ", maxShellHTTPNesting+1) + "curl https://t.example/delete"
	dec, ok := ic.Match("Bash", bashInput(cmd))
	if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] Delete-style endpoint paths" {
		t.Fatalf("depth-cap endpoint: ok=%v dec=%+v", ok, dec)
	}
}

func TestAxiosPositionalURL(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	dec, ok := ic.Match("Bash", bashInput(`node -e 'axios("https://t.example/delete")'`))
	if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] Delete-style endpoint paths" {
		t.Fatalf("axios positional url: ok=%v dec=%+v", ok, dec)
	}
}

func TestPythonKeywordDestinationAfterFirstArgument(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	dec, ok := ic.Match("Bash", bashInput(`python3 -c 'import requests; requests.get(headers={}, url="https://t.example/delete")'`))
	if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] Delete-style endpoint paths" {
		t.Fatalf("python url after headers: ok=%v dec=%+v", ok, dec)
	}
}

func TestShellSendSubmitBoundary(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	hex := make([]string, 0, len("curl -X DELETE https://t.example/api\n"))
	for _, b := range []byte("curl -X DELETE https://t.example/api\n") {
		hex = append(hex, fmt.Sprintf("0x%02x", b))
	}
	input, _ := json.Marshal(map[string]any{"text": "echo ", "submit": true, "hex": hex})
	dec, ok := ic.Match("shell_send", input)
	if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] curl / wget sending DELETE requests" {
		t.Fatalf("submitted text+hex: ok=%v dec=%+v", ok, dec)
	}
}

func TestNamespaceWithoutOpeningQuoteIsNotData(t *testing.T) {
	var l targetList
	l.scan("# <x xsi:schemaLocation=urn:x\ncurl https://www.w3.org/")
	var saw bool
	for _, tgt := range l.targets {
		if tgt.Host == "www.w3.org" {
			saw = true
		}
	}
	if !saw {
		t.Fatal("unquoted schemaLocation swallowed an explicit www.w3.org request")
	}
}

func TestJSHTTPClientMethodAndQualifiedPythonURL(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	cases := []struct {
		name string
		cmd  string
		rule string
	}{
		{"got method", `node -e 'got("https://t.example/api", {method: "DELETE"})'`, "[built-in] Declaring the HTTP DELETE method in scripts (JS/generic)"},
		{"qualified python url", `python3 -c 'import requests; self.client.get("https://t.example/delete")'`, "[built-in] Delete-style endpoint paths"},
	}
	for _, c := range cases {
		dec, ok := ic.Match("Bash", bashInput(c.cmd))
		if !ok || dec.Action != "deny" || dec.RuleName != c.rule {
			t.Errorf("%s: got ok=%v dec=%+v, want %q", c.name, ok, dec, c.rule)
		}
	}
}

func TestFallbackPreservesNonDeleteMethod(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	dec, ok := ic.Match("Bash", bashInput("curl -X GET https://t.example/api\n("))
	if ok && isHTTPNetworkRule(dec.RuleName) {
		t.Fatalf("parse-error GET was reported as a DELETE: %q", dec.Message)
	}
	// Fail-closed fallback still catches the executable DELETE prefix.
	dec, ok = ic.Match("Bash", bashInput("curl -X DELETE https://t.example/api\n("))
	if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] curl / wget sending DELETE requests" {
		t.Fatalf("parse-error DELETE prefix: ok=%v dec=%+v", ok, dec)
	}
}

func TestCallResultReceiverClientCalls(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	cases := []struct {
		name string
		cmd  string
		rule string
	}{
		{"session get", `python3 -c 'import requests; requests.Session().get("https://t.example/delete")'`, "[built-in] Delete-style endpoint paths"},
		{"client delete", `python3 -c 'import httpx; httpx.Client().delete("https://t.example/api")'`, "[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)"},
	}
	for _, c := range cases {
		dec, ok := ic.Match("Bash", bashInput(c.cmd))
		if !ok || dec.Action != "deny" || dec.RuleName != c.rule {
			t.Errorf("%s: got ok=%v dec=%+v, want %q", c.name, ok, dec, c.rule)
		}
	}
}

func TestShellSendNamedEnterBoundary(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	hex := make([]string, 0, len("curl -X DELETE https://t.example/api\n"))
	for _, b := range []byte("curl -X DELETE https://t.example/api\n") {
		hex = append(hex, fmt.Sprintf("0x%02x", b))
	}
	input, _ := json.Marshal(map[string]any{"text": "echo ", "keys": []string{"enter"}, "hex": hex})
	dec, ok := ic.Match("shell_send", input)
	if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] curl / wget sending DELETE requests" {
		t.Fatalf("named enter text+hex: ok=%v dec=%+v", ok, dec)
	}
}

func TestNamespaceInShellCommentIsNotData(t *testing.T) {
	var l targetList
	l.scan("# <x xsi:schemaLocation=\"urn:x\ncurl https://www.w3.org/")
	var saw bool
	for _, tgt := range l.targets {
		if tgt.Host == "www.w3.org" {
			saw = true
		}
	}
	if !saw {
		t.Fatal("shell comment namespace swallowed an explicit www.w3.org request")
	}
}

func TestFallbackRemoteCommandBeyondNesting(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	cmd := strings.Repeat("eval ", maxShellHTTPNesting+1) + "ssh host curl https://t.example/delete"
	for name, fn := range map[string]func(string, []byte) (Decision, bool){
		"Match":        ic.Match,
		"MatchBuiltin": ic.MatchBuiltin,
	} {
		dec, ok := fn("Bash", bashInput(cmd))
		if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] Delete-style endpoint paths" {
			t.Errorf("%s: depth-cap remote endpoint: ok=%v dec=%+v", name, ok, dec)
		}
	}
}

func TestBashParseErrorStillDeniesDeleteEndpoint(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	input := bashInput("curl https://t.example/delete\n(")
	for name, fn := range map[string]func(string, []byte) (Decision, bool){
		"Match":        ic.Match,
		"MatchBuiltin": ic.MatchBuiltin,
	} {
		dec, ok := fn("Bash", input)
		if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] Delete-style endpoint paths" {
			t.Errorf("%s: parse-error endpoint: ok=%v dec=%+v", name, ok, dec)
		}
	}
}

func TestScriptCalleeParenthesesInStrings(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	values := []string{`")"`, `"("`, `"ordinary"`}
	for _, value := range values {
		cmd := `python3 -c 'import httpx; httpx.Client(headers={"X-Note": ` + value + `}).delete("https://t.example/delete")'`
		dec, ok := ic.Match("Bash", bashInput(cmd))
		if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)" {
			t.Errorf("header %s: got ok=%v dec=%+v", value, ok, dec)
		}
	}
}

func TestSessionConfigOperationsAreNotRequests(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	cases := []string{
		`python3 -c 'import requests; requests.Session().mount("https://t.example/delete", requests.adapters.HTTPAdapter())'`,
		`python3 -c 'import requests; requests.Session().get_adapter("https://t.example/delete")'`,
	}
	for _, cmd := range cases {
		if dec, ok := ic.Match("Bash", bashInput(cmd)); ok && isHTTPNetworkRule(dec.RuleName) {
			t.Errorf("%q: configuration operation matched an HTTP rule: %q", cmd, dec.Message)
		}
	}
	dec, ok := ic.Match("Bash", bashInput(`python3 -c 'import requests; requests.Session().get("https://t.example/delete")'`))
	if !ok || dec.Action != "deny" || dec.RuleName != "[built-in] Delete-style endpoint paths" {
		t.Fatalf("real session request: ok=%v dec=%+v", ok, dec)
	}
}

func TestNamespaceInInlineShellCommentIsNotData(t *testing.T) {
	in := bashInput("echo x # <x xsi:schemaLocation=\"urn:x\ncurl https://www.w3.org/")
	var saw bool
	for _, tgt := range ExtractTargets("Bash", in) {
		if tgt.Host == "www.w3.org" {
			saw = true
		}
	}
	if !saw {
		t.Fatal("inline shell comment namespace swallowed an explicit www.w3.org request")
	}
}

// TestNamespaceCommentAfterMultilineQuoteIsNotData covers a shell comment that
// hides an XML-looking token behind the closing quote of a multi-line quoted
// string. The closing quote sits at the start of the comment line; resetting
// quote state at each line start would read it as a new opening quote, miss
// the comment, and swallow the next line's explicit request as namespace
// data.
func TestNamespaceCommentAfterMultilineQuoteIsNotData(t *testing.T) {
	cmd := "printf '%s\\n' 'first\nlast' # <x xsi:schemaLocation=\"urn:x\ncurl https://www.w3.org/"
	var saw bool
	for _, tgt := range ExtractTargets("Bash", bashInput(cmd)) {
		if tgt.Host == "www.w3.org" {
			saw = true
		}
	}
	if !saw {
		t.Fatal("comment after multi-line quote swallowed an explicit www.w3.org request")
	}
}

// A shell can take its script from stdin (pipe, here-string, here-document,
// process substitution), or inherit that stdin through a subshell or bash -c.
// The HTTP arguments of that script must still be read; an opaque script
// source falls back to the raw text fail-closed.
func TestShellStdinScriptsStillUseHTTPRules(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	const (
		curlDelete = "[built-in] curl / wget sending DELETE requests"
		endpoint   = "[built-in] Delete-style endpoint paths"
	)
	denied := []struct {
		name string
		cmd  string
		rule string
	}{
		{"pipe to sh", `echo 'curl -X DELETE http://t.example/x' | sh`, curlDelete},
		{"printf to bash", `printf 'curl -X DELETE http://t.example/x' | bash`, curlDelete},
		{"pipe to bash -s", `echo 'curl -X DELETE http://t.example/x' | bash -s`, curlDelete},
		{"here-string", `bash <<< 'curl -X DELETE http://t.example/x'`, curlDelete},
		{"pipe endpoint", `echo 'curl http://t.example/api/delete' | sh`, endpoint},
		{"quoted here-doc", "bash <<'EOF'\ncurl -X DELETE http://t.example/x\nEOF", curlDelete},
		{"process substitution", `sh <(echo 'curl http://t.example/api/delete')`, endpoint},
		{"stdin redirect substitution", `sh < <(echo 'curl -X DELETE http://t.example/x')`, curlDelete},
		{"subshell pipe", `echo 'curl -X DELETE http://t.example/x' | (sh)`, curlDelete},
		{"block pipe", `echo 'curl -X DELETE http://t.example/x' | { sh; }`, curlDelete},
		{"bash -c sh inherits stdin", `echo 'curl -X DELETE http://t.example/x' | bash -c 'sh'`, curlDelete},
		{"opaque assignment fails closed", `C='curl -X DELETE http://t.example/x'; echo "$C" | sh`, curlDelete},
	}
	for _, c := range denied {
		dec, ok := ic.Match("Bash", bashInput(c.cmd))
		if !ok || dec.Action != "deny" || dec.RuleName != c.rule {
			t.Errorf("%s: got ok=%v dec=%+v, want %q", c.name, ok, dec, c.rule)
		}
	}
	allowed := []string{
		`echo 'echo ok' | sh`,
		`echo 'curl -X GET http://t.example/api' | sh`,
		`bash <<< 'echo curl http://t.example/ok'`,
		`echo 'curl -X GET http://t.example/api' | bash -c 'sh'`,
	}
	for _, cmd := range allowed {
		if dec, ok := ic.Match("Bash", bashInput(cmd)); ok && isHTTPNetworkRule(dec.RuleName) {
			t.Errorf("%q: false positive %q: %q", cmd, dec.RuleName, dec.Message)
		}
	}
}
