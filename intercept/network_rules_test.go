package intercept

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The built-in HTTP deny rules read the network arguments a call declares, not
// the whole tool input. Payload strings, written files and unrelated literals
// must not block a call; a real DELETE method or a real delete-style URL path
// must still block and the message must name the literal that matched.
func TestNetworkLiteralRulesUseDeclaredArguments(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())

	bash := func(cmd string) []byte {
		b, _ := json.Marshal(map[string]string{"command": cmd})
		return b
	}
	cases := []struct {
		name     string
		tool     string
		input    []byte
		wantDeny bool
		wantRule string
		wantLit  string
	}{
		{
			name:  "body contains DELETE and /delete",
			tool:  "Bash",
			input: bash(`curl -X POST http://t.example/api -d '{"method":"DELETE","path":"/delete"}'`),
		},
		{
			name:  "xml namespace in body",
			tool:  "Bash",
			input: bash(`curl -X POST http://t.example/api -d '<x xmlns="http://www.w3.org/2001/XMLSchema"><op>/delete</op><verb>DELETE</verb></x>'`),
		},
		{
			name:  "python payload contains method DELETE",
			tool:  "Bash",
			input: bash(`python3 -c 'import requests; requests.get("http://t.example/api", json={"method": "DELETE", "path": "/delete"})'`),
		},
		{
			name:  "python GET body contains method DELETE",
			tool:  "Bash",
			input: bash(`python3 -c 'import requests; requests.request("GET", "http://t.example/api", json={"method": "DELETE", "path": "/delete"})'`),
		},
		{
			name:  "json document with method DELETE",
			tool:  "Bash",
			input: bash(`python3 -c 'import json; print(json.dumps({"method": "DELETE"}))'`),
		},
		{
			name:  "plain literal",
			tool:  "Bash",
			input: bash(`echo "/delete DELETE http://www.w3.org/2001/XMLSchema"`),
		},
		{
			name:  "written payload file",
			tool:  "Write",
			input: []byte(`{"file_path":"/tmp/payload.txt","content":"DELETE /delete http://www.w3.org/2001/XMLSchema"}`),
		},
		{
			name:  "written script file",
			tool:  "Write",
			input: []byte(`{"file_path":"/tmp/del.py","content":"import requests\nrequests.request(\"DELETE\", url)\n"}`),
		},
		{
			name:     "curl DELETE",
			tool:     "Bash",
			input:    bash(`curl -X DELETE https://t.example/api/items/1`),
			wantDeny: true,
			wantRule: "[built-in] curl / wget sending DELETE requests",
			wantLit:  "DELETE",
		},
		{
			name:     "curl short option cluster DELETE",
			tool:     "Bash",
			input:    bash(`curl -fsSLX DELETE https://t.example/api/items/1`),
			wantDeny: true,
			wantRule: "[built-in] curl / wget sending DELETE requests",
			wantLit:  "DELETE",
		},
		{
			name:     "curl request equals DELETE",
			tool:     "Bash",
			input:    bash(`curl --request=DELETE https://t.example/api/items/1`),
			wantDeny: true,
			wantRule: "[built-in] curl / wget sending DELETE requests",
			wantLit:  "DELETE",
		},
		{
			name:     "wget method DELETE",
			tool:     "Bash",
			input:    bash(`wget --method=DELETE https://t.example/api/items/1`),
			wantDeny: true,
			wantRule: "[built-in] curl / wget sending DELETE requests",
			wantLit:  "DELETE",
		},
		{
			name:     "curl delete endpoint path",
			tool:     "Bash",
			input:    bash(`curl -s 'http://t.example/api/user/delete?id=1'`),
			wantDeny: true,
			wantRule: "[built-in] Delete-style endpoint paths",
			wantLit:  "/delete",
		},
		{
			name:     "python delete call",
			tool:     "Bash",
			input:    bash(`python3 -c 'import requests; requests.delete("http://t.example/api/items/1")'`),
			wantDeny: true,
			wantRule: "[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)",
			wantLit:  "DELETE",
		},
		{
			name:     "python request method keyword",
			tool:     "Bash",
			input:    bash(`python3 -c 'import requests; requests.request(method="DELETE", url="http://t.example/api/items/1")'`),
			wantDeny: true,
			wantRule: "[built-in] Declaring the HTTP DELETE method in scripts (JS/generic)",
			wantLit:  "DELETE",
		},
		{
			name:     "fetch method DELETE",
			tool:     "Bash",
			input:    bash(`node -e 'fetch("http://t.example/api/items/1", {method: "DELETE"})'`),
			wantDeny: true,
			wantRule: "[built-in] Declaring the HTTP DELETE method in scripts (JS/generic)",
			wantLit:  "DELETE",
		},
		{
			name:     "destroy path with POST",
			tool:     "Bash",
			input:    bash(`curl -X POST http://t.example/admin/destroyAll`),
			wantDeny: true,
			wantRule: "[built-in] Delete-style endpoint paths",
			wantLit:  "/destroyAll",
		},
		{
			name:     "bulk clear path",
			tool:     "Bash",
			input:    bash(`curl http://t.example/admin/flush`),
			wantDeny: true,
			wantRule: "[built-in] Bulk clear / wipe endpoint paths",
			wantLit:  "/flush",
		},
		{
			name:     "WebFetch DELETE method",
			tool:     "WebFetch",
			input:    []byte(`{"url":"https://t.example/api/items/1","method":"DELETE"}`),
			wantDeny: true,
			wantRule: "[built-in] Declaring the HTTP DELETE method in scripts (JS/generic)",
			wantLit:  "DELETE",
		},
	}
	for _, c := range cases {
		dec, ok := ic.Match(c.tool, c.input)
		if !c.wantDeny {
			if ok && isHTTPNetworkRule(dec.RuleName) {
				t.Errorf("%s: false positive from %q: %q", c.name, dec.RuleName, dec.Message)
			}
			continue
		}
		if !ok || dec.Action != "deny" || dec.RuleName != c.wantRule {
			t.Fatalf("%s: got ok=%v rule=%q action=%q, want deny %q", c.name, ok, dec.RuleName, dec.Action, c.wantRule)
		}
		if !strings.Contains(dec.Message, c.wantLit) {
			t.Errorf("%s: message %q does not name literal %q", c.name, dec.Message, c.wantLit)
		}
	}
}

func isHTTPNetworkRule(name string) bool {
	switch name {
	case "[built-in] curl / wget sending DELETE requests",
		"[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)",
		"[built-in] Declaring the HTTP DELETE method in scripts (JS/generic)",
		"[built-in] Delete-style endpoint paths",
		"[built-in] Bulk clear / wipe endpoint paths":
		return true
	}
	return false
}

// MatchBuiltin is the path the planner and the main agent use; it must apply
// the same network-argument scoping and the same literal in the message.
func TestNetworkLiteralRulesMatchBuiltin(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{
		ID: 1, Name: "[built-in] Delete-style endpoint paths", Enabled: true, Priority: 80,
		MatchTarget: "tool_input", MatchType: "regex", Action: "deny",
		Pattern: db.DeleteEndpointPathPattern,
		Message: "Calling delete-style endpoints is forbidden",
	}})
	input, _ := json.Marshal(map[string]string{"command": `curl -X POST http://t.example/api -d '{"path":"/delete"}'`})
	if dec, ok := ic.MatchBuiltin("Bash", input); ok {
		t.Fatalf("payload path blocked by MatchBuiltin: %q", dec.Message)
	}
	input, _ = json.Marshal(map[string]string{"command": `curl 'http://t.example/api/user/remove?id=1'`})
	dec, ok := ic.MatchBuiltin("Bash", input)
	if !ok || dec.Action != "deny" || !strings.Contains(dec.Message, "/remove") {
		t.Fatalf("real remove endpoint: ok=%v dec=%+v", ok, dec)
	}
}

// User rules keep their ordinary text semantics: only the seeded built-in
// deny identities take the network-argument path. A custom regex allow rule
// that names an approved host still sees the raw command, and cannot turn a
// DELETE on another host into an allow just because its pattern contains the
// word DELETE.
func TestCustomRulesKeepTextSemantics(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{
		{ID: 1, Name: "allow approved delete", Enabled: true, Priority: 95, MatchTarget: "tool_input", MatchType: "regex", Pattern: `DELETE.*approved-host[.]example`, Action: "allow"},
		{ID: 2, Name: "[built-in] curl / wget sending DELETE requests", Enabled: true, Priority: 80, MatchTarget: "tool_input", MatchType: "regex", Pattern: db.CurlDeletePattern, Action: "deny"},
		{ID: 3, Name: "literal DELETE", Enabled: true, Priority: 70, MatchTarget: "tool_input", MatchType: "string", Pattern: "DELETE", Action: "deny"},
	})
	bash := func(cmd string) []byte {
		b, _ := json.Marshal(map[string]string{"command": cmd})
		return b
	}
	if dec, ok := ic.Match("Bash", bash(`curl -X DELETE https://other.example/api`)); !ok || dec.Action != "deny" || dec.RuleName != "[built-in] curl / wget sending DELETE requests" {
		t.Fatalf("custom allow rule changed a DELETE on another host: ok=%v dec=%+v", ok, dec)
	}
	if dec, ok := ic.Match("Bash", bash(`curl -X DELETE https://approved-host.example/api`)); !ok || dec.Action != "allow" {
		t.Fatalf("custom allow regex did not see the raw command: ok=%v dec=%+v", ok, dec)
	}
	// A user's literal rule is deliberately raw text, including a payload.
	if dec, ok := ic.Match("Bash", bash(`curl -X POST http://t.example/api -d 'DELETE'`)); !ok || dec.RuleName != "literal DELETE" {
		t.Fatalf("custom literal rule did not keep its text semantics: ok=%v dec=%+v", ok, dec)
	}
}

// A namespace host in XML request data is a literal, not a destination. An
// explicit request to the same host is a real destination and stays a target,
// so the target gate can check it like any other host.
func TestExtractTargetsNamespaceHostsOnlySkippedInData(t *testing.T) {
	explicit := []byte(`{"command":"curl -s https://www.w3.org/2001/XMLSchema -o /dev/null"}`)
	var sawW3 bool
	for _, tgt := range ExtractTargets("Bash", explicit) {
		if tgt.Host == "www.w3.org" {
			sawW3 = true
		}
	}
	if !sawW3 {
		t.Fatal("explicit request to www.w3.org was not extracted as a target")
	}
	data := []byte(`{"command":"curl -s -d '<x xmlns=\"http://www.w3.org/2001/XMLSchema\">' https://t.example/api"}`)
	for _, tgt := range ExtractTargets("Bash", data) {
		if namespaceHosts[tgt.Host] {
			t.Fatalf("namespace host %q in request data should not be a target", tgt.Host)
		}
	}
}

// py_exec runs executable Python code: its HTTP client calls and the shell
// commands it spawns are real network arguments, while comments and payload
// strings stay data. These cases mirror intercept/default_tools_test.go so the
// PG-free rule suite covers the same contract.
func TestPyExecCodeDeclaresNetworkArguments(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	cases := []struct {
		code, action, rule string
	}{
		{"os.system('''\ncurl -s http://t/api/users/delete\nid\n''')", "deny", "[built-in] Delete-style endpoint paths"},
		{"http.delete('http://t/api/users/1')", "deny", "[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)"},
		{"r = http.delete('http://t/api/users/1')", "deny", "[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)"},
		{"http.request(url=u, method=\n    'DELETE')", "deny", "[built-in] Declaring the HTTP DELETE method in scripts (JS/generic)"},
		{"js.find('this.http.delete(')", "", ""},
		{"print('hello /delete')", "", ""},
		{"import requests\nprint(requests.get('http://t/').status_code)", "", ""},
	}
	for _, tc := range cases {
		input, _ := json.Marshal(map[string]string{"code": tc.code, "session": "a"})
		dec, ok := ic.Match("py_exec", input)
		gotAction, gotRule := "", ""
		if ok {
			gotAction, gotRule = dec.Action, dec.RuleName
		}
		if gotAction != tc.action || gotRule != tc.rule {
			t.Errorf("%q: got %s by %q, want %s by %q", tc.code, gotAction, gotRule, tc.action, tc.rule)
		}
	}
}
