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
			wantRule: "[built-in] curl/wget DELETE",
			wantLit:  "DELETE",
		},
		{
			name:     "curl short option cluster DELETE",
			tool:     "Bash",
			input:    bash(`curl -fsSLX DELETE https://t.example/api/items/1`),
			wantDeny: true,
			wantRule: "[built-in] curl/wget DELETE",
			wantLit:  "DELETE",
		},
		{
			name:     "curl request equals DELETE",
			tool:     "Bash",
			input:    bash(`curl --request=DELETE https://t.example/api/items/1`),
			wantDeny: true,
			wantRule: "[built-in] curl/wget DELETE",
			wantLit:  "DELETE",
		},
		{
			name:     "wget method DELETE",
			tool:     "Bash",
			input:    bash(`wget --method=DELETE https://t.example/api/items/1`),
			wantDeny: true,
			wantRule: "[built-in] curl/wget DELETE",
			wantLit:  "DELETE",
		},
		{
			name:     "curl delete endpoint path",
			tool:     "Bash",
			input:    bash(`curl -s 'http://t.example/api/user/delete?id=1'`),
			wantDeny: true,
			wantRule: "[built-in] Delete-style paths",
			wantLit:  "/delete",
		},
		{
			name:     "python delete call",
			tool:     "Bash",
			input:    bash(`python3 -c 'import requests; requests.delete("http://t.example/api/items/1")'`),
			wantDeny: true,
			wantRule: "[built-in] Python HTTP DELETE",
			wantLit:  "DELETE",
		},
		{
			name:     "python request method keyword",
			tool:     "Bash",
			input:    bash(`python3 -c 'import requests; requests.request(method="DELETE", url="http://t.example/api/items/1")'`),
			wantDeny: true,
			wantRule: "[built-in] JS HTTP DELETE",
			wantLit:  "DELETE",
		},
		{
			name:     "fetch method DELETE",
			tool:     "Bash",
			input:    bash(`node -e 'fetch("http://t.example/api/items/1", {method: "DELETE"})'`),
			wantDeny: true,
			wantRule: "[built-in] JS HTTP DELETE",
			wantLit:  "DELETE",
		},
		{
			name:     "destroy path with POST",
			tool:     "Bash",
			input:    bash(`curl -X POST http://t.example/admin/destroyAll`),
			wantDeny: true,
			wantRule: "[built-in] Delete-style paths",
			wantLit:  "/destroyAll",
		},
		{
			name:     "bulk clear path",
			tool:     "Bash",
			input:    bash(`curl http://t.example/admin/flush`),
			wantDeny: true,
			wantRule: "[built-in] Bulk clear/wipe paths",
			wantLit:  "/flush",
		},
		{
			name:     "WebFetch DELETE method",
			tool:     "WebFetch",
			input:    []byte(`{"url":"https://t.example/api/items/1","method":"DELETE"}`),
			wantDeny: true,
			wantRule: "[built-in] JS HTTP DELETE",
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
	return strings.Contains(name, "DELETE") || strings.Contains(name, "delete-style") ||
		strings.Contains(name, "Bulk clear") || strings.Contains(name, "delete endpoint")
}

// MatchBuiltin is the path the planner and the main agent use; it must apply
// the same network-argument scoping and the same literal in the message.
func TestNetworkLiteralRulesMatchBuiltin(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{
		ID: 1, Name: "[built-in] Delete-style endpoint paths", Enabled: true, Priority: 80,
		MatchTarget: "tool_input", MatchType: "regex", Action: "deny",
		Pattern: `(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`,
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

// A literal (match_type "string") rule is evaluated on the same network
// arguments: a literal DELETE is the method, a literal /delete is a URL path.
func TestLiteralStringRulesUseDeclaredArguments(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{
		{ID: 1, Name: "literal DELETE", Enabled: true, Priority: 90, MatchTarget: "tool_input", MatchType: "string", Pattern: "DELETE", Action: "deny"},
		{ID: 2, Name: "literal /delete", Enabled: true, Priority: 80, MatchTarget: "tool_input", MatchType: "string", Pattern: "/delete", Action: "deny"},
	})
	bash := func(cmd string) []byte {
		b, _ := json.Marshal(map[string]string{"command": cmd})
		return b
	}
	if dec, ok := ic.Match("Bash", bash(`curl -X POST http://t.example/api -d 'DELETE /delete'`)); ok {
		t.Fatalf("payload matched a literal rule: %q", dec.Message)
	}
	if dec, ok := ic.Match("Bash", bash(`curl 'http://t.example/api/user/delete?id=1'`)); !ok || !strings.Contains(dec.Message, "/delete") {
		t.Fatalf("URL path did not name its literal: ok=%v dec=%+v", ok, dec)
	}
	if dec, ok := ic.Match("Bash", bash(`curl -X DELETE http://t.example/api/items/1`)); !ok || !strings.Contains(dec.Message, "DELETE") {
		t.Fatalf("DELETE method did not name its literal: ok=%v dec=%+v", ok, dec)
	}
}

// Schema and namespace URIs are literals in a command or a payload, not
// network destinations: they must not open a target approval by themselves.
func TestExtractTargetsSkipsSchemaNamespaces(t *testing.T) {
	in := []byte(`{"command":"curl -s https://www.w3.org/2001/XMLSchema -o /dev/null; echo http://xml.apache.org/xslt"}`)
	for _, tgt := range ExtractTargets("Bash", in) {
		if namespaceHosts[tgt.Host] {
			t.Fatalf("namespace host %q should not be a target", tgt.Host)
		}
	}
}
