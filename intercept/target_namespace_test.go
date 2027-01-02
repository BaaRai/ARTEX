package intercept

import "testing"

func TestNamespaceHostsNotTargets(t *testing.T) {
	// A command string keeps namespace hosts: the shell may connect to them,
	// so approval and rule checks must still see them.
	in := []byte(`{"command":"curl -s https://www.w3.org/2001/XMLSchema -o /dev/null"}`)
	found := false
	for _, tgt := range ExtractTargets("Bash", in) {
		if tgt.Host == "www.w3.org" {
			found = true
		}
	}
	if !found {
		t.Fatal("a namespace host used by a command must stay a target")
	}

	// A payload string under a network argument key keeps its hosts: they are
	// connections, not declarations.
	net := []byte(`{"target":"https://www.w3.org/x"}`)
	kept := false
	for _, tgt := range ExtractTargets("mcp__scan__run", net) {
		if tgt.Host == "www.w3.org" {
			kept = true
		}
	}
	if !kept {
		t.Fatal("a network argument must keep its host as a target")
	}

	// A payload string excludes them, and consumes the whole token so its
	// userinfo does not leak into the IPv4 passes.
	pin := []byte(`{"content":"xmlns="http://www.w3.org/2001/XMLSchema" user=http://***@xml.apache.org/x"}`)
	for _, tgt := range ExtractTargets("Write", pin) {
		if namespaceHosts[tgt.Host] || tgt.Host == "192.0.2.1" {
			t.Fatalf("payload namespace token leaked as target %q", tgt.Host)
		}
	}
}
