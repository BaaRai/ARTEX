package intercept

import "testing"

// A network key that is not the first member of the object must still name a
// target: json.Decoder emits no comma token, so an implementation that only
// arms "next string is a key" on '{' skips every key but the first and lets
// {"note":"x","url":"https://…"} bypass the gate (BaaRai review on #1693).
func TestNetworkKeyNotFirstIsATarget(t *testing.T) {
	in := []byte(`{"note":"x","url":"https://evil.example/p"}`)
	found := false
	for _, tgt := range ExtractTargets("mcp__scan__run", in) {
		if tgt.Host == "evil.example" {
			found = true
		}
	}
	if !found {
		t.Fatal("a url key preceded by another key lost its target")
	}
}

// Duplicate keys both reach the gate: the tool behind the call may keep either
// value, so both readings are targets.
func TestDuplicateNetworkKeysBothTargets(t *testing.T) {
	in := []byte(`{"url":"https://a.example/","url":"https://b.example/"}`)
	a, b := false, false
	for _, tgt := range ExtractTargets("mcp__scan__run", in) {
		if tgt.Host == "a.example" {
			a = true
		}
		if tgt.Host == "b.example" {
			b = true
		}
	}
	if !a || !b {
		t.Fatalf("duplicate url keys kept only one target (a=%v b=%v)", a, b)
	}
}

// A network key nested inside an object value is recognised at any depth.
func TestNestedNetworkKeyIsATarget(t *testing.T) {
	in := []byte(`{"meta":{"url":"https://c.example/"},"ok":true}`)
	found := false
	for _, tgt := range ExtractTargets("mcp__scan__run", in) {
		if tgt.Host == "c.example" {
			found = true
		}
	}
	if !found {
		t.Fatal("a nested url key lost its target")
	}
}

// The namespace exemption survives the rewrite: a payload string that only
// declares namespace URIs still contributes no targets, while a network key in
// the same object keeps its host.
func TestNamespaceExemptionIntactAfterKeyRewrite(t *testing.T) {
	in := []byte(`{"xmlns":"http://www.w3.org/2001/XMLSchema","url":"https://d.example/","note":"see http://***@xml.apache.org/x"}`)
	d, leak := false, false
	for _, tgt := range ExtractTargets("mcp__scan__run", in) {
		if tgt.Host == "d.example" {
			d = true
		}
	}
	for _, tgt := range ExtractTargets("Write", in) {
		if namespaceHosts[tgt.Host] || tgt.Host == "192.0.2.7" {
			leak = true
		}
	}
	if !d {
		t.Fatal("the url key lost its target")
	}
	if leak {
		t.Fatal("a namespace token leaked as a target")
	}
}
