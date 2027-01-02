package intercept

import "testing"

// The namespace exemption requires a declaration marker earlier in the same
// string (BaaRai review on #1693): a bare mention of a namespace host is a
// destination like any other, and the gate fails closed.
func TestNamespaceHostWithoutDeclarationIsTarget(t *testing.T) {
	in := []byte(`{"content":"see http://www.w3.org/2001/XMLSchema for details"}`)
	found := false
	for _, tgt := range ExtractTargets("mcp__scan__run", in) {
		if tgt.Host == "www.w3.org" {
			found = true
		}
	}
	if !found {
		t.Fatal("a bare namespace-host mention lost its target")
	}
}

func TestNamespaceDeclarationIsNotTarget(t *testing.T) {
	in := []byte(`{"content":"<x xmlns=\"http://www.w3.org/2001/XMLSchema\"/>"}`)
	for _, tgt := range ExtractTargets("mcp__scan__run", in) {
		if namespaceHosts[tgt.Host] {
			t.Fatalf("a declared namespace host became a target: %q", tgt.Host)
		}
	}
}
