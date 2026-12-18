package intercept

import "testing"

func TestNamespaceHostsNotTargets(t *testing.T) {
	in := []byte(`{"command":"curl -s https://www.w3.org/2001/XMLSchema -o /dev/null; echo http://xml.apache.org/xslt"}`)
	got := ExtractTargets("Bash", in)
	for _, tgt := range got {
		if namespaceHosts[tgt.Host] {
			t.Fatalf("namespace host %q should not be a target", tgt.Host)
		}
	}
}
