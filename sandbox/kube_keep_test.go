package sandbox

import "testing"

// TestKubeKeepDecisions: the proxy pod follows the full fingerprint (scope,
// deny rules, upstream) because its env carries the transport; the worker
// pod follows the policy-only fingerprint (scope, deny rules) because its
// spec carries none. An upstream rotation therefore replaces the proxy
// while the worker survives with its running commands; a scope or deny
// change replaces both; a worker pod predating the policy annotation
// (empty stored hash) is replaced once, like the landlock annotation.
func TestKubeKeepDecisions(t *testing.T) {
	tests := []struct {
		name             string
		storedProxyHash  string
		storedWorkerHash string
		storedLandlock   string
		wantProxyHash    string
		wantWorkerHash   string
		wantLandlock     string
		proxyOK          bool
		workerOK         bool
		wantKeepProxy    bool
		wantKeepWorker   bool
	}{
		{"nothing changed", "p1", "w1", "enforce", "p1", "w1", "enforce", true, true, true, true},
		{"upstream rotation keeps the worker", "p1", "w1", "enforce", "p2", "w1", "enforce", true, true, false, true},
		{"scope change replaces both", "p1", "w1", "enforce", "p2", "w2", "enforce", true, true, false, false},
		{"landlock change replaces the worker only", "p1", "w1", "enforce", "p1", "w1", "advisory", true, true, true, false},
		{"dead proxy is replaced", "p1", "w1", "enforce", "p1", "w1", "enforce", false, true, false, true},
		{"dead worker is replaced", "p1", "w1", "enforce", "p1", "w1", "enforce", true, false, true, false},
		{"worker pod predating the annotation is replaced once", "p1", "", "enforce", "p1", "w1", "enforce", true, true, true, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotProxy, gotWorker := kubeKeepDecisions(tc.storedProxyHash, tc.storedWorkerHash, tc.storedLandlock,
				tc.wantProxyHash, tc.wantWorkerHash, tc.wantLandlock, tc.proxyOK, tc.workerOK)
			if gotProxy != tc.wantKeepProxy || gotWorker != tc.wantKeepWorker {
				t.Errorf("kubeKeepDecisions() = (%v, %v), want (%v, %v)", gotProxy, gotWorker, tc.wantKeepProxy, tc.wantKeepWorker)
			}
		})
	}
}

// TestKubeWorkerFingerprintExcludesUpstream: the worker's stored hash is
// the policy-only fingerprint: the ensure pass always computes it with no
// upstream, so a rotation cannot move it. The proxy's full fingerprint
// carries the upstream, so every rotation moves it and the proxy pod is
// recreated; scope and deny changes move the worker hash.
func TestKubeWorkerFingerprintExcludesUpstream(t *testing.T) {
	domains := []string{"api.example"}
	cidrs := []string{"10.0.0.0/8"}
	deny := []DenyRule{{Kind: "domain", Pattern: "secret.example"}}
	base := sha256Hex(scopeFingerprint(domains, cidrs, deny, ""))
	withUpstream := sha256Hex(scopeFingerprint(domains, cidrs, deny, "http://proxy.example:3128"))
	otherUpstream := sha256Hex(scopeFingerprint(domains, cidrs, deny, "socks5://other.example:1080"))
	if base == withUpstream {
		t.Fatal("the upstream does not move the full fingerprint; a proxy rotation would be missed")
	}
	if withUpstream == otherUpstream {
		t.Fatal("a different upstream left the full fingerprint equal; a proxy rotation would be missed")
	}
	scopeChanged := sha256Hex(scopeFingerprint([]string{"other.example"}, cidrs, deny, ""))
	if base == scopeChanged {
		t.Fatal("a scope change left the worker fingerprint equal")
	}
	denyChanged := sha256Hex(scopeFingerprint(domains, cidrs, []DenyRule{deny[0], {Kind: "domain", Pattern: "x.example"}}, ""))
	if base == denyChanged {
		t.Fatal("a deny change left the worker fingerprint equal")
	}
}
