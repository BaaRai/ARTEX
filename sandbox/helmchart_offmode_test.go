package sandbox

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestHelmChartOffModeEgress checks the scope-restricted panel egress of
// sandbox.mode=off: a static egress policy (DNS, database, controller) and a
// controller limited to the one scope NetworkPolicy.
func TestHelmChartOffModeEgress(t *testing.T) {
	objs := renderChart(t, "sandbox.mode=off")
	panelSel := map[string]any{"app.kubernetes.io/name": "artex", "app.kubernetes.io/instance": "rel", "app.kubernetes.io/component": "panel"}
	ctrlSel := map[string]any{"app.kubernetes.io/name": "artex", "app.kubernetes.io/instance": "rel", "app.kubernetes.io/component": "panel-egress"}

	// Static egress policy: exactly DNS, bundled PostgreSQL and the controller.
	base := findObj(objs, "NetworkPolicy", "rel-artex-panel-egress-base")
	if base == nil {
		t.Fatal("static panel egress policy missing")
	}
	if !flatMapEqual(dig(base, "spec", "podSelector", "matchLabels"), panelSel) {
		t.Errorf("base selects %v", dig(base, "spec", "podSelector"))
	}
	if pt := strList(dig(base, "spec", "policyTypes")); !slices.Equal(pt, []string{"Egress"}) {
		t.Errorf("base policyTypes %v", pt)
	}
	rules := dig(base, "spec", "egress").([]any)
	if len(rules) != 3 {
		t.Fatalf("base has %d egress rules: %v", len(rules), rules)
	}
	for _, r := range rules {
		if to, _ := dig(r, "to").([]any); len(to) == 0 {
			t.Fatalf("rule without peers allows everything: %v", r)
		}
		if ports, _ := dig(r, "ports").([]any); len(ports) == 0 {
			t.Fatalf("rule without ports: %v", r)
		}
		for _, p := range dig(r, "to").([]any) {
			if dig(p, "ipBlock") != nil {
				t.Errorf("base allows an ipBlock: %v", p)
			}
		}
	}
	if dig(rules[0], "to", 0, "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name") != "kube-system" ||
		dig(rules[0], "to", 0, "podSelector", "matchLabels", "k8s-app") != "kube-dns" || dig(rules[0], "ports", 0, "port") != 53 {
		t.Errorf("dns rule %v", rules[0])
	}
	if dig(rules[1], "to", 0, "podSelector", "matchLabels", "app.kubernetes.io/component") != "postgres" || dig(rules[1], "ports", 0, "port") != 5432 {
		t.Errorf("postgres rule %v", rules[1])
	}
	if !flatMapEqual(dig(rules[2], "to", 0, "podSelector", "matchLabels"), ctrlSel) || dig(rules[2], "ports", 0, "port") != 8789 {
		t.Errorf("controller rule %v", rules[2])
	}
	// Only the panel may push scope to the controller.
	ctrlNP := findObj(objs, "NetworkPolicy", "rel-artex-panel-egress")
	if !flatMapEqual(dig(ctrlNP, "spec", "podSelector", "matchLabels"), ctrlSel) ||
		!flatMapEqual(dig(ctrlNP, "spec", "ingress", 0, "from", 0, "podSelector", "matchLabels"), panelSel) ||
		len(dig(ctrlNP, "spec", "ingress").([]any)) != 1 {
		t.Errorf("controller ingress policy %v", ctrlNP)
	}

	// RBAC: namespaced, NetworkPolicies only, get/update only on the scope policy.
	if len(objsOfKind(objs, "ClusterRole"))+len(objsOfKind(objs, "ClusterRoleBinding")) != 0 {
		t.Fatal("cluster-wide RBAC in off mode")
	}
	if n := len(objsOfKind(objs, "Role")); n != 1 {
		t.Fatalf("%d Roles in off mode", n)
	}
	role := findObj(objs, "Role", "rel-artex-panel-egress")
	type rule struct{ groups, res, names, verbs []string }
	var got []rule
	for _, r := range role["rules"].([]any) {
		got = append(got, rule{strList(dig(r, "apiGroups")), strList(dig(r, "resources")), strList(dig(r, "resourceNames")), strList(dig(r, "verbs"))})
	}
	want := []rule{
		{[]string{"networking.k8s.io"}, []string{"networkpolicies"}, nil, []string{"create"}},
		{[]string{"networking.k8s.io"}, []string{"networkpolicies"}, []string{"rel-artex-panel-egress-scope"}, []string{"get", "update"}},
	}
	if len(got) != len(want) {
		t.Fatalf("role rules %v", got)
	}
	for i := range want {
		if !slices.Equal(got[i].groups, want[i].groups) || !slices.Equal(got[i].res, want[i].res) || !slices.Equal(got[i].names, want[i].names) || !slices.Equal(got[i].verbs, want[i].verbs) {
			t.Errorf("rule %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	rb := findObj(objs, "RoleBinding", "rel-artex-panel-egress")
	if dig(rb, "subjects", 0, "name") != "rel-artex-panel-egress" || dig(rb, "subjects", 0, "namespace") != "artex-ns" || dig(rb, "roleRef", "name") != "rel-artex-panel-egress" {
		t.Errorf("binding %v", rb)
	}

	// Controller workload: runner image, policy-only backend, non-root, no caps.
	ctrl := findObj(objs, "Deployment", "rel-artex-panel-egress")
	spec := podSpecOf(ctrl)
	if dig(spec, "serviceAccountName") != "rel-artex-panel-egress" || dig(spec, "securityContext", "runAsNonRoot") != true || dig(spec, "securityContext", "seccompProfile", "type") != "RuntimeDefault" {
		t.Errorf("controller pod spec %v", spec)
	}
	if dig(ctrl, "spec", "replicas") != 1 || dig(ctrl, "spec", "strategy", "type") != "Recreate" {
		t.Errorf("controller replicas/strategy %v %v", dig(ctrl, "spec", "replicas"), dig(ctrl, "spec", "strategy"))
	}
	cc := dig(spec, "containers", 0)
	if !strings.HasPrefix(dig(cc, "image").(string), "ghcr.io/baarai/artex-runner:") {
		t.Errorf("controller image %v", dig(cc, "image"))
	}
	sc := dig(cc, "securityContext")
	if dig(sc, "allowPrivilegeEscalation") != false || dig(sc, "readOnlyRootFilesystem") != true ||
		!slices.Equal(strList(dig(sc, "capabilities", "drop")), []string{"ALL"}) || dig(sc, "capabilities", "add") != nil {
		t.Errorf("controller securityContext %v", sc)
	}
	if dig(spec, "volumes") != nil {
		t.Errorf("controller mounts volumes: %v", dig(spec, "volumes"))
	}
	plain, refs := containerEnv(cc)
	if plain[EnvRunnerBackend] != BackendPanelEgress || dig(refs[EnvRunnerToken], "secretKeyRef", "key") != "ARTEX_RUNNER_TOKEN" {
		t.Errorf("controller env %v %v", plain, refs)
	}
	src, err := os.ReadFile("paneleggress.go")
	if err != nil {
		t.Fatal(err)
	}
	for name := range plain {
		if strings.HasPrefix(name, "ARTEX_PANEL_EGRESS_") && !bytes.Contains(src, []byte(`"`+name+`"`)) {
			t.Errorf("chart sets %s but paneleggress.go never reads it", name)
		}
	}
	for k, v := range plain {
		t.Setenv(k, v)
	}
	t.Setenv("ARTEX_KUBE_NAMESPACE", "artex-ns")
	cfg, err := PanelEgressConfigFromEnv()
	if err != nil {
		t.Fatalf("PanelEgressConfigFromEnv on rendered env: %v", err)
	}
	if cfg.PolicyName != "rel-artex-panel-egress-scope" || cfg.Refresh != time.Minute || cfg.Retention != time.Hour {
		t.Errorf("controller config %+v", cfg)
	}
	panel := findObj(objs, "Deployment", "rel-artex-panel")
	podLabels := dig(panel, "spec", "template", "metadata", "labels").(map[string]any)
	for k, v := range cfg.PanelSelector {
		if podLabels[k] != v {
			t.Errorf("policy selector %s=%s does not match the panel pod (%v)", k, v, podLabels[k])
		}
	}
	if len(cfg.PanelSelector) != 3 {
		t.Errorf("selector %v", cfg.PanelSelector)
	}
	if findObj(objs, "NetworkPolicy", cfg.PolicyName) != nil {
		t.Error("the chart must not render the controller-owned scope policy (an upgrade would reset it)")
	}

	// Panel: pushes to the controller service with the shared token; still no
	// Kubernetes credentials.
	pspec := podSpecOf(panel)
	pplain, prefs := containerEnv(dig(pspec, "containers", 0))
	svc := findObj(objs, "Service", "rel-artex-panel-egress")
	if svc == nil || pplain[EnvPanelEgressURL] != "http://rel-artex-panel-egress:8789" || dig(svc, "spec", "ports", 0, "port") != 8789 {
		t.Errorf("panel egress URL %q, service %v", pplain[EnvPanelEgressURL], svc)
	}
	if dig(prefs[EnvRunnerToken], "secretKeyRef", "key") != "ARTEX_RUNNER_TOKEN" || pplain[EnvRunnerURL] != "" {
		t.Errorf("panel token/runner env %v %v", pplain, prefs)
	}
	if dig(pspec, "automountServiceAccountToken") != false {
		t.Error("panel mounts a service account token")
	}
	for k := range pplain {
		if strings.HasPrefix(k, "ARTEX_KUBE_") {
			t.Errorf("panel env has %s", k)
		}
	}

	// Options flow to the controller.
	opts := renderChart(t, "sandbox.mode=off", "sandbox.offModeEgress.extraHosts={hooks.slack.com,mcp.example}",
		"sandbox.offModeEgress.extraCIDRs={10.9.0.0/16}", "sandbox.proxyDeniedCIDRs={10.0.0.0/8}",
		"sandbox.offModeEgress.refresh=30s", "sandbox.offModeEgress.retention=6h")
	oplain, _ := containerEnv(dig(podSpecOf(findObj(opts, "Deployment", "rel-artex-panel-egress")), "containers", 0))
	if oplain["ARTEX_PANEL_EGRESS_EXTRA_HOSTS"] != "hooks.slack.com,mcp.example" || oplain["ARTEX_PANEL_EGRESS_EXTRA_CIDRS"] != "10.9.0.0/16" ||
		oplain["ARTEX_PANEL_EGRESS_DENIED_CIDRS"] != "10.0.0.0/8" || oplain["ARTEX_PANEL_EGRESS_REFRESH"] != "30s" || oplain["ARTEX_PANEL_EGRESS_RETENTION"] != "6h" {
		t.Errorf("controller options env %v", oplain)
	}

	// External database: its CIDRs replace the bundled PostgreSQL rule.
	ext := renderChart(t, "sandbox.mode=off", "postgres.enabled=false", "postgres.external.host=db.example",
		"postgres.external.port=6432", "sandbox.offModeEgress.postgresCIDRs={10.5.0.0/24,10.6.0.7/32}")
	er := dig(findObj(ext, "NetworkPolicy", "rel-artex-panel-egress-base"), "spec", "egress").([]any)
	if dig(er[1], "to", 0, "ipBlock", "cidr") != "10.5.0.0/24" || dig(er[1], "to", 1, "ipBlock", "cidr") != "10.6.0.7/32" || dig(er[1], "ports", 0, "port") != 6432 {
		t.Errorf("external postgres rule %v", er[1])
	}

	// Values from a release that predates the setting (helm upgrade --reuse-values):
	// restricted, with the defaults, never silently open.
	legacy := renderChart(t, "sandbox.mode=off", "sandbox.offModeEgress=null")
	if findObj(legacy, "NetworkPolicy", "rel-artex-panel-egress-base") == nil {
		t.Fatal("upgrade without offModeEgress values renders an unrestricted panel")
	}
	lplain, _ := containerEnv(dig(podSpecOf(findObj(legacy, "Deployment", "rel-artex-panel-egress")), "containers", 0))
	if lplain["ARTEX_PANEL_EGRESS_REFRESH"] != "1m" || lplain["ARTEX_PANEL_EGRESS_RETENTION"] != "1h" || lplain["ARTEX_PANEL_EGRESS_EXTRA_HOSTS"] != "" {
		t.Errorf("legacy defaults %v", lplain)
	}

	// Disabled, or required mode: nothing of the above.
	for _, set := range [][]string{{"sandbox.mode=off", "sandbox.offModeEgress.enabled=false"}, {}, {"sandbox.mode=required", "sandbox.offModeEgress.enabled=true"}} {
		o := renderChart(t, set...)
		for _, kind := range []string{"Deployment", "Service", "NetworkPolicy", "Role", "RoleBinding", "ServiceAccount"} {
			for _, x := range objsOfKind(o, kind) {
				if strings.Contains(dig(x, "metadata", "name").(string), "panel-egress") {
					t.Errorf("%v renders %s %s", set, kind, dig(x, "metadata", "name"))
				}
			}
		}
		pe, _ := containerEnv(dig(podSpecOf(findObj(o, "Deployment", "rel-artex-panel")), "containers", 0))
		if pe[EnvPanelEgressURL] != "" {
			t.Errorf("%v sets %s", set, EnvPanelEgressURL)
		}
	}
}

func flatMapEqual(a, b any) bool {
	am, ok1 := a.(map[string]any)
	bm, ok2 := b.(map[string]any)
	if !ok1 || !ok2 || len(am) != len(bm) {
		return false
	}
	for k, v := range am {
		if bm[k] != v {
			return false
		}
	}
	return true
}

func TestHelmChartOffModeEgressFailsClosed(t *testing.T) {
	helm := helmOrSkip(t)
	for _, c := range []struct {
		set  []string
		want string
	}{
		// Enforcement needs NetworkPolicy: refuse rather than silently run open.
		{[]string{"sandbox.mode=off", "networkPolicy.enabled=false"}, "networkPolicy.enabled"},
		// The panel could not reach an external database it has no rule for.
		{[]string{"sandbox.mode=off", "postgres.enabled=false", "postgres.external.host=db.example"}, "postgresCIDRs"},
		{[]string{"sandbox.mode=off", "sandbox.offModeEgress.enabled=yes"}, "schema"},
		{[]string{"sandbox.mode=off", "sandbox.offModeEgress.extraHosts={1.2.3.4}"}, "schema"},
		{[]string{"sandbox.mode=off", "sandbox.offModeEgress.extraHosts={https://x.example}"}, "schema"},
		{[]string{"sandbox.mode=off", "sandbox.offModeEgress.extraCIDRs={x}"}, "schema"},
		{[]string{"sandbox.mode=off", "sandbox.offModeEgress.postgresCIDRs={db.example}"}, "schema"},
		{[]string{"sandbox.mode=off", "sandbox.offModeEgress.refresh=soon"}, "schema"},
		{[]string{"sandbox.mode=off", "sandbox.offModeEgress.retention=1d"}, "schema"},
		{[]string{"sandbox.mode=off", "sandbox.offModeEgress.enable=true"}, "schema"},
	} {
		args := []string{"template", "rel", chartDir}
		for _, s := range c.set {
			args = append(args, "--set", s)
		}
		out, err := exec.Command(helm, args...).CombinedOutput()
		if err == nil {
			t.Errorf("%v accepted", c.set)
		} else if !strings.Contains(string(out), c.want) {
			t.Errorf("%v failed for an unexpected reason: %s", c.set, out)
		}
	}
	// Explicitly unrestricted off mode still renders without NetworkPolicy.
	if out, err := exec.Command(helm, "template", "rel", chartDir, "--set", "sandbox.mode=off", "--set", "networkPolicy.enabled=false", "--set", "sandbox.offModeEgress.enabled=false").CombinedOutput(); err != nil {
		t.Errorf("unrestricted off mode: %v\n%s", err, out)
	}
}

func TestHelmChartLintOffMode(t *testing.T) {
	helm := helmOrSkip(t)
	abs, _ := filepath.Abs(chartDir)
	for _, set := range [][]string{
		{"sandbox.mode=off"},
		{"sandbox.mode=off", "sandbox.offModeEgress.enabled=false"},
		{"sandbox.mode=off", "postgres.enabled=false", "postgres.external.host=db.example", "sandbox.offModeEgress.postgresCIDRs={10.5.0.0/24}"},
	} {
		args := []string{"lint", "--strict", abs}
		for _, s := range set {
			args = append(args, "--set", s)
		}
		if out, err := exec.Command(helm, args...).CombinedOutput(); err != nil {
			t.Errorf("helm lint %v: %v\n%s", set, err, out)
		}
	}
}
