package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestKubeChartPolicy renders the Helm chart and compares the admission
// policy data with what the backend sends to the API server: the worker's
// volumes, mounts and environment, the egress proxy's environment and
// ARTEX_NEVER_CIDRS, and the commands it runs in a proxy pod. A change to
// those in kube.go fails here until deploy/helm/artex/templates/admission.yaml
// follows. It needs helm: the ubuntu runners of CI have it, so CI never skips.
func TestKubeChartPolicy(t *testing.T) {
	helm := chartHelm(t)
	for _, set := range []struct {
		name, serviceHost string
		values            []string
	}{
		{"k3s", "10.43.0.1", chartK3s},
		// A public service range, IPv6 in upper case, denied CIDRs with host
		// bits and inside each other.
		{"public", "34.118.224.1", []string{`sandbox.clusterCIDRs=["10.8.0.0/14","34.118.224.0/20","FD00:10:42::/56"]`,
			`sandbox.proxyDeniedCIDRs=["35.200.0.0/16","34.118.0.0/16","198.51.100.7/24","35.200.1.0/24"]`,
			`networkPolicy.apiServerCIDRs=["34.118.224.1/32"]`}},
	} {
		t.Run(set.name, func(t *testing.T) { checkChartPolicy(t, helm, set.serviceHost, set.values) })
	}
}

// chartPolicy is the data of the admission policies (their JSON variables).
type chartPolicy struct {
	WorkerVolumes map[string]struct{ MountPath, SizeLimit string }
	WorkerEnv     [][2]string // name, RE2 pattern of the value
	ProxyEnv      []string
	NeverCIDRs    []string
	ProxyProbes   [][]string
	runnerEnv     map[string]string
}

// chartK3s are the required CIDR values of a k3s cluster.
var chartK3s = []string{`sandbox.clusterCIDRs=["10.42.0.0/16","10.43.0.0/16","172.18.0.0/16"]`,
	`networkPolicy.apiServerCIDRs=["10.43.0.1/32","172.18.0.2/32"]`}

// chartHelm returns the helm binary, and skips the test without one outside CI.
func chartHelm(t *testing.T) string {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("helm is not installed: CI must run this test")
		}
		t.Skip("helm is not installed")
	}
	return helm
}

// helmTemplate renders the chart with a tag, a Secret name and values
// (--set-json, a later one wins). The error carries helm's output.
func helmTemplate(helm string, values []string) ([]byte, error) {
	// helm reads the chart in another process, which the go test cache does
	// not see: read every chart file here, so a change to one reruns the test.
	err := filepath.WalkDir("../deploy/helm/artex", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			_, err = os.ReadFile(p)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	args := []string{"template", "rel", "../deploy/helm/artex", "-n", "artex", "--kube-version", "1.31.0",
		"--set", "images.tag=test", "--set", "existingSecret=artex-secrets"}
	for _, v := range values {
		args = append(args, "--set-json", v)
	}
	var stderr bytes.Buffer
	cmd := exec.Command(helm, args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("helm template: %v: %s", err, stderr.String())
	}
	return out, nil
}

func renderChartPolicy(t *testing.T, helm string, values []string) chartPolicy {
	out, err := helmTemplate(helm, values)
	if err != nil {
		t.Fatal(err)
	}
	exprs := map[string]string{}
	p := chartPolicy{runnerEnv: map[string]string{}}
	dec := yaml.NewDecoder(bytes.NewReader(out))
	for {
		var doc struct {
			Kind     string
			Metadata struct{ Name string }
			Spec     struct {
				Variables []struct{ Name, Expression string }
				Template  struct {
					Spec struct {
						Containers []struct {
							Env []struct{ Name, Value string }
						}
					}
				}
			}
		}
		if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		switch {
		case doc.Kind == "ValidatingAdmissionPolicy":
			for _, v := range doc.Spec.Variables {
				exprs[v.Name] = v.Expression
			}
		case doc.Kind == "Deployment" && doc.Metadata.Name == "rel-artex-runner":
			for _, e := range doc.Spec.Template.Spec.Containers[0].Env {
				p.runnerEnv[e.Name] = e.Value
			}
		}
	}
	for name, v := range map[string]any{"workerVolumes": &p.WorkerVolumes, "workerEnv": &p.WorkerEnv,
		"proxyEnv": &p.ProxyEnv, "neverCIDRs": &p.NeverCIDRs, "proxyProbes": &p.ProxyProbes} {
		if err := json.Unmarshal([]byte(exprs[name]), v); err != nil {
			t.Fatalf("policy variable %s: %v", name, err)
		}
	}
	if len(p.runnerEnv) == 0 {
		t.Fatal("no runner Deployment rendered")
	}
	return p
}

func checkChartPolicy(t *testing.T, helm, serviceHost string, values []string) {
	pol := renderChartPolicy(t, helm, values)
	// The backend as the runner builds it from the environment the chart sets.
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "ARTEX_") {
			t.Setenv(k, "")
		}
	}
	for k, v := range pol.runnerEnv {
		if strings.HasPrefix(k, "ARTEX_KUBE_") {
			t.Setenv(k, v)
		}
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", serviceHost)
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
	cfg, err := KubeConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) {
		test := *c
		*c = cfg
		c.APIServer, c.TokenPath, c.Namespace, c.allowPlainHTTP = test.APIServer, test.TokenPath, test.Namespace, true
		c.WorkspaceRoot, c.AuditRoot = test.WorkspaceRoot, test.AuditRoot
	})
	if _, err := b.Exec(context.Background(), "task-1", execReq("id")); err != nil {
		t.Fatal(err)
	}
	pods := map[string]map[string]any{}
	f.mu.Lock()
	for name, o := range f.objs["pods"] {
		pods[name[:len("artex-w")]] = o
	}
	execs, containers := f.execs, f.execContainers
	f.mu.Unlock()
	worker, proxy := pods["artex-w"], pods["artex-p"]
	if worker == nil || proxy == nil {
		t.Fatalf("pods created: %v", f.opsSnapshot())
	}

	// Worker volumes and mounts: the data claim and the policy's emptyDirs.
	vols, _ := dig(worker, "spec", "volumes").([]any)
	if len(vols) != 1+len(pol.WorkerVolumes) {
		t.Errorf("worker volumes %v, the policy admits data and %v", vols, pol.WorkerVolumes)
	}
	for _, v := range vols {
		name, _ := dig(v, "name").(string)
		want := map[string]any{"name": name, "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": pol.WorkerVolumes[name].SizeLimit}}
		if name == "data" {
			want = map[string]any{"name": name, "persistentVolumeClaim": map[string]any{"claimName": cfg.DataClaim}}
		}
		if !reflect.DeepEqual(v, want) {
			t.Errorf("worker volume %v, the policy admits %v", v, want)
		}
	}
	mounts := func(pod map[string]any, data string) {
		ms, _ := dig(pod, "spec", "containers", 0, "volumeMounts").([]any)
		if len(ms) != len(dig(pod, "spec", "volumes").([]any)) {
			t.Errorf("%d mounts for %d volumes", len(ms), len(dig(pod, "spec", "volumes").([]any)))
		}
		for _, m := range ms {
			name, _ := dig(m, "name").(string)
			want := map[string]any{"name": name, "mountPath": pol.WorkerVolumes[name].MountPath}
			if name == "data" { // the policy's fixed mount path and sub path
				want["mountPath"], want["subPath"] = strings.Split(data, ":")[0], strings.Split(data, ":")[1]
			}
			if !reflect.DeepEqual(m, want) {
				t.Errorf("mount %v, the policy admits %v", m, want)
			}
		}
	}
	mounts(worker, "/workspace:tasks/task-1")
	mounts(proxy, "/audit:egress-audit/task-1")

	// Environments: the worker's names in order with values matching the
	// policy's patterns (an IPv6 proxy address too), the proxy's names in order.
	env := func(pod map[string]any) (names, values []string) {
		for _, e := range dig(pod, "spec", "containers", 0, "env").([]any) {
			if len(e.(map[string]any)) != 2 {
				t.Errorf("env entry %v is not a name and a value", e)
			}
			n, _ := dig(e, "name").(string)
			v, _ := dig(e, "value").(string)
			names, values = append(names, n), append(values, v)
		}
		return names, values
	}
	workerEnv := func(names, values []string) {
		if len(names) != len(pol.WorkerEnv) {
			t.Errorf("worker env %v, the policy admits %v", names, pol.WorkerEnv)
			return
		}
		for i, p := range pol.WorkerEnv {
			if !strings.HasPrefix(p[1], "^") || !strings.HasSuffix(p[1], "$") || names[i] != p[0] || !regexp.MustCompile(p[1]).MatchString(values[i]) {
				t.Errorf("worker env %d: %s=%q, the policy admits %s matching %s", i, names[i], values[i], p[0], p[1])
			}
		}
	}
	workerEnv(env(worker))
	var names, vals []string
	for _, kv := range workerBaseEnv("fd00:10:43::a") {
		names, vals = append(names, kv[0]), append(vals, kv[1])
	}
	workerEnv(names, vals)
	names, vals = env(proxy)
	if !slices.Equal(names, pol.ProxyEnv) {
		t.Errorf("proxy env %v, the policy admits %v", names, pol.ProxyEnv)
	}

	// ARTEX_NEVER_CIDRS: the policy's list, masked as its CEL does.
	var never []string
	for _, c := range pol.NeverCIDRs {
		if !strings.HasPrefix(c, "::ffff:") {
			c = netip.MustParsePrefix(c).Masked().String()
		}
		never = append(never, c)
	}
	got := ""
	if i := slices.Index(names, "ARTEX_NEVER_CIDRS"); i >= 0 {
		got = vals[i]
	}
	if want := strings.Join(never, ","); got != want {
		t.Errorf("ARTEX_NEVER_CIDRS from the backend:\n%s\nfrom the chart:\n%s", got, want)
	}

	// Exec into a proxy pod: exactly the policy's probes, each run.
	var ran [][]string
	for i, argv := range execs {
		if containers[i] == kubeProxyName && !slices.ContainsFunc(ran, func(r []string) bool { return slices.Equal(r, argv) }) {
			ran = append(ran, argv)
		}
	}
	slices.SortFunc(ran, slices.Compare[[]string])
	slices.SortFunc(pol.ProxyProbes, slices.Compare[[]string])
	if !reflect.DeepEqual(ran, pol.ProxyProbes) {
		t.Errorf("commands run in the proxy pod %q, the policy admits %q", ran, pol.ProxyProbes)
	}
}

// TestKubeChartRefuses renders the chart with values it must refuse, each for
// its reason, and with the nearest values it must accept.
func TestKubeChartRefuses(t *testing.T) {
	helm := chartHelm(t)
	// The lowest CPU limit is the worker's CPU request.
	var pod struct {
		Spec struct {
			Containers []struct {
				Resources struct{ Requests map[string]string }
			}
		}
	}
	raw, err := json.Marshal((&KubernetesBackend{}).workerPodObj("artex-w-x", &kubeTask{taskID: "t"}))
	if err == nil {
		err = json.Unmarshal(raw, &pod)
	}
	if err != nil {
		t.Fatal(err)
	}
	req, err := strconv.Atoi(strings.TrimSuffix(pod.Spec.Containers[0].Resources.Requests["cpu"], "m"))
	if err != nil {
		t.Fatalf("worker CPU request: %v", err)
	}
	cpu := func(v string) string { return fmt.Sprintf("sandbox.worker.cpuLimit=%q", v) }
	for _, c := range []struct{ value, refused string }{
		// Bits beyond the prefix length: the backend and the admission
		// policies mask them, the chart's NetworkPolicies keep them.
		{`sandbox.clusterCIDRs=["10.42.0.5/16"]`, "sandbox.clusterCIDRs: 10.42.0.5/16 has bits set"},
		{`sandbox.clusterCIDRs=["10.0.0.4/29"]`, "sandbox.clusterCIDRs: 10.0.0.4/29 has bits set"},
		{`sandbox.clusterCIDRs=["fd00:10:42::1/56"]`, "sandbox.clusterCIDRs: fd00:10:42::1/56 has bits set"},
		{`sandbox.clusterCIDRs=["FD00:10:42:80::/56"]`, "sandbox.clusterCIDRs: FD00:10:42:80::/56 has bits set"},
		{`networkPolicy.apiServerCIDRs=["172.18.0.2/16"]`, "networkPolicy.apiServerCIDRs: 172.18.0.2/16 has bits set"},
		// The zero groups of :: go where it stands, not at the end.
		{`sandbox.clusterCIDRs=["::1/64"]`, "sandbox.clusterCIDRs: ::1/64 has bits set"},
		{`sandbox.clusterCIDRs=["fd00::1:0:0:0/64"]`, "sandbox.clusterCIDRs: fd00::1:0:0:0/64 has bits set"},
		{`sandbox.clusterCIDRs=["10.0.0.8/29","10.0.0.4/30","10.0.0.2/31","FD00:10:42:80::/57","fd00::/8","FC00::/7"]`, ""},
		// The worker's CPU limit: at least its request, in whole millicores.
		{cpu("0"), "cpuLimit"}, {cpu("0m"), "cpuLimit"}, {cpu("1.5m"), "cpuLimit"}, {cpu("0.0001"), "cpuLimit"},
		{cpu("007"), "cpuLimit"}, {cpu(fmt.Sprintf("%dm", req-1)), "cpuLimit"},
		{cpu("0.05"), "cpuLimit"}, {cpu("0.099"), "cpuLimit"}, {cpu("1.0001"), "cpuLimit"},
		{cpu(fmt.Sprintf("%dm", req)), ""}, {cpu("0.1"), ""}, {cpu("1.5"), ""},
		{`sandbox.worker.memoryLimit="0Gi"`, "memoryLimit"},
	} {
		t.Run(c.value, func(t *testing.T) {
			t.Parallel()
			_, err := helmTemplate(helm, append(slices.Clone(chartK3s), c.value))
			switch {
			case c.refused == "" && err != nil:
				t.Errorf("refused: %v", err)
			case c.refused != "" && err == nil:
				t.Errorf("rendered, want an error with %q", c.refused)
			case c.refused != "" && !strings.Contains(err.Error(), c.refused):
				t.Errorf("refused, but without %q: %v", c.refused, err)
			}
		})
	}
}

// TestKubeChartGuards checks what the backend's objects do not exercise: the
// admission policies' peer and port lists, and the init containers' links.
func TestKubeChartGuards(t *testing.T) {
	out, err := helmTemplate(chartHelm(t), chartK3s)
	if err != nil {
		t.Fatal(err)
	}
	lists, cmds := 0, 0
	dec := yaml.NewDecoder(bytes.NewReader(out))
	for {
		var doc struct {
			Kind     string
			Metadata struct{ Name string }
			Spec     struct {
				Validations []struct{ Expression string }
				Template    struct {
					Spec struct {
						InitContainers []struct{ Command []string } `yaml:"initContainers"`
					}
				}
			}
		}
		if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		// An empty peer or port list allows every peer or port, and all() is
		// true for it: a list checked with all() must also be non-empty. (The
		// API server leaves empty lists out of the object the policies see;
		// the checks must not depend on that.)
		for i, v := range doc.Spec.Validations {
			for _, l := range []string{"r.from", "r.to", "r.ports"} {
				n := strings.Count(v.Expression, l+".all(")
				lists += n
				missing := n > 0 && !strings.Contains(v.Expression, "size("+l+") > 0")
				if l == "r.ports" { // each port list is checked on its own
					missing = strings.Count(v.Expression, "size(r.ports) > 0 && r.ports.all(") != n
				}
				if missing {
					t.Errorf("%s validation %d: %s.all() without size(%s) > 0", doc.Metadata.Name, i, l, l)
				}
			}
		}
		// Init containers run as root on volumes others write: chown changes
		// links, not what they point to, and cp replaces them.
		for _, c := range doc.Spec.Template.Spec.InitContainers {
			for _, line := range strings.Split(strings.Join(c.Command, "\n"), "\n") {
				f := strings.Fields(line)
				for i, w := range f {
					if w != "chown" && w != "cp" {
						continue
					}
					cmds++
					var flags []string
					for _, a := range f[i+1:] {
						if !strings.HasPrefix(a, "-") {
							break
						}
						flags = append(flags, a)
					}
					follows := !slices.Contains(flags, "--remove-destination")
					if w == "chown" {
						follows = !slices.ContainsFunc(flags, func(a string) bool {
							return a == "--no-dereference" || (!strings.HasPrefix(a, "--") && strings.Contains(a, "h"))
						})
					}
					if follows {
						t.Errorf("%s: %q follows links", doc.Metadata.Name, strings.TrimSpace(line))
					}
				}
			}
		}
	}
	if lists == 0 || cmds == 0 {
		t.Fatalf("checked %d lists and %d init container commands", lists, cmds)
	}
}
