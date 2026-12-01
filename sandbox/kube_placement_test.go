package sandbox

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

// Task pods carry the configured node selector, tolerations and priority
// class (both the worker and the proxy), and none of them by default.
func TestKubeTaskPodPlacement(t *testing.T) {
	t.Setenv("ARTEX_KUBE_NODE_SELECTOR", "pool=sandbox, topology.kubernetes.io/zone=a")
	t.Setenv("ARTEX_KUBE_TOLERATIONS", `[{"key":"artex.io/sandbox","operator":"Exists","effect":"NoSchedule"},{"key":"x","operator":"Equal","value":"y","effect":"NoExecute","tolerationSeconds":30}]`)
	t.Setenv("ARTEX_KUBE_PRIORITY_CLASS", "artex-sandbox")
	cfg, err := KubeConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	b.cfg.NodeSelector, b.cfg.Tolerations, b.cfg.PriorityClassName = cfg.NodeSelector, cfg.Tolerations, cfg.PriorityClassName
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	h := kubeTaskHash("t1")
	for _, name := range []string{"artex-w-" + h, "artex-p-" + h} {
		spec := f.obj("pods", name)["spec"].(map[string]any)
		if !reflect.DeepEqual(spec["nodeSelector"], map[string]any{"pool": "sandbox", "topology.kubernetes.io/zone": "a"}) {
			t.Errorf("%s nodeSelector = %v", name, spec["nodeSelector"])
		}
		tol, _ := spec["tolerations"].([]any)
		if len(tol) != 2 || dig(tol, 0, "key") != "artex.io/sandbox" || dig(tol, 1, "tolerationSeconds") != float64(30) {
			t.Errorf("%s tolerations = %v", name, spec["tolerations"])
		}
		if spec["priorityClassName"] != "artex-sandbox" {
			t.Errorf("%s priorityClassName = %v", name, spec["priorityClassName"])
		}
	}

	f2, srv2 := newFakeKubeAPI(t)
	b2 := newTestKubeBackend(t, f2, srv2)
	if _, err := b2.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	spec := f2.obj("pods", "artex-w-"+h)["spec"].(map[string]any)
	for _, k := range []string{"nodeSelector", "tolerations", "priorityClassName"} {
		if _, ok := spec[k]; ok {
			t.Errorf("default worker has %s = %v", k, spec[k])
		}
	}
}

func TestKubePlacementEnvRejectsMalformedValues(t *testing.T) {
	for env, val := range map[string]string{
		"ARTEX_KUBE_NODE_SELECTOR": "pool",
		"ARTEX_KUBE_TOLERATIONS":   `{"key":"a"}`,
	} {
		t.Run(env, func(t *testing.T) {
			t.Setenv(env, val)
			if _, err := KubeConfigFromEnv(); err == nil || !strings.Contains(err.Error(), env) {
				t.Fatalf("%s=%s: err = %v", env, val, err)
			}
		})
	}
	for _, bad := range []string{
		`[{"key":"a","operator":"In"}]`,
		`[{"key":"a","effect":"Never"}]`,
		`[{"key":1}]`,
		`[{"key":"a","tolerationSeconds":1.5}]`,
		`[{"key":"a","nodeName":"x"}]`,
	} {
		if _, err := parseKubeTolerations(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if got, err := parseKubeTolerations(`[]`); err != nil || len(got) != 0 {
		t.Errorf("empty list = %v, %v", got, err)
	}
}
