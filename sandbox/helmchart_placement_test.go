package sandbox

import (
	"reflect"
	"testing"
)

// Values for an autoscaled cluster: task pod placement reaches the runner in
// a form KubeConfigFromEnv accepts, and the control components take a node
// selector, tolerations and pod annotations.
func TestHelmChartAutoscalerPlacement(t *testing.T) {
	objs := renderChart(t,
		"persistence.data.accessMode=ReadWriteMany",
		"sandbox.nodeSelector.pool=sandbox",
		"sandbox.tolerations[0].key=artex.io/sandbox", "sandbox.tolerations[0].operator=Exists", "sandbox.tolerations[0].effect=NoSchedule",
		"sandbox.priorityClassName=artex-sandbox",
		`panel.podAnnotations.cluster-autoscaler\.kubernetes\.io/safe-to-evict=false`,
		`runner.podAnnotations.cluster-autoscaler\.kubernetes\.io/safe-to-evict=false`,
		`postgres.podAnnotations.cluster-autoscaler\.kubernetes\.io/safe-to-evict=false`,
		"postgres.nodeSelector.pool=base",
		"postgres.tolerations[0].key=base", "postgres.tolerations[0].operator=Exists",
	)
	runner := findObj(objs, "Deployment", "rel-artex-runner")
	env, _ := containerEnv(dig(podSpecOf(runner), "containers", 0))
	for k, v := range env {
		t.Setenv(k, v)
	}
	cfg, err := KubeConfigFromEnv()
	if err != nil {
		t.Fatalf("runner env from the chart: %v", err)
	}
	if !reflect.DeepEqual(cfg.NodeSelector, map[string]string{"pool": "sandbox"}) || cfg.PriorityClassName != "artex-sandbox" ||
		len(cfg.Tolerations) != 1 || cfg.Tolerations[0]["key"] != "artex.io/sandbox" || cfg.Tolerations[0]["effect"] != "NoSchedule" {
		t.Fatalf("task placement from the chart: %+v %+v %q", cfg.NodeSelector, cfg.Tolerations, cfg.PriorityClassName)
	}
	for _, o := range []struct{ kind, name string }{{"Deployment", "rel-artex-panel"}, {"Deployment", "rel-artex-runner"}, {"StatefulSet", "rel-artex-postgres"}} {
		ann := dig(findObj(objs, o.kind, o.name), "spec", "template", "metadata", "annotations", "cluster-autoscaler.kubernetes.io/safe-to-evict")
		if ann != "false" {
			t.Errorf("%s safe-to-evict = %v", o.name, ann)
		}
	}
	pg := podSpecOf(findObj(objs, "StatefulSet", "rel-artex-postgres"))
	if dig(pg, "nodeSelector", "pool") != "base" || dig(pg, "tolerations", 0, "key") != "base" {
		t.Errorf("postgres placement = %v %v", dig(pg, "nodeSelector"), dig(pg, "tolerations"))
	}

	// Defaults: none of it.
	def := renderChart(t)
	denv, _ := containerEnv(dig(podSpecOf(findObj(def, "Deployment", "rel-artex-runner")), "containers", 0))
	for _, k := range []string{"ARTEX_KUBE_NODE_SELECTOR", "ARTEX_KUBE_TOLERATIONS", "ARTEX_KUBE_PRIORITY_CLASS"} {
		if v, ok := denv[k]; ok {
			t.Errorf("default runner env has %s=%q", k, v)
		}
	}
	if a := dig(findObj(def, "StatefulSet", "rel-artex-postgres"), "spec", "template", "metadata", "annotations"); a != nil {
		t.Errorf("default postgres pod annotations %v", a)
	}
	if s := dig(podSpecOf(findObj(def, "StatefulSet", "rel-artex-postgres")), "nodeSelector"); s != nil {
		t.Errorf("default postgres nodeSelector %v", s)
	}
}
