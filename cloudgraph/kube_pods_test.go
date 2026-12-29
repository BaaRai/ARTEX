package cloudgraph

import (
	"cmp"
	"slices"
	"strings"
	"testing"
)

func (a kubeAt) workload(w kubeWorkload) string {
	a.t.Helper()
	if w.Account == "" {
		w.Account = "default"
	}
	a.put(kindKubeWorkload, w, "shop", w.Kind, w.Name)
	return kubeWorkloadID("prod", "shop", w.Kind, w.Name)
}

func TestKubePodToken(t *testing.T) {
	on, off := true, false
	const name = "service account of a pod"
	deploy := kubeWorkload{Kind: "Deployment", Name: "api", Account: "ci"}
	pod := kubeWorkload{Kind: "Pod", Name: "api", Account: "ci", Live: true}
	with := func(w kubeWorkload, change func(*kubeWorkload)) kubeWorkload { change(&w); return w }
	tests := []struct {
		name    string
		w       kubeWorkload
		account *kubeAccount
		kind    string
		want    string
	}{
		{"nothing is set", deploy, &kubeAccount{}, name, "static_snapshot"},
		{"the account is not known", deploy, nil, name, "conditional"},
		{"the account switches it off", deploy, &kubeAccount{Automount: &off}, name, ""},
		{"the pod counts more, on", with(deploy, func(w *kubeWorkload) { w.Automount = &on }), &kubeAccount{Automount: &off}, name, "static_snapshot"},
		{"the pod counts more, off", with(deploy, func(w *kubeWorkload) { w.Automount = &off }), &kubeAccount{Automount: &on}, name, ""},
		{"a projected token", with(deploy, func(w *kubeWorkload) { w.Automount = &off; w.Tokens = []string{"vault", ""} }), &kubeAccount{}, name, "static_snapshot"},
		{"a token for somebody else", with(deploy, func(w *kubeWorkload) { w.Automount = &off; w.Tokens = []string{"sts.amazonaws.com"} }), &kubeAccount{}, name, ""},
		{"a token for the name of the API server", with(deploy, func(w *kubeWorkload) {
			w.Automount = &off
			w.Tokens = []string{"https://kubernetes.default.svc.cluster.local"}
		}), &kubeAccount{}, "projected service account token", "conditional"},
		{"a running pod with the volume", with(pod, func(w *kubeWorkload) { w.Tokens = []string{""} }), &kubeAccount{Automount: &off}, name, "static_snapshot"},
		{"a running pod without it", pod, &kubeAccount{Automount: &on}, name, ""},
		{"a pod that has ended", with(pod, func(w *kubeWorkload) { w.Tokens = []string{""}; w.Done = true }), &kubeAccount{}, name, ""},
		{"a pod that is only written down", with(pod, func(w *kubeWorkload) { w.Live = false }), &kubeAccount{}, name, "static_snapshot"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := kubeNew(t)
			if tt.account != nil {
				a.put(kindKubeAccount, *tt.account, "shop", "ci")
			}
			from := a.workload(tt.w)
			g := graphOf(t, a.c)
			if got := related(g, from, tt.kind, kubeAccountID("prod", "shop", "ci")); got != tt.want {
				t.Errorf("%q, want %q: %v", got, tt.want, edgeList(g))
			}
		})
	}

	// The token in a Secret can be that of another account.
	a := kubeNew(t)
	a.put(kindKubeSecret, kubeSecret{Account: "robot"}, "shop", "robot-token")
	a.put(kindKubeSecret, kubeSecret{}, "shop", "db")
	from := a.workload(kubeWorkload{Kind: "Pod", Name: "api", Account: "ci", Live: true, Secrets: []string{"db", "robot-token"}})
	g := graphOf(t, a.c)
	if related(g, from, "Secret with a service account token", kubeAccountID("prod", "shop", "robot")) != "static_snapshot" {
		t.Errorf("the token in a Secret is lost: %v", edgeList(g))
	}
}

func TestKubeEscapes(t *testing.T) {
	root, user, yes, off := 0, 1000, true, false
	const sure, perhaps = "static_snapshot", "conditional"
	const added, pathKind = "added capability", "hostPath"
	caps := func(names ...string) kubeWorkload {
		return kubeWorkload{RunAsUser: &root, Containers: []kubeContainer{{Name: "main", Add: names}}}
	}
	mount := func(p string, readOnly bool) kubeWorkload {
		return kubeWorkload{RunAsUser: &root, Containers: []kubeContainer{{Name: "main", Mounts: []kubeMount{{Path: p, ReadOnly: readOnly}}}}}
	}
	claims := func(mounts ...kubeMount) kubeWorkload {
		return kubeWorkload{RunAsUser: &root, Containers: []kubeContainer{{Name: "main", Mounts: mounts}}}
	}
	with := func(w kubeWorkload, change func(*kubeWorkload)) kubeWorkload { change(&w); return w }
	tests := []struct {
		name string
		w    kubeWorkload
		kind string
		want string
	}{
		{"privileged", kubeWorkload{Containers: []kubeContainer{{Name: "a"}, {Name: "b", Privileged: true}}}, "privileged container", sure},
		{"privileged as another user", kubeWorkload{RunAsUser: &user, Containers: []kubeContainer{{Name: "a", Privileged: true}}}, "privileged container", perhaps},
		{"privileged while the pod starts", kubeWorkload{Containers: []kubeContainer{{Name: "a"}, {Name: "b", Privileged: true, Init: true}}}, "privileged container", perhaps},
		{"privileged while the pod starts and after", kubeWorkload{Containers: []kubeContainer{{Name: "a", Privileged: true, Init: true}, {Name: "b", Privileged: true}}}, "privileged container", sure},
		{"privileged in a user namespace", kubeWorkload{UserSpace: true, Containers: []kubeContainer{{Name: "a", Privileged: true}}}, "privileged container", ""},
		{"host process of the pod", kubeWorkload{HostProcess: true, Containers: []kubeContainer{{Name: "a"}}}, "hostProcess container", sure},
		{"host process of a container", kubeWorkload{Containers: []kubeContainer{{Name: "a", HostProcess: true}}}, "hostProcess container", sure},
		{"block device", kubeWorkload{Containers: []kubeContainer{{Name: "a", Devices: []string{""}}}}, "raw block device", perhaps},
		{"block device of a volume elsewhere", kubeWorkload{Containers: []kubeContainer{{Name: "a", Devices: []string{"cloud"}}}}, "raw block device", ""},
		{"block device of a volume on a node", kubeWorkload{Containers: []kubeContainer{{Name: "a", Devices: []string{"data"}}}}, "raw block device", perhaps},
		{"block device by path", kubeWorkload{Containers: []kubeContainer{{Mounts: []kubeMount{{Path: "/dev/sdb", Type: "BlockDevice"}}}}}, "raw block device", perhaps},

		{"SYS_ADMIN", caps("SYS_ADMIN"), added, sure},
		{"SYS_MODULE", caps("SYS_MODULE"), added, sure},
		{"SYS_RAWIO", caps("SYS_RAWIO"), added, perhaps},
		{"ALL", caps("all"), added, sure},
		{"ALL and drop ALL", with(caps("ALL"), func(w *kubeWorkload) { w.Containers[0].Drop = []string{"ALL"} }), added, ""},
		{"drop ALL and add one", with(caps("SYS_ADMIN"), func(w *kubeWorkload) { w.Containers[0].Drop = []string{"ALL"} }), added, sure},
		{"added and dropped", with(caps("SYS_ADMIN"), func(w *kubeWorkload) { w.Containers[0].Drop = []string{"SYS_ADMIN"} }), added, ""},
		{"NET_ADMIN and BPF", caps("NET_ADMIN", "BPF"), added, ""},
		{"SYS_PTRACE alone", caps("SYS_PTRACE"), added, ""},
		{"SYS_PTRACE and hostPID", with(caps("SYS_PTRACE"), func(w *kubeWorkload) { w.HostPID = true }), added, sure},
		{"hostPID alone", kubeWorkload{HostPID: true, Containers: []kubeContainer{{Name: "a"}}}, added, ""},
		{"DAC_READ_SEARCH", caps("DAC_READ_SEARCH"), added, perhaps},
		{"DAC_READ_SEARCH with a mount", with(caps("DAC_READ_SEARCH"), func(w *kubeWorkload) { w.Containers[0].Mounts = []kubeMount{{Path: "/data"}} }), added, sure},
		{"in a user namespace", with(caps("SYS_ADMIN"), func(w *kubeWorkload) { w.UserSpace = true }), added, ""},
		{"the image decides the user", with(caps("SYS_ADMIN"), func(w *kubeWorkload) { w.RunAsUser = nil }), added, perhaps},
		{"another user", with(caps("SYS_ADMIN"), func(w *kubeWorkload) { w.RunAsUser = &user }), added, perhaps},
		{"another user who cannot raise rights", with(caps("SYS_ADMIN"), func(w *kubeWorkload) { w.RunAsUser = &user; w.Containers[0].Escalation = &off }), added, ""},
		{"not root", with(caps("SYS_ADMIN"), func(w *kubeWorkload) { w.RunAsUser = nil; w.NonRoot = &yes; w.Containers[0].Escalation = &off }), added, ""},
		{"the container counts more than the pod", with(caps("SYS_ADMIN"), func(w *kubeWorkload) { w.RunAsUser = &user; w.Containers[0].RunAsUser = &root }), added, sure},
		{"the container may be root again", with(caps("SYS_ADMIN"), func(w *kubeWorkload) {
			w.RunAsUser = nil
			w.NonRoot = &yes
			w.Containers[0].NonRoot = &off
			w.Containers[0].Escalation = &off
		}), added, perhaps},
		{"prefix with an unknown runtime", with(caps("CAP_SYS_ADMIN"), func(w *kubeWorkload) { w.Node = "n9" }), added, perhaps},
		{"prefix with containerd", caps("CAP_SYS_ADMIN"), added, ""},
		{"prefix with CRI-O", with(caps("CAP_SYS_ADMIN"), func(w *kubeWorkload) { w.Node = "crio" }), added, sure},

		{"whole disk", mount("/", true), pathKind, sure},
		{"/etc written", mount("/etc/", false), pathKind, sure},
		{"/etc read has the keys of the control plane", mount("/etc", true), pathKind, sure},
		{"below /etc written", mount("/etc/cron.d", false), pathKind, perhaps},
		{"below /etc read", mount("/etc/ssl/certs", true), pathKind, ""},
		{"/etcetera", mount("/etcetera", false), pathKind, ""},
		{"kubelet read", mount("/var/lib/kubelet", true), pathKind, sure},
		{"plugins of the kubelet", mount("/var/lib/kubelet/plugins/x", false), pathKind, ""},
		{"etcd", mount("//var/lib/x/../etcd", true), pathKind, sure},
		{"socket read-only through the link", mount("/var/run/docker.sock", true), pathKind, sure},
		{"directory of a socket", mount("/run/containerd", true), pathKind, sure},
		{"/var/run", mount("/var/run", true), pathKind, sure},
		{"another file in /run", mount("/run/xtables.lock", false), pathKind, ""},
		{"/proc read", mount("/proc", true), pathKind, ""},
		{"/proc written", mount("/proc", false), pathKind, sure},
		{"kernel settings written", mount("/proc/sys/kernel", false), pathKind, sure},
		{"kernel settings read", mount("/proc/sys/kernel", true), pathKind, ""},
		{"network settings written", mount("/proc/sys/net", false), pathKind, ""},
		{"/sys written", mount("/sys", false), pathKind, perhaps},
		{"socket of k3s", mount("/var/run/k3s/containerd/containerd.sock", true), pathKind, sure},
		{"logs written", mount("/var/log", false), pathKind, perhaps},
		{"logs read", mount("/var/log", true), pathKind, ""},
		{"data", mount("/data", false), pathKind, ""},
		{"not as root", with(mount("/", false), func(w *kubeWorkload) { w.RunAsUser = &user }), pathKind, perhaps},
		{"the image decides", with(mount("/", false), func(w *kubeWorkload) { w.RunAsUser = nil }), pathKind, perhaps},
		{"in a user namespace a path still counts", with(mount("/", false), func(w *kubeWorkload) { w.UserSpace = true }), pathKind, sure},
		{"the surest path", with(mount("/etc/cron.d", false), func(w *kubeWorkload) {
			w.Containers[0].Mounts = append(w.Containers[0].Mounts, kubeMount{Path: "/etc"})
		}), pathKind, sure},
		{"the user of the container that mounts it", with(mount("/", false), func(w *kubeWorkload) {
			w.Containers[0].RunAsUser = &user
			w.Containers = append(w.Containers, kubeContainer{Name: "root"})
		}), pathKind, perhaps},
		{"/dev", mount("/dev", true), pathKind, perhaps},
		{"/dev/net/tun", mount("/dev/net/tun", false), pathKind, ""},
		{"the time zone", mount("/etc/localtime", false), pathKind, ""},
		{"a time zone by name", mount("/usr/share/zoneinfo/Europe/Berlin", false), pathKind, ""},
		{"through a claim", claims(kubeMount{Claim: "disk"}), pathKind, sure},
		{"below the path of a claim", claims(kubeMount{Claim: "disk", Path: "app"}), pathKind, perhaps},
		{"through a claim that is read", claims(kubeMount{Claim: "disk", Path: "app", ReadOnly: true}), pathKind, ""},
		{"through a harmless claim", claims(kubeMount{Claim: "data"}, kubeMount{Claim: "gone"}), pathKind, ""},
		{"a claim is no file of the node", with(claims(kubeMount{Claim: "gone"}), func(w *kubeWorkload) { w.Containers[0].Add = []string{"DAC_READ_SEARCH"} }), added, perhaps},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := kubeNew(t)
			a.put(kindKubeNode, kubeNode{Runtime: "containerd://2.1.0"}, "n1")
			a.put(kindKubeNode, kubeNode{Runtime: "cri-o://1.34"}, "crio")
			a.put(kindKubeVolume, kubeVolume{Path: "/etc"}, "pv1")
			a.put(kindKubeVolume, kubeVolume{Path: "/mnt/disks/1"}, "pv2")
			a.put(kindKubeVolume, kubeVolume{}, "pv3")
			a.put(kindKubeClaim, kubeClaim{Volume: "pv1"}, "shop", "disk")
			a.put(kindKubeClaim, kubeClaim{Volume: "pv2"}, "shop", "data")
			a.put(kindKubeClaim, kubeClaim{Volume: "pv3"}, "shop", "cloud")
			w := tt.w
			w.Kind, w.Name, w.Live = "Pod", "p", true
			if w.Node == "" {
				w.Node = "n1"
			}
			from := a.workload(w)
			g := graphOf(t, a.c)
			if got := related(g, from, tt.kind, kubeNodeID("prod", w.Node)); got != tt.want {
				t.Errorf("%q, want %q: %v", got, tt.want, edgeList(g))
			}
		})
	}
}

func TestKubeWhereItRuns(t *testing.T) {
	const name = "privileged container"
	risky := []kubeContainer{{Name: "main", Privileged: true}}
	a := kubeNew(t)
	a.put(kindKubeNode, kubeNode{}, "n1")
	a.put(kindKubeNode, kubeNode{Control: true}, "n2")
	// A Deployment, its ReplicaSet and its pods are one workload.
	api := a.workload(kubeWorkload{Kind: "Deployment", Name: "api", Containers: risky})
	a.workload(kubeWorkload{Kind: "ReplicaSet", Name: "api-1", Owner: "Deployment/api", Containers: risky})
	a.workload(kubeWorkload{Kind: "ReplicaSet", Name: "api-0", Owner: "Deployment/api", Account: "old", Containers: risky, Done: true})
	a.workload(kubeWorkload{Kind: "Pod", Name: "api-1-a", Owner: "ReplicaSet/api-1", Account: "ci", Live: true, Node: "n1", Tokens: []string{""}, Containers: risky})
	a.workload(kubeWorkload{Kind: "Pod", Name: "api-1-b", Owner: "ReplicaSet/api-1", Account: "ci", Live: true, Containers: risky})
	alone := a.workload(kubeWorkload{Kind: "Pod", Name: "waits", Live: true, Containers: risky})
	template := a.workload(kubeWorkload{Kind: "DaemonSet", Name: "agent", Containers: risky})
	a.workload(kubeWorkload{Kind: "Pod", Name: "job-x", Owner: "Job/nightly", Live: true, Node: "n9"})
	nameless := a.workload(kubeWorkload{Kind: "Pod", Name: "odd", Owner: "Job/", Live: true, Node: "n9"})
	a.workload(kubeWorkload{Kind: "Pod", Name: "static-n2", Owner: "Node/n2", Live: true, Node: "n2"})
	a.grant("", "nodes", "Group:system:nodes", kubeRules("list", "", "secrets"))
	a.grant("", "node", "User:system:node:n1", kubeRules("list", "", "secrets"))
	g := graphOf(t, a.c)

	n1, n2, every := kubeNodeID("prod", "n1"), kubeNodeID("prod", "n2"), kubeClassID(kubeNodes, "")
	job, static := kubeWorkloadID("prod", "shop", "Job", "nightly"), kubeWorkloadID("prod", "shop", "Pod", "static-n2")
	for _, tt := range []struct{ from, kind, to, want string }{
		{api, name, n1, "static_snapshot"},
		{api, name, every, ""},
		{api, "service account of a pod", kubeAccountID("prod", "shop", "ci"), "static_snapshot"},
		{api, "service account of a pod", kubeAccountID("prod", "shop", "old"), ""},
		{alone, name, n1, ""},
		{alone, name, every, ""},
		{template, name, every, "conditional"},
		{n1, "pod on a node", api, "static_snapshot"},
		{n1, "kubelet of a node", kubeAccountID("prod", "shop", "ci"), "static_snapshot"},
		{kubeNodeID("prod", "n9"), "pod on a node", job, "static_snapshot"},
		{kubeNodeID("prod", "n9"), "pod on a node", nameless, "static_snapshot"},
		{n2, "pod on a node", static, "static_snapshot"},
		{n2, "kubelet of a node", kubeAccountID("prod", "shop", "default"), ""},
		{n2, "node of the control plane", kubeAdminOf, "static_snapshot"},
		{n1, "node of the control plane", kubeAdminOf, ""},
		{n1, "identity of the kubelet", "k8s:prod:group:system:nodes", "static_snapshot"},
		{n1, "identity of the kubelet", "k8s:prod:user:system:node:n1", "static_snapshot"},
		{n2, "identity of the kubelet", "k8s:prod:user:system:node:n1", ""},
		{every, "includes", n1, "static_snapshot"},
	} {
		if got := related(g, tt.from, tt.kind, tt.to); got != tt.want {
			t.Errorf("%s [%s] %s: %q, want %q", tt.from, tt.kind, tt.to, got, tt.want)
		}
	}
	if _, ok := g.index[kubeWorkloadID("prod", "shop", "Pod", "api-1-a")]; ok {
		t.Error("a pod is counted next to its Deployment")
	}
	if got := kubeExposed(g); got[kubeOpenPods.title] != 3 || got[kubeUnlimited.title] != 1 {
		t.Errorf("exposures: %v", got)
	}
}

func TestKubePodExposures(t *testing.T) {
	a := kubeNew(t)
	a.workload(kubeWorkload{Kind: "Pod", Name: "a", Live: true, HostNetwork: true, Containers: []kubeContainer{{Add: []string{"NET_ADMIN"}}}})
	a.workload(kubeWorkload{Kind: "Pod", Name: "b", Live: true, HostIPC: true, Containers: []kubeContainer{{Add: []string{"NET_ADMIN"}}, {Add: []string{"BPF"}}}})
	a.workload(kubeWorkload{Kind: "Pod", Name: "c", Live: true, UserSpace: true, Containers: []kubeContainer{{Add: []string{"BPF"}}}})
	a.workload(kubeWorkload{Kind: "Pod", Name: "d", Live: true, Containers: []kubeContainer{{Add: []string{"NET_ADMIN"}}}})
	if got := kubeExposed(graphOf(t, a.c)); got[kubeHostSpaces.title] != 2 || got[kubeKernel.title] != 2 {
		t.Errorf("exposures: %v", got)
	}
}

func TestKubePodSecurity(t *testing.T) {
	const host, claimed, relabel = "new pod without isolation", "new pod with a volume on a node", "patch namespaces + create pods"
	for _, tt := range []struct{ level, host, claimed string }{
		{"", "static_snapshot", ""}, {"privileged", "static_snapshot", ""},
		{"baseline", "", "static_snapshot"}, {"restricted", "", "conditional"}, {"unheard-of", "", "conditional"},
	} {
		a := kubeNew(t)
		ci := a.account("shop", "ci")
		a.put(kindKubeSpace, kubeSpace{Enforce: tt.level}, "shop")
		a.put(kindKubeSecret, kubeSecret{Account: "robot"}, "shop", "robot-token")
		a.put(kindKubeVolume, kubeVolume{Path: "/var/lib/kubelet"}, "pv1")
		a.put(kindKubeClaim, kubeClaim{Volume: "pv1"}, "shop", "disk")
		a.grant("shop", "r", kubeAlice, kubeRules("create", "", "pods"))
		a.grant("shop", "all", "User:bob", kubeRules("*", "*", "*"))
		g := graphOf(t, a.c)
		start, every := kubeClassID(kubeStart, "shop"), kubeClassID(kubeNodes, "")
		if got := related(g, start, host, every); got != tt.host {
			t.Errorf("%q: %q", tt.level, got)
		}
		if got := blockedBy(g, start, host, every); (got == "") != (tt.host != "") || tt.host == "" && !strings.HasSuffix(got, tt.level) {
			t.Errorf("%q is blocked by %q", tt.level, got)
		}
		if got := related(g, start, claimed, every); got != tt.claimed {
			t.Errorf("%q: a claim gives %q", tt.level, got)
		}
		// So does a volume that one makes oneself.
		a.grant("", "volumes", "User:carol", kubeRules("create", "", "persistentvolumes,persistentvolumeclaims"))
		a.grant("shop", "pods", "User:carol", kubeRules("create", "", "pods"))
		if got, want := related(graphOf(t, a.c), "k8s:prod:user:carol", "create persistentvolumes + persistentvolumeclaims + pods", every), cmp.Or(tt.host, tt.claimed); got != want {
			t.Errorf("%q: a new volume gives %q", tt.level, got)
		}
		// The administrator of a namespace can change its level.
		if got := related(g, kubeClassID(kubeControl, "shop"), relabel, every); (got == "") != (tt.host != "") {
			t.Errorf("%q: control of the namespace gives %q", tt.level, got)
		}
		// No level limits service accounts and Secrets.
		for _, to := range []string{ci, kubeAccountID("prod", "shop", "robot")} {
			if !reaches(g, "k8s:prod:user:alice", to) {
				t.Errorf("%q: no way to %s", tt.level, to)
			}
		}
		if related(g, kubeClassID(kubeSecrets, "shop"), "Secret with a service account token", kubeAccountID("prod", "shop", "robot")) == "" {
			t.Errorf("%q: the token of a Secret is lost", tt.level)
		}
	}
}

// Policies that are not evaluated leave open whether a new pod gets the node.
func TestKubeAdmission(t *testing.T) {
	a := kubeNew(t)
	a.put(kindKubeCluster, kubeCluster{Admission: true})
	a.put(kindKubeSpace, kubeSpace{Enforce: "baseline"}, "safe")
	a.put(kindKubeVolume, kubeVolume{Path: "/etc"}, "pv1")
	a.put(kindKubeClaim, kubeClaim{Volume: "pv1"}, "safe", "disk")
	a.grant("", "all", kubeAlice, kubeRules("create", "", "pods,persistentvolumes,persistentvolumeclaims"), kubeRules("patch", "", "namespaces", "safe"))
	a.grant("safe", "own", "User:bob", kubeRules("*", "*", "*"))
	g := graphOf(t, a.c)
	every := kubeClassID(kubeNodes, "")
	for _, x := range [][2]string{
		{kubeClassID(kubeStart, "shop"), ""}, {kubeClassID(kubeStart, "default"), "new pod without isolation"}, {kubeClassID(kubeStart, "safe"), "new pod with a volume on a node"},
		{"k8s:prod:user:alice", "create persistentvolumes + persistentvolumeclaims + pods"}, {"k8s:prod:user:alice", "patch namespaces + create pods"},
		{kubeClassID(kubeControl, "safe"), "patch namespaces + create pods"},
	} {
		if got := related(g, x[0], x[1], every); (got != "conditional") != (x[1] == "") {
			t.Errorf("%s [%s]: %q", x[0], x[1], got)
		}
	}
}

func TestKubeMetadata(t *testing.T) {
	app := map[string]string{"app": "web"}
	all := kubeSelector{}
	tests := []struct {
		name    string
		w       kubeWorkload
		network []kubeNetwork
		want    answer
	}{
		{"no policy", kubeWorkload{Labels: app}, nil, yes},
		{"a policy for incoming traffic", kubeWorkload{Labels: app}, []kubeNetwork{{Pods: all}}, yes},
		{"a policy for all pods", kubeWorkload{Labels: app}, []kubeNetwork{{Pods: all, Egress: true}}, unknown},
		{"a policy for others", kubeWorkload{Labels: app}, []kubeNetwork{{Pods: kubeSelector{Labels: map[string]string{"app": "db"}}, Egress: true}}, yes},
		{"one policy lets it", kubeWorkload{Labels: app}, []kubeNetwork{{Pods: all, Egress: true}, {Pods: kubeSelector{Labels: app}, Egress: true, Open: true}}, yes},
		{"a policy of another plugin", kubeWorkload{Labels: app}, nil, unknown},
		{"one policy lets it, next to a policy of another plugin", kubeWorkload{Labels: app}, []kubeNetwork{{Pods: all, Egress: true, Open: true}}, unknown},
		{"the network of the node", kubeWorkload{Labels: app, HostNetwork: true}, []kubeNetwork{{Pods: all, Egress: true}}, yes},
	}
	for _, tt := range tests {
		a := kubeNew(t)
		for i, n := range tt.network {
			a.put(kindKubeNetwork, n, "shop", string(rune('a'+i)))
		}
		if strings.HasSuffix(tt.name, "a policy of another plugin") {
			a.put(kindKubeCluster, kubeCluster{Networks: true})
		}
		w := tt.w
		w.Kind, w.Name, w.Live, w.Node, w.Tokens = "Pod", "p", true, "n1", []string{"sts.amazonaws.com"}
		id := a.workload(w)
		k := kubeOf(t, a.c)
		if len(k.runs) != 1 {
			t.Fatalf("%s: %d runs", tt.name, len(k.runs))
		}
		run := k.runs[0]
		if run.metadata != tt.want || k.grounds[run.ground].open != (tt.want == unknown) || run.hostNetwork != w.HostNetwork {
			t.Errorf("%s: %+v, %+v", tt.name, run, k.grounds[run.ground])
		}
		if k.nodes[run.node].id != id || k.nodes[run.account].id != kubeAccountID("prod", "shop", "default") || run.host != "n1" || !run.live || !slices.Equal(run.audiences, w.Tokens) {
			t.Errorf("%s: %+v", tt.name, run)
		}
	}
}
