package sandbox

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
)

// fakeDockerForProxy answers the Docker calls of one Exec for task "n1". The
// egress network inspect returns egressStatus and egressBody; proxyEnv returns
// the Env of the proxy container created, if any.
func fakeDockerForProxy(t *testing.T, egressStatus int, egressBody string) (b *DockerBackend, proxyEnv func() []string) {
	t.Helper()
	root := t.TempDir()
	b = NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root})
	var mu sync.Mutex
	var env []string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /networks/artex-task-n1":
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true,
				"Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "n1"}})
		case "GET /networks/egress-net":
			w.WriteHeader(egressStatus)
			_, _ = w.Write([]byte(egressBody))
		case "POST /networks/create":
			w.WriteHeader(http.StatusCreated)
		case "DELETE /containers/artex-egress-n1", "DELETE /containers/artex-worker-n1", "POST /networks/egress-net/connect",
			"POST /containers/proxy-1/start", "POST /containers/worker-1/start":
			w.WriteHeader(http.StatusNoContent)
		case "POST /containers/create":
			switch r.URL.Query().Get("name") {
			case "artex-egress-n1":
				var spec struct{ Env []string }
				_ = json.NewDecoder(r.Body).Decode(&spec)
				mu.Lock()
				env = spec.Env
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "proxy-1"})
			case "artex-worker-n1":
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-1"})
			default:
				http.NotFound(w, r)
			}
		case "POST /containers/worker-1/exec":
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case "POST /exec/exec-1/start":
			w.WriteHeader(http.StatusOK)
		case "GET /exec/exec-1/json":
			_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.Close)
	tr := b.http.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
	}
	t.Cleanup(tr.CloseIdleConnections)
	return b, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return env
	}
}

// proxyPolicyFromEnv builds the policy the way cmd/artex-egress-proxy does.
func proxyPolicyFromEnv(t *testing.T, env []string) *EgressPolicy {
	t.Helper()
	get := func(k string) string {
		for _, kv := range env {
			if v, ok := strings.CutPrefix(kv, k+"="); ok {
				return v
			}
		}
		return ""
	}
	p, err := NewEgressPolicy("n1", ParseCSV(get("ARTEX_SCOPE_DOMAINS")), ParseCSV(get("ARTEX_SCOPE_CIDRS")), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range ParseCSV(get("ARTEX_NEVER_CIDRS")) {
		pfx, err := netip.ParsePrefix(c)
		if err != nil {
			t.Fatalf("ARTEX_NEVER_CIDRS entry %q: %v", c, err)
		}
		p.Never = append(p.Never, pfx.Masked())
	}
	return p
}

// A Docker task's proxy gets the never-list: no scope opens loopback,
// link-local, the metadata addresses, the egress network (other tasks' proxies,
// the host's gateway) or their NAT64 forms, while the rest of a wide scope stays
// open.
func TestDockerProxyNeverList(t *testing.T) {
	ctx := context.Background()
	const egress = `{"IPAM":{"Config":[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1"},{"Subnet":"fd5e:1c2a:9b40::/64"}]}}`
	for _, c := range []struct {
		scope        []string
		open, closed []string
	}{
		{[]string{"0.0.0.0/0", "::/0"},
			[]string{"203.0.113.10", "10.1.2.3", "172.20.0.5", "192.168.1.10", "2001:db8::10", "fd00:1::5", "64:ff9b::cb00:710a"},
			[]string{"169.254.169.254", "168.63.129.16", "100.100.100.200", "127.0.0.1", "0.0.0.0", "172.18.0.3", "172.18.0.1",
				"::1", "::", "fd00:ec2::254", "fd20:ce::254", "fe80::1", "fd5e:1c2a:9b40::3", "::ffff:169.254.169.254",
				"64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b::ac12:3"}},
		// A private-range scope that covers the egress network.
		{[]string{"172.16.0.0/12"}, []string{"172.20.0.5"}, []string{"172.18.0.3", "172.18.0.1", "169.254.169.254"}},
		// Scopes naming a never-reachable address do not open it.
		{[]string{"169.254.169.254", "172.18.0.3/32", "fd00:ec2::254/128", "127.0.0.0/8"}, nil,
			[]string{"169.254.169.254", "172.18.0.3", "fd00:ec2::254", "127.0.0.1"}},
	} {
		b, proxyEnv := fakeDockerForProxy(t, http.StatusOK, egress)
		if _, err := b.Exec(ctx, "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeCIDRs: c.scope}); err != nil {
			t.Fatalf("scope %v: Exec: %v", c.scope, err)
		}
		p := proxyPolicyFromEnv(t, proxyEnv())
		var dialled []string
		p.Dialer = func(_ context.Context, _, addr string) (net.Conn, error) {
			dialled = append(dialled, addr)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		for _, a := range append(append([]string(nil), c.open...), c.closed...) {
			want := !slices.Contains(c.closed, a)
			if _, err := p.ResolveAndCheck(ctx, a); (err == nil) != want {
				t.Errorf("scope %v: ResolveAndCheck(%s) err=%v, want admitted %v", c.scope, a, err, want)
			}
			if err := p.CheckURL(ctx, "http://"+net.JoinHostPort(a, "80")+"/"); (err == nil) != want {
				t.Errorf("scope %v: CheckURL(%s) err=%v, want admitted %v", c.scope, a, err, want)
			}
			dialled = nil
			conn, _, err := p.DialPinned(ctx, a, 80, "http")
			if conn != nil {
				_ = conn.Close()
			}
			if (err == nil) != want || (len(dialled) > 0) != want {
				t.Errorf("scope %v: DialPinned(%s) err=%v dialled=%v, want admitted %v", c.scope, a, err, dialled, want)
			}
		}
	}
}

// Without egress network subnets, the Docker and Kubernetes backends derive the
// same never-list from the same code.
func TestDockerProxyNeverListMatchesKubernetes(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	f, srv := newFakeKubeAPI(t)
	kb := newTestKubeBackend(t, f, srv)
	b, proxyEnv := fakeDockerForProxy(t, http.StatusOK, `{}`)
	if _, err := b.Exec(context.Background(), "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	var got string
	for _, kv := range proxyEnv() {
		if v, ok := strings.CutPrefix(kv, "ARTEX_NEVER_CIDRS="); ok {
			got = v
		}
	}
	if want := kb.neverList(); got == "" || got != want {
		t.Fatalf("docker ARTEX_NEVER_CIDRS = %q, want the Kubernetes list %q", got, want)
	}
}

// A proxy is not started when the egress network's subnets cannot be read.
func TestDockerProxyNeverListFailsClosed(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
	}{
		{http.StatusInternalServerError, `{"message":"boom"}`},
		{http.StatusOK, `{"IPAM":`},
		{http.StatusOK, `{"IPAM":{"Config":[{"Subnet":"172.18.0.0/33"}]}}`},
	} {
		b, proxyEnv := fakeDockerForProxy(t, c.status, c.body)
		if _, err := b.Exec(context.Background(), "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeCIDRs: []string{"0.0.0.0/0"}}); err == nil {
			t.Errorf("egress inspect %d %s: Exec succeeded", c.status, c.body)
		}
		if env := proxyEnv(); env != nil {
			t.Errorf("egress inspect %d %s: proxy created with %v", c.status, c.body, env)
		}
	}
}
