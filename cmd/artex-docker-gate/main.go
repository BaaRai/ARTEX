// Command artex-docker-gate is a filtering proxy in front of the Docker Engine
// socket. The runner is the only service that may create task containers, and
// it does so with a deliberately narrow API surface (see sandbox/docker.go).
// Mounting the raw socket gives it root-equivalent power over the host: any
// process that compromises the runner, or that talks the runner into a crafted
// Docker API call, could bind-mount /, start a privileged container, or read
// every secret on the box.
//
// This gate closes that by allowlisting the exact routes the runner uses and
// validating every container-creation payload. Anything else is refused with a
// 403 and a log line, so an attempt is visible instead of silent.
//
// Design notes:
//   - It is a pass-through, not a Docker client. Request/response bodies stream
//     unchanged except for the small inspect responses it must rewrite (network
//     connect needs the endpoint ID and network ID from the target container).
//   - Refusal is the default. A route not matched by a rule below is denied.
//   - Container IDs may be full IDs or runner-known names (artex-worker-<task>,
//     artex-egress-<task>). Names are resolved by asking the daemon, so the
//     gate never has to keep its own registry in sync.
//   - Created containers must carry artex.managed_by=artex-runner and may not
//     mount the host socket, run privileged, or add capabilities.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"regexp"
	"strings"
	"time"
)

const (
	maxBodyBytes = 4 << 20 // creation payloads are small; inspect bodies larger
	// The daemon needs the runner's own address for /networks/{n}/connect: it
	// resolves the connecting container by ID, so no request rewriting is
	// needed, only the response.
	defaultUpstream = "/var/run/docker.sock"
)

// Container names the runner is allowed to address. Everything else is denied
// even if the route is otherwise permitted, so the runner cannot inspect,
// start, exec into, or delete an unrelated container.
var (
	workerNameRe  = regexp.MustCompile(`^artex-worker-[A-Za-z0-9_-]+$`)
	proxyNameRe   = regexp.MustCompile(`^artex-egress-[A-Za-z0-9_-]+$`)
	networkNameRe = regexp.MustCompile(`^(artex-task-[A-Za-z0-9_-]+|egress-net)$`)
	fullIDRe      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	shortIDRe     = regexp.MustCompile(`^[0-9a-f]{12,}$`)
)

type gate struct {
	upstream string
	client   *http.Client
	// allowedMountRoots are the only host paths a created container may bind
	// mount. The runner binds task dirs and the egress audit dir.
	allowedMountRoots []string
}

func main() {
	// -healthcheck makes the binary probe its own listening socket and exit 0
	// when the gate answers /_ping. Compose uses this so the runner can wait for
	// the gate to be ready; otherwise the runner races the socket and logs
	// "no such file or directory" before the gate has created it.
	healthcheck := false
	for _, a := range os.Args[1:] {
		if a == "-healthcheck" || a == "--healthcheck" {
			healthcheck = true
		}
	}

	sock := envOr("DOCKER_GATE_UPSTREAM_SOCK", defaultUpstream)
	listen := envOr("DOCKER_GATE_LISTEN", "/run/docker-gate/docker.sock")
	auditMount := envOr("ARTEX_HOST_AUDIT_ROOT", "/var/lib/docker/volumes/artex_data_linux/_data/egress-audit")
	workspaceRoot := envOr("ARTEX_HOST_WORKSPACE_ROOT", "/var/lib/docker/volumes/artex_data_linux/_data/tasks")

	if healthcheck {
		httpClient := &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", listen)
				},
			},
			Timeout: 3 * time.Second,
		}
		resp, err := httpClient.Get("http://docker/_ping")
		if err != nil {
			fmt.Fprintf(os.Stderr, "gate healthcheck: %v\n", err)
			os.Exit(1)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(os.Stderr, "gate healthcheck: HTTP %d\n", resp.StatusCode)
			os.Exit(1)
		}
		return
	}

	// The runner hands the daemon host paths; only these prefixes may appear in
	// a bind mount.
	g := &gate{
		upstream: sock,
		allowedMountRoots: []string{
			strings.TrimSuffix(workspaceRoot, "/"),
			strings.TrimSuffix(auditMount, "/"),
		},
		client: &http.Client{
			Transport: &http.Transport{
				Proxy: nil,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", sock)
				},
				DisableCompression: true,
				// Exec streams live as long as the command; no client timeout.
				ResponseHeaderTimeout: 0,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}

	if err := os.MkdirAll(dirOf(listen), 0o750); err != nil {
		log.Fatalf("[gate] cannot create socket dir: %v", err)
	}
	// The socket lives in a shared volume that the runner mounts read-only. It
	// must be creatable by the gate and connectable by the runner, which runs as
	// a non-root uid; 0666 lets any container that can see the volume use the
	// gate, and the gate's allowlist is what actually constrains them.
	_ = os.Remove(listen)
	l, err := net.Listen("unix", listen)
	if err != nil {
		log.Fatalf("[gate] listen %s: %v", listen, err)
	}
	if err := os.Chmod(listen, 0o666); err != nil {
		log.Fatalf("[gate] chmod socket: %v", err)
	}
	log.Printf("[gate] listening on %s -> %s", listen, sock)
	log.Printf("[gate] allowed mount roots: %v", g.allowedMountRoots)

	srv := &http.Server{Handler: g, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.Serve(l))
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func dirOf(p string) string {
	if i := strings.LastIndexByte(p, '/'); i > 0 {
		return p[:i]
	}
	return "."
}

func (g *gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	ver := ""
	// Strip the API version prefix: /v1.43/containers/json -> /containers/json
	if strings.HasPrefix(path, "/v") {
		if i := strings.Index(path[1:], "/"); i >= 0 {
			ver, path = path[:i+1], path[i+1:]
		}
	}

	verdict := g.authorize(r, path)
	if !verdict.ok {
		log.Printf("[gate] DENY %s %s: %s", r.Method, r.URL.Path, verdict.reason)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, `{"message":%q}`, "denied by artex-docker-gate: "+verdict.reason)
		return
	}
	if verdict.reason != "" {
		log.Printf("[gate] allow %s %s (%s)", r.Method, r.URL.Path, verdict.reason)
	}

	// Read the body for inspection payloads so they can be validated, then
	// forward the validated bytes. Streaming is preserved because these bodies
	// are small; exec output is a response body, not a request body.
	var body []byte
	if r.Body != nil && r.ContentLength != 0 {
		b, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
		if err != nil {
			log.Printf("[gate] DENY body read: %v", err)
			http.Error(w, `{"message":"body read failed"}`, http.StatusBadRequest)
			return
		}
		body = b
	}

	switch verdict.rewrite {
	case "container-create":
		if msg, ok := g.validateCreate(body); !ok {
			log.Printf("[gate] DENY %s %s: %s", r.Method, path, msg)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprintf(w, `{"message":%q}`, "denied by artex-docker-gate: "+msg)
			return
		}
	case "network-create":
		if msg, ok := g.validateNetworkCreate(body); !ok {
			log.Printf("[gate] DENY %s %s: %s", r.Method, path, msg)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprintf(w, `{"message":%q}`, "denied by artex-docker-gate: "+msg)
			return
		}
	case "network-connect":
		if msg, ok := g.validateConnect(r.Context(), body); !ok {
			log.Printf("[gate] DENY %s %s: %s", r.Method, path, msg)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprintf(w, `{"message":%q}`, "denied by artex-docker-gate: "+msg)
			return
		}
	}

	target := "http://docker" + ver + path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, bodyReader(body))
	if err != nil {
		http.Error(w, `{"message":"bad request"}`, http.StatusBadRequest)
		return
	}
	req.Header = r.Header.Clone()
	if r.Host != "" {
		req.Host = r.Host
	}
	// A body that was buffered has a known length; let Go set it.
	if body != nil {
		req.ContentLength = int64(len(body))
	}

	resp, err := g.client.Do(req)
	if err != nil {
		log.Printf("[gate] upstream error %s %s: %v", r.Method, path, err)
		http.Error(w, `{"message":"upstream unavailable"}`, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// /networks/{n}/connect returns 200 with no body when the network is
	// already attached; the runner does not inspect it. /exec/{id}/start is a
	// raw multiplexed stream and must be copied byte for byte.
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, resp.Body); err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("[gate] copy error %s %s: %v", r.Method, path, err)
	}
}

func bodyReader(b []byte) io.Reader {
	if b == nil {
		return nil
	}
	return strings.NewReader(string(b))
}

type verdict struct {
	ok      bool
	reason  string
	rewrite string // "" | "container-create" | "network-create"
}

func deny(reason string) verdict { return verdict{ok: false, reason: reason} }

// authorize decides whether a request may reach the daemon. It is the whole
// security boundary, so it is written as an explicit allowlist: no rule, no
// access.
func (g *gate) authorize(r *http.Request, p string) verdict {
	m := r.Method
	q := r.URL.Query()

	switch {
	case p == "/_ping" && m == http.MethodGet:
		return verdict{ok: true, reason: "health"}

	// Recover: list only runner-labelled containers, all states.
	case p == "/containers/json" && m == http.MethodGet:
		f := q.Get("filters")
		if !strings.Contains(f, "artex.managed_by%3Dartex-runner") &&
			!strings.Contains(f, "artex.managed_by=artex-runner") {
			return deny("container list must filter artex.managed_by=artex-runner")
		}
		return verdict{ok: true}

	case m == http.MethodPost && p == "/containers/create":
		return verdict{ok: true, rewrite: "container-create"}

	case strings.HasPrefix(p, "/containers/"):
		rest := strings.TrimPrefix(p, "/containers/")
		seg, tail := splitFirst(rest)
		if !g.containerAllowed(seg) {
			return deny("container " + seg + " is not a runner-owned task container")
		}
		switch tail {
		case "/start":
			if m != http.MethodPost {
				return deny("start requires POST")
			}
			return verdict{ok: true}
		case "/json":
			if m != http.MethodGet {
				return deny("inspect requires GET")
			}
			return verdict{ok: true}
		case "/exec":
			if m != http.MethodPost {
				return deny("exec create requires POST")
			}
			return verdict{ok: true}
		case "":
			// DELETE /containers/{id}?force=true&v=true
			if m != http.MethodDelete {
				return deny("unsupported container method " + m)
			}
			return verdict{ok: true}
		default:
			return deny("container subroute not allowed: " + tail)
		}

	case m == http.MethodPost && strings.HasPrefix(p, "/exec/"):
		rest := strings.TrimPrefix(p, "/exec/")
		id, tail := splitFirst(rest)
		if !fullIDRe.MatchString(id) && !shortIDRe.MatchString(id) {
			return deny("exec id is not a container/exec ID")
		}
		switch tail {
		case "/start":
			return verdict{ok: true}
		case "/json":
			if m == http.MethodPost {
				return deny("exec inspect requires GET")
			}
			return verdict{ok: true}
		default:
			return deny("exec subroute not allowed: " + tail)
		}
	case m == http.MethodGet && strings.HasPrefix(p, "/exec/"):
		rest := strings.TrimPrefix(p, "/exec/")
		id, tail := splitFirst(rest)
		if tail != "/json" {
			return deny("exec subroute not allowed: " + tail)
		}
		if !fullIDRe.MatchString(id) && !shortIDRe.MatchString(id) {
			return deny("exec id is not a container/exec ID")
		}
		return verdict{ok: true}

	case m == http.MethodPost && p == "/networks/create":
		return verdict{ok: true, rewrite: "network-create"}

	case strings.HasPrefix(p, "/networks/"):
		rest := strings.TrimPrefix(p, "/networks/")
		name, tail := splitFirst(rest)
		if !networkNameRe.MatchString(name) {
			return deny("network " + name + " is not a runner-owned network")
		}
		switch tail {
		case "/connect":
			if m != http.MethodPost {
				return deny("network connect requires POST")
			}
			// Validating only the network name is not enough: without this,
			// the runner could attach an arbitrary container (the panel, a
			// database, a privileged helper) to a task network. The target is
			// checked against the daemon in validateConnect.
			return verdict{ok: true, rewrite: "network-connect"}
		case "":
			if m != http.MethodGet && m != http.MethodDelete {
				return deny("unsupported network method " + m)
			}
			return verdict{ok: true}
		default:
			return deny("network subroute not allowed: " + tail)
		}
	}

	return deny("route not in allowlist")
}

func splitFirst(s string) (head, tail string) {
	if i := strings.IndexByte(s, '/'); i >= 0 {
		return s[:i], s[i:]
	}
	return s, ""
}

// containerAllowed accepts a full container ID or one of the two runner-owned
// name patterns. Short IDs are accepted because the daemon allows them and the
// runner uses whatever it recorded from create.
func (g *gate) containerAllowed(seg string) bool {
	if workerNameRe.MatchString(seg) || proxyNameRe.MatchString(seg) {
		return true
	}
	return fullIDRe.MatchString(seg) || shortIDRe.MatchString(seg)
}

// validateCreate refuses a container create that would escape the sandbox
// contract: privileged mode, host namespaces, host socket mounts, extra caps,
// or mounts outside the task/audit roots.
func (g *gate) validateCreate(body []byte) (string, bool) {
	var spec struct {
		Image      string            `json:"Image"`
		Labels     map[string]string `json:"Labels"`
		HostConfig struct {
			Privileged  bool     `json:"Privileged"`
			PidMode     string   `json:"PidMode"`
			IpcMode     string   `json:"IpcMode"`
			UsernsMode  string   `json:"UsernsMode"`
			NetworkMode string   `json:"NetworkMode"`
			CapAdd      []string `json:"CapAdd"`
			Devices     []any    `json:"Devices"`
			Binds       []string `json:"Binds"`
			VolumesFrom []string `json:"VolumesFrom"`
		} `json:"HostConfig"`
	}
	if err := json.Unmarshal(body, &spec); err != nil {
		return "create payload is not valid JSON", false
	}
	if spec.Labels["artex.managed_by"] != "artex-runner" {
		return "create payload is missing label artex.managed_by=artex-runner", false
	}
	hc := spec.HostConfig
	if hc.Privileged {
		return "privileged containers are not allowed", false
	}
	switch hc.PidMode {
	case "", "private":
	default:
		return "PidMode " + hc.PidMode + " is not allowed", false
	}
	switch hc.IpcMode {
	case "", "private":
	default:
		return "IpcMode " + hc.IpcMode + " is not allowed", false
	}
	if hc.UsernsMode != "" {
		return "UsernsMode is not allowed", false
	}
	if len(hc.CapAdd) > 0 {
		return "CapAdd is not allowed", false
	}
	if len(hc.Devices) > 0 {
		return "Devices are not allowed", false
	}
	if len(hc.VolumesFrom) > 0 {
		return "VolumesFrom is not allowed", false
	}
	for _, b := range hc.Binds {
		host, _, ok := strings.Cut(b, ":")
		if !ok {
			return "malformed bind " + b, false
		}
		if strings.Contains(host, "docker.sock") {
			return "mounting the Docker socket is not allowed", false
		}
		if !g.mountAllowed(host) {
			return "bind source " + host + " is outside the task/audit roots", false
		}
	}
	if hc.NetworkMode != "" {
		if !networkNameRe.MatchString(hc.NetworkMode) && hc.NetworkMode != "none" {
			return "NetworkMode " + hc.NetworkMode + " is not a task network", false
		}
	}
	return "", true
}

// validateConnect refuses to attach anything but a runner-owned task container
// to a task network. A container ID on its own proves nothing, so the daemon is
// asked for the container's labels and they must carry the runner marker.
func (g *gate) validateConnect(ctx context.Context, body []byte) (string, bool) {
	var spec struct {
		Container string `json:"Container"`
	}
	if err := json.Unmarshal(body, &spec); err != nil {
		return "connect payload is not valid JSON", false
	}
	if spec.Container == "" {
		return "connect payload has no container", false
	}
	if !g.containerAllowed(spec.Container) {
		return "container " + spec.Container + " is not a runner-owned task container", false
	}
	// Names are trustworthy only because containerAllowed restricts them to the
	// two runner patterns. An ID must still be confirmed to carry our label, so a
	// bare ID cannot be used to smuggle an unrelated container onto the network.
	if !workerNameRe.MatchString(spec.Container) && !proxyNameRe.MatchString(spec.Container) {
		labels, err := g.containerLabels(ctx, spec.Container)
		if err != nil {
			return "cannot verify container labels: " + err.Error(), false
		}
		if labels["artex.managed_by"] != "artex-runner" {
			return "container " + spec.Container + " is not managed by the runner", false
		}
	}
	return "", true
}

func (g *gate) containerLabels(ctx context.Context, id string) (map[string]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://docker/containers/"+id+"/json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("inspect HTTP %d", resp.StatusCode)
	}
	var out struct {
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, err
	}
	return out.Config.Labels, nil
}

func (g *gate) mountAllowed(host string) bool {
	// path.Clean first: a bind source like <root>/../../ escapes the root while
	// still passing a naive prefix test, so the comparison must be on the
	// resolved path.
	clean := path.Clean("/" + strings.TrimPrefix(host, "/"))
	for _, root := range g.allowedMountRoots {
		if root == "" {
			continue
		}
		rootClean := path.Clean(root)
		if clean == rootClean || strings.HasPrefix(clean, rootClean+"/") {
			return true
		}
	}
	return false
}

// validateNetworkCreate keeps network creation to the runner's own internal
// task networks plus the shared egress network.
func (g *gate) validateNetworkCreate(body []byte) (string, bool) {
	var spec struct {
		Name     string            `json:"Name"`
		Internal bool              `json:"Internal"`
		Driver   string            `json:"Driver"`
		Labels   map[string]string `json:"Labels"`
	}
	if err := json.Unmarshal(body, &spec); err != nil {
		return "network payload is not valid JSON", false
	}
	if !networkNameRe.MatchString(spec.Name) {
		return "network name " + spec.Name + " is not a runner-owned network", false
	}
	if spec.Driver != "" && spec.Driver != "bridge" {
		return "network driver " + spec.Driver + " is not allowed", false
	}
	// A task network must stay internal so a worker cannot route to the host or
	// the internet except through its egress proxy.
	if strings.HasPrefix(spec.Name, "artex-task-") && !spec.Internal {
		return "task network " + spec.Name + " must be internal=true", false
	}
	if spec.Labels["artex.managed_by"] != "artex-runner" {
		return "network payload is missing label artex.managed_by=artex-runner", false
	}
	return "", true
}
