package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/internal/ratecap"
	"github.com/Autumn-27/artex/sandbox"
)

func envInt(name string, def int) int {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func main() {
	taskID := strings.TrimSpace(os.Getenv("ARTEX_TASK_ID"))
	domains := sandbox.ParseCSV(os.Getenv("ARTEX_SCOPE_DOMAINS"))
	cidrs := sandbox.ParseCSV(os.Getenv("ARTEX_SCOPE_CIDRS"))
	needsUpstream := slices.Contains(cidrs, sandbox.EgressNeedsUpstream)
	cidrs = slices.DeleteFunc(cidrs, func(c string) bool { return c == sandbox.EgressNeedsUpstream })
	httpPort := envInt("ARTEX_PROXY_PORT", sandbox.DefaultProxyPort)
	socksPort := envInt("ARTEX_SOCKS_PORT", sandbox.DefaultSocksPort)
	logPath := strings.TrimSpace(os.Getenv("ARTEX_EGRESS_LOG_PATH"))
	if logPath == "" && taskID != "" {
		logPath = fmt.Sprintf("/app/data/tasks/%s/egress.jsonl", taskID)
	}

	logger := sandbox.NewEgressLogger(taskID, logPath, os.Stdout)
	defer logger.Close()

	policy, err := sandbox.NewEgressPolicy(taskID, domains, cidrs, logger)
	if err != nil {
		log.Fatalf("[egress-proxy] invalid scope policy: %v", err)
	}
	// Ranges no scope may open, set by both backends (loopback, link-local,
	// metadata; cluster ranges, or the Docker networks and bridge gateways).
	for _, c := range sandbox.ParseCSV(os.Getenv("ARTEX_NEVER_CIDRS")) {
		pfx, err := netip.ParsePrefix(c)
		if err != nil {
			log.Fatalf("[egress-proxy] invalid ARTEX_NEVER_CIDRS entry %q: %v", c, err)
		}
		policy.Never = append(policy.Never, pfx.Masked())
	}
	if adbEndpoints, dropped := sandbox.ParseADBAllowEndpoints(os.Getenv(sandbox.EnvADBAllowEndpoints)); len(adbEndpoints) > 0 || len(dropped) > 0 {
		if len(dropped) > 0 {
			log.Printf("[egress-proxy] ignoring invalid %s entries: %s", sandbox.EnvADBAllowEndpoints, strings.Join(dropped, ","))
		}
		policy.ADBEndpoints = adbEndpoints
	}
	if serial := strings.TrimSpace(os.Getenv(sandbox.EnvADBSerial)); serial != "" {
		if !sandbox.ValidADBSerial(serial) {
			log.Fatalf("[egress-proxy] invalid %s %q: expected one device serial", sandbox.EnvADBSerial, serial)
		}
		policy.ADBSerial = serial
	} else if len(policy.ADBEndpoints) > 0 {
		log.Printf("[egress-proxy] %s is not set; ADB protocol streams on configured endpoints will be refused", sandbox.EnvADBSerial)
	}
	var deny []sandbox.DenyRule
	if raw := strings.TrimSpace(os.Getenv("ARTEX_DENY_RULES")); raw != "" {
		if err := json.Unmarshal([]byte(raw), &deny); err != nil {
			log.Fatalf("[egress-proxy] invalid ARTEX_DENY_RULES: %v", err)
		}
	}
	if err := policy.SetDeny(deny); err != nil {
		log.Fatalf("[egress-proxy] invalid deny policy: %v", err)
	}
	// Going on without the operator's proxy would send the task's traffic from
	// the address of this host, so a value that cannot be used ends the process.
	upstreamProxy := strings.TrimSpace(os.Getenv(sandbox.EnvEgressUpstreamProxy))
	if needsUpstream && upstreamProxy == "" {
		log.Fatalf("[egress-proxy] ARTEX_SCOPE_CIDRS has the entry %q, but %s is empty", sandbox.EgressNeedsUpstream, sandbox.EnvEgressUpstreamProxy)
	}
	if upstreamProxy != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := policy.UseUpstreamProxy(ctx, upstreamProxy)
		cancel()
		if err != nil {
			log.Fatalf("[egress-proxy] %v", err)
		}
	}
	// Only next to the log that the runner names: the default above is inside the task
	// directory, where the worker could write a list of its own.
	if named := strings.TrimSpace(os.Getenv("ARTEX_EGRESS_LOG_PATH")); named != "" {
		policy.TunnelsPath = filepath.Join(filepath.Dir(named), sandbox.TunnelsFile)
	}
	proxy := sandbox.NewEgressProxy(policy)

	// Enforced per-run rate cap, set by the runner from the task's scope. An
	// invalid value stops the proxy, as the other settings above do. An off cap
	// (every value unset) leaves the proxy a strict passthrough.
	rateCap, err := sandbox.RateCapFromEnv()
	if err != nil {
		log.Fatalf("[egress-proxy] invalid rate cap: %v", err)
	}
	var runLimiter *ratecap.RunLimiter
	if !rateCap.Off() {
		runLimiter = ratecap.NewRunLimiter(rateCap, nil)
		proxy.Rate = runLimiter
	}

	// Enforced per-run mutation cap: a pause for loops of state-changing requests.
	// The egress proxy enforces it on plain HTTP, where it sees the verb. HTTPS
	// request verbs are visible only to the recording proxy, so a mutation cap
	// needs traffic capture on; without it the proxy stops rather than run with a
	// cap that cannot see HTTPS. SOCKS5 carries no verb, so it stays open for the
	// connection only under a mutation cap: the dial answers a scan, but no client
	// payload reaches the target (see handleSOCKS5Conn and socksAddr below).
	mutationCap, err := sandbox.MutationCapFromEnv()
	if err != nil {
		log.Fatalf("[egress-proxy] invalid mutation cap: %v", err)
	}
	mutationOn := !mutationCap.Off()
	if mutationOn {
		if strings.TrimSpace(os.Getenv(sandbox.EnvCaptureUpstream)) == "" {
			log.Fatalf("[egress-proxy] a mutation cap is set but traffic capture is off: HTTPS request verbs would be invisible, so the cap cannot be honored; enable capture or drop the mutation cap")
		}
		proxy.Mutation = ratecap.NewMutationGuard(mutationCap, nil)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Traffic capture: the HTTP proxy hands allowed requests to the recording
	// proxy, which sends them back through the direct leg. The direct leg is
	// the same policy without the chain (sandbox.CaptureChain).
	if upstream := strings.TrimSpace(os.Getenv(sandbox.EnvCaptureUpstream)); upstream != "" {
		directPort := envInt("ARTEX_CAPTURE_DIRECT_PORT", sandbox.DefaultCaptureDirectPort)
		// The recording proxy opens the chain only for its capture token:
		// without one every allowed request would be refused there.
		token := strings.TrimSpace(os.Getenv(sandbox.EnvCaptureToken))
		if token == "" {
			log.Fatalf("[egress-proxy] %s is set without %s", sandbox.EnvCaptureUpstream, sandbox.EnvCaptureToken)
		}
		proxy.Capture = &sandbox.CaptureChain{Upstream: upstream, DirectPort: directPort, Token: token, TaskID: taskID}
		direct := sandbox.NewEgressProxy(policy)
		direct.LogPrefix = "capture-"
		direct.FromRecorder = true
		// Every request the recording proxy sends to the direct leg carries this
		// token; the direct leg refuses one without it, so a worker that opens the
		// direct-leg port itself gets no egress past it.
		direct.CaptureDirectToken = token
		directAddr := fmt.Sprintf(":%d", directPort)
		go func() {
			if err := direct.ListenAndServe(ctx, directAddr, ""); err != nil {
				log.Fatalf("[egress-proxy] capture direct leg failed: %v", err)
			}
		}()
		log.Printf("[egress-proxy] task=%s traffic capture via %s, direct leg %s", taskID, upstream, directAddr)
	}

	panelDialToken := strings.TrimSpace(os.Getenv(sandbox.EnvPanelDialToken))
	panelDialPortRaw := strings.TrimSpace(os.Getenv(sandbox.EnvPanelDialPort))
	if panelDialToken != "" || panelDialPortRaw != "" {
		panelDialPort := envInt(sandbox.EnvPanelDialPort, sandbox.DefaultPanelDialPort)
		panelProxy, err := sandbox.NewPanelDialProxy(policy, panelDialToken)
		if err != nil {
			log.Fatalf("[egress-proxy] %v", err)
		}
		// Panel-dial is a third egress leg: raw CONNECT tunnels for the agent's
		// wire tools. It shares the front proxy's rate limiter, so its opens draw
		// from the SAME per-run connection and request budget rather than a second
		// independent one (which would reproduce the two-leg gap on a third leg).
		// Under a mutation cap its raw tunnels are scan-only: a raw tunnel shows no
		// request verb, so the dial answers a scan but no client payload reaches
		// the target, the same shape SOCKS5 takes under a mutation cap.
		panelProxy.Rate = runLimiter
		panelProxy.Mutation = proxy.Mutation
		panelAddr := fmt.Sprintf(":%d", panelDialPort)
		go func() {
			if err := panelProxy.ListenAndServe(ctx, panelAddr, ""); err != nil {
				log.Fatalf("[egress-proxy] panel dial listener failed: %v", err)
			}
		}()
		log.Printf("[egress-proxy] task=%s panel-dial=%s", taskID, panelAddr)
	}

	httpAddr := fmt.Sprintf(":%d", httpPort)
	socksAddr := fmt.Sprintf(":%d", socksPort)
	if mutationOn {
		// SOCKS5 carries no request verb, so the mutation cap cannot pace it by
		// verb. SOCKS5 stays open for the connection only: the proxy dials the
		// target and answers with the reply code (so a connect scan still reads
		// open or closed), then forwards no client byte to the target and closes
		// as soon as the client sends one. A no-payload scan (the nmap wrapper)
		// works; any tool that sends a request over SOCKS5 is cut off, and the
		// target sees nothing. This is enforced in handleSOCKS5Conn when
		// proxy.Mutation is set. ADB endpoints keep their own filter.
		log.Printf("[egress-proxy] task=%s mutation cap on: SOCKS5 stays open for the connection only (no client payload reaches the target)", taskID)
	}
	log.Printf("[egress-proxy] task=%s http=%s socks5=%s domains=%d cidrs=%d never=%d deny=%d adb=%d adb_serial=%t upstream_proxy=%t", taskID, httpAddr, socksAddr, len(domains), len(cidrs), len(policy.Never), len(deny), len(policy.ADBEndpoints), policy.ADBSerial != "", upstreamProxy != "")
	if err := proxy.ListenAndServe(ctx, httpAddr, socksAddr); err != nil {
		log.Fatalf("[egress-proxy] failed: %v", err)
	}
}
