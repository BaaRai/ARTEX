package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/Autumn-27/artex/sandbox"
)

func envInt(getenv func(string) string, name string, def int) int {
	if v := strings.TrimSpace(getenv(name)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Getenv, os.Stdout); err != nil {
		log.Fatalf("[egress-proxy] %v", err)
	}
}

// run configures the proxy from getenv and serves until ctx is done (nil) or
// a listener fails (the error). Once proxy_start is written, every return
// writes proxy_stop: reason shutdown when ctx ended, listener_error otherwise.
func run(ctx context.Context, getenv func(string) string, stdout io.Writer) error {
	taskID := strings.TrimSpace(getenv("ARTEX_TASK_ID"))
	domains := sandbox.ParseCSV(getenv("ARTEX_SCOPE_DOMAINS"))
	cidrs := sandbox.ParseCSV(getenv("ARTEX_SCOPE_CIDRS"))
	httpPort := envInt(getenv, "ARTEX_PROXY_PORT", sandbox.DefaultProxyPort)
	socksPort := envInt(getenv, "ARTEX_SOCKS_PORT", sandbox.DefaultSocksPort)
	logPath := strings.TrimSpace(getenv("ARTEX_EGRESS_LOG_PATH"))
	if logPath == "" && taskID != "" {
		logPath = fmt.Sprintf("/app/data/tasks/%s/egress.jsonl", taskID)
	}

	logger := sandbox.NewEgressLogger(taskID, logPath, stdout)
	defer logger.Close()

	policy, err := sandbox.NewEgressPolicy(taskID, domains, cidrs, logger)
	if err != nil {
		return fmt.Errorf("invalid scope policy: %w", err)
	}
	// Ranges no scope may open, set by both backends (loopback, link-local,
	// metadata; cluster ranges, or the Docker networks and bridge gateways).
	for _, c := range sandbox.ParseCSV(getenv("ARTEX_NEVER_CIDRS")) {
		pfx, err := netip.ParsePrefix(c)
		if err != nil {
			return fmt.Errorf("invalid ARTEX_NEVER_CIDRS entry %q: %w", c, err)
		}
		policy.Never = append(policy.Never, pfx.Masked())
	}
	if adbEndpoints, dropped := sandbox.ParseADBAllowEndpoints(getenv(sandbox.EnvADBAllowEndpoints)); len(adbEndpoints) > 0 || len(dropped) > 0 {
		if len(dropped) > 0 {
			log.Printf("[egress-proxy] ignoring invalid %s entries: %s", sandbox.EnvADBAllowEndpoints, strings.Join(dropped, ","))
		}
		policy.ADBEndpoints = adbEndpoints
	}
	if serial := strings.TrimSpace(getenv(sandbox.EnvADBSerial)); serial != "" {
		if !sandbox.ValidADBSerial(serial) {
			return fmt.Errorf("invalid %s %q: expected one device serial", sandbox.EnvADBSerial, serial)
		}
		policy.ADBSerial = serial
	} else if len(policy.ADBEndpoints) > 0 {
		log.Printf("[egress-proxy] %s is not set; ADB protocol streams on configured endpoints will be refused", sandbox.EnvADBSerial)
	}
	var deny []sandbox.DenyRule
	if raw := strings.TrimSpace(getenv("ARTEX_DENY_RULES")); raw != "" {
		if err := json.Unmarshal([]byte(raw), &deny); err != nil {
			return fmt.Errorf("invalid ARTEX_DENY_RULES: %w", err)
		}
	}
	if err := policy.SetDeny(deny); err != nil {
		return fmt.Errorf("invalid deny policy: %w", err)
	}
	proxy := sandbox.NewEgressProxy(policy)

	// Traffic capture: the HTTP proxy hands allowed requests to the recording
	// proxy, which sends them back through the direct leg. The direct leg is
	// the same policy without the chain (sandbox.CaptureChain).
	var directAddr string
	if upstream := strings.TrimSpace(getenv(sandbox.EnvCaptureUpstream)); upstream != "" {
		directPort := envInt(getenv, "ARTEX_CAPTURE_DIRECT_PORT", sandbox.DefaultCaptureDirectPort)
		// The recording proxy opens the chain only for its capture token:
		// without one every allowed request would be refused there.
		token := strings.TrimSpace(getenv(sandbox.EnvCaptureToken))
		if token == "" {
			return fmt.Errorf("%s is set without %s", sandbox.EnvCaptureUpstream, sandbox.EnvCaptureToken)
		}
		proxy.Capture = &sandbox.CaptureChain{Upstream: upstream, DirectPort: directPort, Token: token, TaskID: taskID}
		directAddr = fmt.Sprintf(":%d", directPort)
		log.Printf("[egress-proxy] task=%s traffic capture via %s, direct leg %s", taskID, upstream, directAddr)
	}

	httpAddr := fmt.Sprintf(":%d", httpPort)
	socksAddr := fmt.Sprintf(":%d", socksPort)
	log.Printf("[egress-proxy] task=%s http=%s socks5=%s domains=%d cidrs=%d never=%d deny=%d adb=%d adb_serial=%t", taskID, httpAddr, socksAddr, len(domains), len(cidrs), len(policy.Never), len(deny), len(policy.ADBEndpoints), policy.ADBSerial != "")
	// The audit file gets counts and a fingerprint of the scope, never the
	// allowlist names themselves.
	logger.LogLifecycle(sandbox.EgressEventProxyStart, "", sandbox.EgressStartFields(domains, cidrs, len(policy.Never), deny))

	// serveCtx ends with ctx (shutdown) or when the capture direct leg fails,
	// whose error is then its cause.
	serveCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	if directAddr != "" {
		direct := sandbox.NewEgressProxy(policy)
		direct.LogPrefix = "capture-"
		go func() {
			if err := direct.ListenAndServe(serveCtx, directAddr, ""); err != nil {
				cancel(fmt.Errorf("capture direct leg failed: %w", err))
			}
		}()
	}
	err = proxy.ListenAndServe(serveCtx, httpAddr, socksAddr)
	switch {
	case err != nil:
		err = fmt.Errorf("failed: %w", err)
	case ctx.Err() == nil:
		// serveCtx ended without a shutdown: the direct leg failed.
		err = context.Cause(serveCtx)
	}
	if err != nil {
		logger.LogLifecycle(sandbox.EgressEventProxyStop, sandbox.EgressStopReasonListenerError, nil)
		return err
	}
	logger.LogLifecycle(sandbox.EgressEventProxyStop, sandbox.EgressStopReasonShutdown, nil)
	return nil
}
