package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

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

// parseNeverCIDRs parses the ARTEX_NEVER_CIDRS value into masked prefixes.
// An invalid entry is an error naming that entry, exactly as main reported
// it before this extraction (the caller wraps it in the same fatal line).
func parseNeverCIDRs(raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, c := range sandbox.ParseCSV(raw) {
		pfx, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("invalid ARTEX_NEVER_CIDRS entry %q: %w", c, err)
		}
		out = append(out, pfx.Masked())
	}
	return out, nil
}

// parseDenyRules parses the ARTEX_DENY_RULES JSON value. An empty value
// yields no rules; malformed JSON is an error.
func parseDenyRules(raw string) ([]sandbox.DenyRule, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var deny []sandbox.DenyRule
	if err := json.Unmarshal([]byte(raw), &deny); err != nil {
		return nil, fmt.Errorf("invalid ARTEX_DENY_RULES: %w", err)
	}
	return deny, nil
}

// egressLogPath resolves the audit log path: the explicit ARTEX_EGRESS_LOG_PATH
// wins (trimmed); otherwise a task-scoped default when a task ID is present.
func egressLogPath(taskID, explicit string) string {
	if logPath := strings.TrimSpace(explicit); logPath != "" {
		return logPath
	}
	if taskID != "" {
		return fmt.Sprintf("/app/data/tasks/%s/egress.jsonl", taskID)
	}
	return ""
}

func main() {
	taskID := strings.TrimSpace(os.Getenv("ARTEX_TASK_ID"))
	domains := sandbox.ParseCSV(os.Getenv("ARTEX_SCOPE_DOMAINS"))
	cidrs := sandbox.ParseCSV(os.Getenv("ARTEX_SCOPE_CIDRS"))
	httpPort := envInt("ARTEX_PROXY_PORT", sandbox.DefaultProxyPort)
	socksPort := envInt("ARTEX_SOCKS_PORT", sandbox.DefaultSocksPort)
	logPath := egressLogPath(taskID, os.Getenv("ARTEX_EGRESS_LOG_PATH"))

	logger := sandbox.NewEgressLogger(taskID, logPath, os.Stdout)
	defer logger.Close()

	policy, err := sandbox.NewEgressPolicy(taskID, domains, cidrs, logger)
	if err != nil {
		log.Fatalf("[egress-proxy] invalid scope policy: %v", err)
	}
	// Ranges no scope may open, set by both backends (loopback, link-local,
	// metadata; cluster ranges, or the Docker networks and bridge gateways).
	never, err := parseNeverCIDRs(os.Getenv("ARTEX_NEVER_CIDRS"))
	if err != nil {
		log.Fatalf("[egress-proxy] %v", err)
	}
	policy.Never = append(policy.Never, never...)
	deny, err := parseDenyRules(os.Getenv("ARTEX_DENY_RULES"))
	if err != nil {
		log.Fatalf("[egress-proxy] %v", err)
	}
	if err := policy.SetDeny(deny); err != nil {
		log.Fatalf("[egress-proxy] invalid deny policy: %v", err)
	}
	proxy := sandbox.NewEgressProxy(policy)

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
		directAddr := fmt.Sprintf(":%d", directPort)
		go func() {
			if err := direct.ListenAndServe(ctx, directAddr, ""); err != nil {
				log.Fatalf("[egress-proxy] capture direct leg failed: %v", err)
			}
		}()
		log.Printf("[egress-proxy] task=%s traffic capture via %s, direct leg %s", taskID, upstream, directAddr)
	}

	httpAddr := fmt.Sprintf(":%d", httpPort)
	socksAddr := fmt.Sprintf(":%d", socksPort)
	log.Printf("[egress-proxy] task=%s http=%s socks5=%s domains=%d cidrs=%d never=%d deny=%d", taskID, httpAddr, socksAddr, len(domains), len(cidrs), len(policy.Never), len(deny))
	if err := proxy.ListenAndServe(ctx, httpAddr, socksAddr); err != nil {
		log.Fatalf("[egress-proxy] failed: %v", err)
	}
}
