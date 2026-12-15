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

func main() {
	taskID := strings.TrimSpace(os.Getenv("ARTEX_TASK_ID"))
	domains := sandbox.ParseCSV(os.Getenv("ARTEX_SCOPE_DOMAINS"))
	cidrs := sandbox.ParseCSV(os.Getenv("ARTEX_SCOPE_CIDRS"))
	httpPort := envInt("ARTEX_PROXY_PORT", sandbox.DefaultProxyPort)
	socksPort := envInt("ARTEX_SOCKS_PORT", sandbox.DefaultSocksPort)
	logPath := strings.TrimSpace(os.Getenv("ARTEX_EGRESS_LOG_PATH"))
	if logPath == "" && taskID != "" {
		logPath = fmt.Sprintf("/app/data/tasks/%s/egress.jsonl", taskID)
	}

	logger := sandbox.NewEgressLogger(taskID, logPath, os.Stdout)
	defer logger.Close()
	// Refuse to drop audit lines silently when the filesystem holding the log is
	// nearly full. The audit trail is the only record of what this boundary
	// permitted or refused, so "out of space" has to be a hard failure, not a
	// quiet gap. Default 64 MiB; override with ARTEX_AUDIT_MIN_FREE_MB (0 = off).
	logger.AuditMinFreeBytes = uint64(envInt("ARTEX_AUDIT_MIN_FREE_MB", 64)) << 20
	if err := logger.AuditErr(); err != nil {
		// The log could not even be opened. Start anyway so the deny rule still
		// protects the worker, but make it impossible to miss that auditing is off.
		log.Printf("[egress-proxy] STARTING WITHOUT AN AUDIT FILE task=%s: %v", taskID, err)
	}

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
	proxy := sandbox.NewEgressProxy(policy)
	// Optional upstream: every allowed connection leaves through it (a Tor
	// SOCKS5 listener, a corporate proxy) instead of dialing targets directly.
	// The task scope is still enforced first, so the upstream never widens it.
	upstream, err := sandbox.ParseUpstreamProxy(os.Getenv("ARTEX_UPSTREAM_PROXY"))
	if err != nil {
		log.Fatalf("[egress-proxy] %v", err)
	}
	if upstream != nil {
		policy.Upstream = upstream
		log.Printf("[egress-proxy] task=%s upstream=%s", taskID, upstream.Redacted())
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
	log.Printf("[egress-proxy] task=%s http=%s socks5=%s domains=%d cidrs=%d never=%d deny=%d adb=%d adb_serial=%t", taskID, httpAddr, socksAddr, len(domains), len(cidrs), len(policy.Never), len(deny), len(policy.ADBEndpoints), policy.ADBSerial != "")
	if err := proxy.ListenAndServe(ctx, httpAddr, socksAddr); err != nil {
		log.Fatalf("[egress-proxy] failed: %v", err)
	}
}
