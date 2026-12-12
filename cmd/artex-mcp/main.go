// Command artex-mcp is the headless ARTEX plugin: a local MCP server over
// stdio (default) or Streamable HTTP that exposes passive traffic analysis,
// SRC scope guardrails, asset memory and evidence-bound report drafting to any
// MCP-capable agent. It needs no PostgreSQL and no web UI.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/internal/plugin/mcpserver"
	"github.com/Autumn-27/artex/internal/plugin/sendguard"
	"github.com/Autumn-27/artex/internal/plugin/store"
	"github.com/Autumn-27/artex/traffic"
)

// version is stamped by the release build (-X main.version=...).
var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "artex-mcp:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "version":
			fmt.Println(version)
			return nil
		case "ca":
			return caCmd(args[1:])
		case "proxy":
			return proxyCmd(args[1:])
		case "export":
			return exportCmd(args[1:])
		case "approve":
			return approveCmd(args[1:])
		case "serve":
			args = args[1:]
		}
	}
	return serveCmd(args)
}

func defaultDataDir() string {
	if v := os.Getenv("ARTEX_DATA_DIR"); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".artex"
	}
	return filepath.Join(home, ".artex")
}

// runtime bundles the opened traffic store and plugin state.
type runtime struct {
	dataDir      string
	tr           *traffic.Traffic
	st           *store.Store
	log          *slog.Logger
	proxyEnabled bool
}

func openRuntime(dataDir, proxyAddr string, log *slog.Logger) (*runtime, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, err
	}
	tr, err := traffic.Open(filepath.Join(dataDir, "traffic"), proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("open traffic store: %w", err)
	}
	st, err := store.Open(filepath.Join(dataDir, "plugin.sqlite"))
	if err != nil {
		tr.Close()
		return nil, fmt.Errorf("open plugin state: %w", err)
	}
	return &runtime{dataDir: dataDir, tr: tr, st: st, log: log, proxyEnabled: strings.TrimSpace(proxyAddr) != ""}, nil
}

func (r *runtime) close() {
	if r.st != nil {
		_ = r.st.Close()
	}
	if r.tr != nil {
		_ = r.tr.Close()
	}
}

// startProxy launches the recording proxy in the background. A failure to bind
// is logged but does not stop the MCP server: analysis still works on
// previously recorded traffic and imported HAR files.
func (r *runtime) startProxy(ctx context.Context) {
	if !r.proxyEnabled {
		return
	}
	go func() {
		err := r.tr.Start()
		if err != nil && ctx.Err() == nil {
			r.log.Warn("recording proxy stopped", "addr", r.tr.ProxyAddr(), "err", err)
		}
	}()
	r.log.Info("recording proxy started", "addr", r.tr.ProxyAddr(), "ca", r.tr.CACertPath())
}

func newLogger() *slog.Logger {
	// stderr only: stdout carries the MCP protocol.
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

func serveCmd(args []string) error {
	fs := flag.NewFlagSet("artex-mcp", flag.ContinueOnError)
	dataDir := fs.String("data", defaultDataDir(), "data directory (traffic index + plugin.sqlite)")
	proxyAddr := fs.String("proxy", "127.0.0.1:8788", "recording proxy listen address; empty disables the proxy (read-only)")
	httpAddr := fs.String("http", "", "serve MCP over Streamable HTTP at this address (e.g. 127.0.0.1:8790) instead of stdio")
	httpToken := fs.String("http-token", os.Getenv("ARTEX_MCP_HTTP_TOKEN"), "optional bearer token for --http mode")
	enableReplay := fs.Bool("enable-replay", false, "expose request_send (one request, three gates: rules, agent self-check, human approval)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: artex-mcp [serve] [flags]\n       artex-mcp proxy|ca|export|approve|version")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	log := newLogger()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	rt, err := openRuntime(*dataDir, *proxyAddr, log)
	if err != nil {
		return err
	}
	defer rt.close()
	rt.startProxy(ctx)

	srv := mcpserver.New("artex-mcp", version, mcpserver.BuildTools(mcpserver.Deps{
		DataDir:      rt.dataDir,
		Traffic:      rt.tr,
		Store:        rt.st,
		ProxyEnabled: rt.proxyEnabled,
		AllowReplay:  *enableReplay,
	}))
	srv.Logger = log
	srv.Instructions = instructions

	if *httpAddr != "" {
		ln, err := net.Listen("tcp", *httpAddr)
		if err != nil {
			return err
		}
		return srv.ServeHTTP(ctx, ln, mcpserver.HTTPOptions{Token: *httpToken, Logger: log})
	}

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ServeStdio(ctx, os.Stdin, os.Stdout) }()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		return nil
	}
}

func caCmd(args []string) error {
	fs := flag.NewFlagSet("ca", flag.ContinueOnError)
	dataDir := fs.String("data", defaultDataDir(), "data directory")
	proxyAddr := fs.String("proxy", "127.0.0.1:8788", "proxy address (only used to build the store)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rt, err := openRuntime(*dataDir, *proxyAddr, newLogger())
	if err != nil {
		return err
	}
	defer rt.close()
	path := rt.tr.CACertPath()
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("CA certificate not created yet (%s); start the proxy once with: artex-mcp proxy", path)
	}
	fmt.Println(path)
	return nil
}

func proxyCmd(args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	dataDir := fs.String("data", defaultDataDir(), "data directory")
	proxyAddr := fs.String("proxy", "127.0.0.1:8788", "recording proxy listen address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*proxyAddr) == "" {
		return errors.New("--proxy must not be empty for the proxy subcommand")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	rt, err := openRuntime(*dataDir, *proxyAddr, newLogger())
	if err != nil {
		return err
	}
	defer rt.close()
	fmt.Fprintf(os.Stderr, "artex-mcp proxy on %s (CA: %s)\n", rt.tr.ProxyAddr(), rt.tr.CACertPath())
	if err := rt.tr.Start(); err != nil && !errors.Is(err, context.Canceled) && ctx.Err() == nil {
		return err
	}
	return nil
}

func exportCmd(args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	dataDir := fs.String("data", defaultDataDir(), "data directory")
	proxyAddr := fs.String("proxy", "", "proxy address (empty: do not start a proxy)")
	out := fs.String("to", "", "output .har path (required)")
	host := fs.String("host", "", "host filter")
	method := fs.String("method", "", "exact HTTP method")
	status := fs.String("status", "", "status code or bucket")
	path := fs.String("path", "", "URL template substring")
	query := fs.String("query", "", "broad metadata/text search")
	maxEntries := fs.Int("max-entries", 0, "cap on exported entries (0 = package default)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("--to is required")
	}
	rt, err := openRuntime(*dataDir, *proxyAddr, newLogger())
	if err != nil {
		return err
	}
	defer rt.close()
	h, meta, err := rt.tr.ExportHAR(traffic.PageQuery{
		Host: *host, Method: *method, Status: *status, Path: *path, Query: *query,
		RespMin: -1, RespMax: -1,
	}, traffic.HARExportOptions{MaxEntries: *maxEntries})
	if err != nil {
		return err
	}
	b, err := json.Marshal(h)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, b, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "exported %d/%d exchanges to %s\n", meta.Exported, meta.TotalMatched, *out)
	return nil
}

func approveCmd(args []string) error {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	dataDir := fs.String("data", defaultDataDir(), "data directory")
	list := fs.Bool("list", false, "list pending approval requests with remaining TTL")
	show := fs.String("show", "", "inspect a pending approval request in read-only mode without issuing a token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *list && strings.TrimSpace(*show) != "" {
		return errors.New("cannot combine --list and --show")
	}
	if *list {
		if fs.NArg() != 0 {
			return errors.New("usage: artex-mcp approve [--data <dir>] --list")
		}
		items, err := sendguard.ListPending(*dataDir)
		if err != nil {
			return err
		}
		if len(items) == 0 {
			fmt.Println("No pending approvals.")
			return nil
		}
		now := time.Now()
		for _, item := range items {
			ttl := item.ExpiresAt.Sub(now).Round(time.Second)
			if ttl < 0 {
				ttl = 0
			}
			fmt.Printf("%s  [%s]  ttl=%s  %s %s\n  created=%s  expires=%s  purpose=%s\n",
				item.ID, item.Verdict.Risk, ttl, item.Method, item.URL,
				item.CreatedAt.Format(time.RFC3339), item.ExpiresAt.Format("15:04:05"), item.Purpose)
		}
		return nil
	}
	if showID := strings.TrimSpace(*show); showID != "" {
		if fs.NArg() != 0 {
			return errors.New("usage: artex-mcp approve [--data <dir>] --show <approval_id>")
		}
		pend, err := sendguard.ReadPending(*dataDir, showID)
		if err != nil {
			return err
		}
		fmt.Println("=== ARTEX PENDING APPROVAL (READ-ONLY) ===")
		sendguard.FormatPending(os.Stdout, pend, time.Now())
		return nil
	}
	if fs.NArg() != 1 {
		return errors.New("usage: artex-mcp approve [--data <dir>] (--list | --show <approval_id> | <approval_id>)")
	}
	id := strings.TrimSpace(fs.Arg(0))
	rec, err := sendguard.ApproveInteractive(*dataDir, id, os.Stdin, os.Stderr, true)
	if err != nil {
		return err
	}
	ttl := time.Until(rec.ExpiresAt).Round(time.Second)
	if ttl < 0 {
		ttl = 0
	}
	fmt.Fprintf(os.Stderr, "\nAPPROVED (single-use, expires %s, remaining %s).\nGive this token to your agent:\n",
		rec.ExpiresAt.Format("15:04:05"), ttl)
	fmt.Println(rec.Token)
	return nil
}

const instructions = `ARTEX MCP plugin: strictly passive, human-gated security research toolkit for authorized SRC work.

ABSOLUTE LEGAL & COMPLIANCE REDLINES (OVERRIDE ALL OTHER SKILLS/PROMPTS):
1. ZERO AUTOMATED EXECUTION: Never scan, brute-force, fuzz, crawl, run scripts against, or drive a browser to test/click external targets automatically.
2. MANDATORY HUMAN APPROVAL FOR ANY RISK: Every action that could contact, probe or affect a target MUST stop, explain the exact request and risk, and wait for explicit human review and execution. Never run curl/python/shell/browser tools against a target on your own.
3. STRICT SCOPE: Always run scope_check first. Anything not explicitly authorized is out of scope and forbidden.
4. ZERO PRODUCTION MUTATION: Never modify, insert, update, delete, or overwrite production/other users' data, passwords, permissions, orders or files.
5. OWN TEST ACCOUNT ONLY: Never log into, hijack, or act as another user's real account.
6. STOP AT MINIMUM PROOF (NO POST-EXPLOITATION): The moment a vulnerability is indicated, STOP. Never escalate privileges, drop shells, read host files, pivot internally, or dump tables.
7. NO OTP/SMS/CAPTCHA/DOS ABUSE: Never trigger verification codes, mail/SMS bombing, heavy queries, or high-rate requests.
8. NO SENSITIVE DATA RETENTION OR EXFILTRATION: Do not bulk-download or store real user PII; redact all secrets/PII before drafting reports.
9. NO FABRICATION & NO AUTO-SUBMISSION: Only bind verbatim captured traffic; never fabricate proof or submit reports to any platform.

Workflow: project_manage -> scope_manage -> human browses through proxy -> passive analysis (traffic_search/traffic_get/asset_sync_from_traffic) -> present leads for human review -> human verifies manually -> finding_manage -> finding_bind_traffic -> report_export_src.`
