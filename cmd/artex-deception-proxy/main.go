package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/deception"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		if err := runServe(os.Args[2:]); err != nil {
			log.Fatalf("serve: %v", err)
		}
	case "validate":
		if err := runValidate(os.Args[2:]); err != nil {
			log.Fatalf("validate: %v", err)
		}
	case "generate":
		if err := runGenerate(os.Args[2:]); err != nil {
			log.Fatalf("generate: %v", err)
		}
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `artex-deception-proxy - deterministic inline deception reverse proxy (zero online LLM calls)

Commands:
  serve     --listen :8088 --upstream http://127.0.0.1:3000 --policy policy.yaml [--log events.jsonl] [--webhook URL --webhook-secret SECRET]
  validate  --policy policy.yaml
  generate  --routes /,/docs,/docs/* [--out draft-policy.yaml]`)
}

func loadPolicyFile(path string) (*deception.Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return deception.ParsePolicy(raw)
}

func runValidate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	policyPath := fs.String("policy", "", "path to YAML deception policy")
	_ = fs.Parse(args)
	if strings.TrimSpace(*policyPath) == "" {
		return fmt.Errorf("--policy is required")
	}
	pol, err := loadPolicyFile(*policyPath)
	if err != nil {
		return err
	}
	fmt.Printf("policy valid: %d endpoint(s), %d transform(s)\n", len(pol.Endpoints), len(pol.Transforms))
	return nil
}

func runGenerate(args []string) error {
	fs := flag.NewFlagSet("generate", flag.ExitOnError)
	routesRaw := fs.String("routes", "/,/docs,/docs/*", "comma-separated public route patterns")
	outPath := fs.String("out", "", "optional output file (defaults to stdout)")
	_ = fs.Parse(args)
	var routes []string
	for _, r := range strings.Split(*routesRaw, ",") {
		if s := strings.TrimSpace(r); s != "" {
			routes = append(routes, s)
		}
	}
	yamlText := deception.StarterPolicyYAML(routes)
	if strings.TrimSpace(*outPath) == "" {
		_, err := io.WriteString(os.Stdout, yamlText)
		return err
	}
	return os.WriteFile(*outPath, []byte(yamlText), 0o644)
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listenAddr := fs.String("listen", ":8088", "address to listen on")
	upstreamURL := fs.String("upstream", "", "upstream web application base URL")
	policyPath := fs.String("policy", "", "path to YAML deception policy")
	logPath := fs.String("log", "", "optional path to JSONL decoy event log")
	webhookURL := fs.String("webhook", "", "optional webhook URL for decoy hit events")
	webhookSecret := fs.String("webhook-secret", os.Getenv("ARTEX_DECEPTION_WEBHOOK_SECRET"), "optional HMAC-SHA256 webhook secret")
	_ = fs.Parse(args)

	if strings.TrimSpace(*upstreamURL) == "" || strings.TrimSpace(*policyPath) == "" {
		return fmt.Errorf("--upstream and --policy are required")
	}
	pol, err := loadPolicyFile(*policyPath)
	if err != nil {
		return err
	}

	var logWriter io.Writer = os.Stdout
	var logFile *os.File
	if strings.TrimSpace(*logPath) != "" {
		f, err := os.OpenFile(*logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("open log file: %w", err)
		}
		logFile = f
		logWriter = f
	}
	defer func() {
		if logFile != nil {
			_ = logFile.Close()
		}
	}()

	proxy, err := deception.NewProxy(*upstreamURL, pol, deception.Options{
		EventWriter:   logWriter,
		WebhookURL:    *webhookURL,
		WebhookSecret: *webhookSecret,
	})
	if err != nil {
		return err
	}
	defer proxy.Close()

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           proxy,
		ReadHeaderTimeout: 10 * time.Second,
	}

	// Reload policy atomically on SIGHUP (Unix) and shut down cleanly on SIGINT/SIGTERM.
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	reloadCh := make(chan os.Signal, 1)
	notifyReload(reloadCh)

	go func() {
		for range reloadCh {
			nextPol, rerr := loadPolicyFile(*policyPath)
			if rerr != nil {
				log.Printf("[deception] reload failed (keeping active policy): %v", rerr)
				continue
			}
			proxy.SwapPolicy(nextPol)
			log.Printf("[deception] reloaded policy: %d endpoint(s), %d transform(s)", len(nextPol.Endpoints), len(nextPol.Transforms))
		}
	}()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("[deception] listening on %s -> upstream %s (%d endpoints, %d transforms)",
			*listenAddr, *upstreamURL, len(pol.Endpoints), len(pol.Transforms))
		if serr := srv.ListenAndServe(); serr != nil && serr != http.ErrServerClosed {
			errCh <- serr
		}
		close(errCh)
	}()

	select {
	case serr := <-errCh:
		return serr
	case <-sigCh:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(ctx)
	}
}
