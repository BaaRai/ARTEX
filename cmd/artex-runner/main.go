package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

var version = "dev"

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func main() {
	token := strings.TrimSpace(os.Getenv(sandbox.EnvRunnerToken))
	if token == "" {
		log.Fatalf("[runner] %s is required (refusing to start unauthenticated)", sandbox.EnvRunnerToken)
	}
	addr := envOr("ARTEX_RUNNER_ADDR", sandbox.DefaultRunnerAddr)
	sock := envOr("DOCKER_SOCK", "/var/run/docker.sock")
	if dh := strings.TrimSpace(os.Getenv("DOCKER_HOST")); strings.HasPrefix(dh, "unix://") {
		sock = strings.TrimPrefix(dh, "unix://")
	}

	wsRoot := envOr(sandbox.EnvWorkspaceRoot, sandbox.DefaultWorkspaceRoot)
	hostWSRoot := envOr("ARTEX_HOST_WORKSPACE_ROOT", wsRoot)
	auditRoot := envOr(sandbox.EnvAuditRoot, sandbox.DefaultAuditRoot)
	hostAuditRoot := envOr("ARTEX_HOST_AUDIT_ROOT", auditRoot)
	backend := sandbox.NewDockerBackend(sandbox.DockerConfig{
		SocketPath:        sock,
		WorkerImage:       envOr(sandbox.EnvWorkerImage, sandbox.DefaultWorkerImage),
		ProxyImage:        envOr(sandbox.EnvProxyImage, sandbox.DefaultProxyImage),
		WorkspaceRoot:     wsRoot,
		HostWorkspaceRoot: hostWSRoot,
		AuditRoot:         auditRoot,
		HostAuditRoot:     hostAuditRoot,
		TaskNetPrefix:     envOr(sandbox.EnvTaskNetPrefix, sandbox.DefaultTaskNetPrefix),
		EgressNet:         envOr(sandbox.EnvEgressNet, sandbox.DefaultEgressNet),
		MainNet:           envOr(sandbox.EnvMainNet, ""),
		CaptureUpstream:   envOr(sandbox.EnvCaptureUpstream, ""),
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if n, err := backend.Recover(ctx); err != nil {
		log.Printf("[runner] startup container recovery warning: %v", err)
	} else {
		log.Printf("[runner] recovered %d managed task container(s) by label", n)
	}

	rs, err := sandbox.NewRunnerServer(token, version, backend)
	if err != nil {
		log.Fatalf("[runner] init failed: %v", err)
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           rs.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Printf("[runner] listening on %s (version=%s)", addr, version)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[runner] serve failed: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("[runner] shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
}
