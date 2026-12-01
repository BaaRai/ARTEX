package main

import (
	"context"
	"fmt"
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

// buildBackend selects the container backend from ARTEX_RUNNER_BACKEND
// ("docker", the default, or "kubernetes").
func buildBackend() (sandbox.Backend, error) {
	wsRoot := envOr(sandbox.EnvWorkspaceRoot, sandbox.DefaultWorkspaceRoot)
	auditRoot := envOr(sandbox.EnvAuditRoot, sandbox.DefaultAuditRoot)
	workerImage := envOr(sandbox.EnvWorkerImage, sandbox.DefaultWorkerImage)
	proxyImage := envOr(sandbox.EnvProxyImage, sandbox.DefaultProxyImage)

	switch kind := strings.ToLower(envOr(sandbox.EnvRunnerBackend, sandbox.BackendDocker)); kind {
	case sandbox.BackendDocker:
		sock := envOr("DOCKER_SOCK", "/var/run/docker.sock")
		if dh := strings.TrimSpace(os.Getenv("DOCKER_HOST")); strings.HasPrefix(dh, "unix://") {
			sock = strings.TrimPrefix(dh, "unix://")
		}
		log.Printf("[runner] backend=docker socket=%s", sock)
		return sandbox.NewDockerBackend(sandbox.DockerConfig{
			SocketPath:        sock,
			WorkerImage:       workerImage,
			ProxyImage:        proxyImage,
			WorkspaceRoot:     wsRoot,
			HostWorkspaceRoot: envOr("ARTEX_HOST_WORKSPACE_ROOT", wsRoot),
			AuditRoot:         auditRoot,
			HostAuditRoot:     envOr("ARTEX_HOST_AUDIT_ROOT", auditRoot),
			TaskNetPrefix:     envOr(sandbox.EnvTaskNetPrefix, sandbox.DefaultTaskNetPrefix),
			EgressNet:         envOr(sandbox.EnvEgressNet, sandbox.DefaultEgressNet),
		}), nil
	case sandbox.BackendKubernetes:
		cfg, err := sandbox.KubeConfigFromEnv()
		if err != nil {
			return nil, err
		}
		cfg.WorkerImage, cfg.ProxyImage = workerImage, proxyImage
		cfg.WorkspaceRoot, cfg.AuditRoot = wsRoot, auditRoot
		b, err := sandbox.NewKubernetesBackend(cfg)
		if err != nil {
			return nil, err
		}
		log.Printf("[runner] backend=kubernetes namespace=%s claim=%s idle_timeout=%s max_active=%d state_dir=%q", b.Namespace(), cfg.DataClaim, cfg.IdleTimeout, cfg.MaxActive, cfg.StateDir)
		return b, nil
	default:
		return nil, fmt.Errorf("invalid %s=%q (want %q or %q)", sandbox.EnvRunnerBackend, kind, sandbox.BackendDocker, sandbox.BackendKubernetes)
	}
}

func main() {
	token := strings.TrimSpace(os.Getenv(sandbox.EnvRunnerToken))
	if token == "" {
		log.Fatalf("[runner] %s is required (refusing to start unauthenticated)", sandbox.EnvRunnerToken)
	}
	addr := envOr("ARTEX_RUNNER_ADDR", sandbox.DefaultRunnerAddr)
	backend, err := buildBackend()
	if err != nil {
		log.Fatalf("[runner] %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if n, err := backend.Recover(ctx); err != nil {
		log.Printf("[runner] startup container recovery warning: %v", err)
	} else {
		log.Printf("[runner] recovered %d managed task container(s) by label", n)
	}

	// Backends that scale idle tasks to zero run their reaper for the process lifetime.
	if sc, ok := backend.(interface{ RunScaler(context.Context) }); ok {
		go sc.RunScaler(ctx)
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
	// Backends that keep scaling history write it out before exiting.
	if fs, ok := backend.(interface{ FlushState() error }); ok {
		if err := fs.FlushState(); err != nil {
			log.Printf("[runner] save scaling state: %v", err)
		}
	}
}
