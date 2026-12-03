package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Erfuni/Achilis/achilis/internal/cadstore"
	"github.com/Erfuni/Achilis/achilis/internal/database"
	"github.com/Erfuni/Achilis/achilis/internal/repository"
	"github.com/Erfuni/Achilis/achilis/internal/server"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	dsn := os.Getenv("ACHILIS_PG_DSN")
	if dsn == "" {
		log.Fatal("ACHILIS_PG_DSN is required")
	}

	repo, err := repository.Open(ctx, dsn)
	if err != nil {
		log.Fatalf("open PostgreSQL: %v", err)
	}
	defer repo.Close()

	migrationDir := os.Getenv("ACHILIS_MIGRATION_DIR")
	if migrationDir == "" {
		migrationDir = "migrations"
	}
	if err := database.Migrate(ctx, repo.Pool, migrationDir); err != nil {
		log.Fatalf("migrate database: %v", err)
	}

	fileStoreDir := os.Getenv("ACHILIS_FILE_STORE")
	if fileStoreDir == "" {
		configDir, err := os.UserConfigDir()
		if err != nil {
			log.Fatalf("resolve Achilis file storage directory: %v", err)
		}
		fileStoreDir = filepath.Join(configDir, "achilis", "files")
	}
	cadFiles, err := cadstore.New(fileStoreDir)
	if err != nil {
		log.Fatalf("initialize CAD file storage: %v", err)
	}

	addr := os.Getenv("ACHILIS_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}

	httpServer := &http.Server{
		Addr:              addr,
		Handler:           server.New(repo, cadFiles).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			log.Printf("HTTP shutdown: %v", err)
		}
	}()

	log.Printf("Achilis API listening on %s", addr)
	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
