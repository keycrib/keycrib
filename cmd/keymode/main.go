package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/brandonkongwe/keymode/adapters/postgres"
	"github.com/brandonkongwe/keymode/internal/config"
	"github.com/brandonkongwe/keymode/internal/server"
	"github.com/brandonkongwe/keymode/pkg/auth"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: keymode <serve|migrate|version>")
		os.Exit(1)
	}

	switch os.Args[1] {
	case "version":
		fmt.Println("keymode", version)
	case "serve":
		runServe()
	case "migrate":
		runMigrate()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		os.Exit(1)
	}
}

func runServe() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	cfg, err := config.Load()
	if err != nil {
		logger.Error("failed to load config", "error", err)
		os.Exit(1)
	}

	store, err := newStore(cfg)
	if err != nil {
		logger.Error("failed to connect to database", "error", err)
		os.Exit(1)
	}
	defer store.Close()

	authSvc := auth.NewService(store, cfg.JWTSecret, cfg.TokenExpiry)
	srv := server.New(authSvc, store, logger)

	if err := srv.ListenAndServe(cfg.Port); err != nil {
		logger.Error("server exited", "error", err)
		os.Exit(1)
	}
}

func runMigrate() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	cfg, err := config.Load()
	if err != nil {
		logger.Error("failed to load config", "error", err)
		os.Exit(1)
	}

	store, err := newStore(cfg)
	if err != nil {
		logger.Error("failed to connect to database", "error", err)
		os.Exit(1)
	}
	defer store.Close()

	if err := store.Migrate(context.Background()); err != nil {
		logger.Error("migration failed", "error", err)
		os.Exit(1)
	}

	logger.Info("migration completed successfully")
}

func newStore(cfg *config.Config) (*postgres.Adapter, error) {
	switch cfg.DatabaseAdapter {
	case "postgres":
		return postgres.New(context.Background(), cfg.DatabaseURL)
	default:
		return nil, fmt.Errorf("unsupported adapter: %s (available: postgres)", cfg.DatabaseAdapter)
	}
}
