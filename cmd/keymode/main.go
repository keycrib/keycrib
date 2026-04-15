package main

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/google/uuid"

	"github.com/brandondkong/keymode/adapters/postgres"
	"github.com/brandondkong/keymode/adapters/sqlite"
	"github.com/brandondkong/keymode/internal/config"
	"github.com/brandondkong/keymode/internal/server"
	"github.com/brandondkong/keymode/pkg/adapter"
	"github.com/brandondkong/keymode/pkg/auth"
	"github.com/brandondkong/keymode/pkg/email"
	"github.com/brandondkong/keymode/pkg/oauth"
	"github.com/brandondkong/keymode/pkg/ratelimit"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: keymode <serve|migrate|seed|version>")
		os.Exit(1)
	}

	switch os.Args[1] {
	case "version":
		fmt.Println("keymode", version)
	case "serve":
		runServe()
	case "migrate":
		runMigrate()
	case "seed":
		runSeed()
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
	authSvc.SetBaseURL(cfg.OAuthCallbackBaseURL)

	if cfg.SMTPHost != "" {
		authSvc.SetEmailSender(email.NewSMTPSender(cfg.SMTPHost, cfg.SMTPPort, cfg.SMTPUsername, cfg.SMTPPassword, cfg.SMTPFrom))
	}

	oauthSvc := oauth.NewService(store, authSvc)
	if cfg.OAuthGoogleClientID != "" {
		oauthSvc.RegisterProvider(oauth.NewGoogleProvider(
			cfg.OAuthGoogleClientID, cfg.OAuthGoogleClientSecret,
			cfg.OAuthCallbackBaseURL+"/v1/auth/oauth/google/callback",
		))
	}
	if cfg.OAuthGitHubClientID != "" {
		oauthSvc.RegisterProvider(oauth.NewGitHubProvider(
			cfg.OAuthGitHubClientID, cfg.OAuthGitHubClientSecret,
			cfg.OAuthCallbackBaseURL+"/v1/auth/oauth/github/callback",
		))
	}

	limiter := ratelimit.NewManager(time.Minute)
	srv := server.New(authSvc, oauthSvc, store, limiter, logger)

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

func runSeed() {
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

	ctx := context.Background()

	tenant, _ := store.GetTenantBySlug(ctx, "default")
	if tenant != nil {
		logger.Info("default tenant already exists, skipping", "tenant_id", tenant.ID)
	} else {
		now := time.Now().UTC()
		tenant = &adapter.Tenant{
			ID:   uuid.NewString(),
			Name: "Default",
			Slug: "default",
			Settings: adapter.TenantSettings{
				AllowSignup:   true,
				SessionMaxAge: 3600,
			},
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := store.CreateTenant(ctx, tenant); err != nil {
			logger.Error("failed to create default tenant", "error", err)
			os.Exit(1)
		}
	}

	reader := bufio.NewReader(os.Stdin)

	fmt.Print("Admin email: ")
	email, _ := reader.ReadString('\n')
	email = strings.TrimSpace(email)
	if email == "" {
		email = "admin@keymode.local"
	}

	fmt.Print("Admin password: ")
	passwordBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	password := strings.TrimSpace(string(passwordBytes))
	if err != nil || password == "" {
		password = "admin"
	}

	authSvc := auth.NewService(store, cfg.JWTSecret, cfg.TokenExpiry)
	user, err := authSvc.Register(ctx, tenant.ID, email, password, "Admin")
	if err != nil {
		logger.Error("failed to create admin user", "error", err)
		os.Exit(1)
	}

	logger.Info("seed completed",
		"tenant_id", tenant.ID,
		"tenant_slug", tenant.Slug,
		"user_id", user.ID,
		"user_email", user.Email,
	)
}

func newStore(cfg *config.Config) (adapter.StorageAdapter, error) {
	switch cfg.DatabaseAdapter {
	case "postgres":
		return postgres.New(context.Background(), cfg.DatabaseURL)
	case "sqlite":
		return sqlite.New(cfg.DatabaseURL)
	default:
		return nil, fmt.Errorf("unsupported adapter: %s (available: postgres, sqlite)", cfg.DatabaseAdapter)
	}
}
