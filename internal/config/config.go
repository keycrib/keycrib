package config

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Port            int
	DatabaseURL     string
	DatabaseAdapter string
	TablePrefix     string
	JWTSecret       string
	TokenExpiry     time.Duration
	LogLevel        string

	SMTPHost     string
	SMTPPort     int
	SMTPUsername string
	SMTPPassword string
	SMTPFrom     string

	OAuthGoogleClientID     string
	OAuthGoogleClientSecret string
	OAuthGitHubClientID     string
	OAuthGitHubClientSecret string
	OAuthCallbackBaseURL    string
}

func Load() (*Config, error) {
	loadDotenv(".env")

	port, _ := strconv.Atoi(envOr("KEYCRIB_PORT", "8080"))
	expiryMinutes, _ := strconv.Atoi(envOr("KEYCRIB_TOKEN_EXPIRY_MINUTES", "60"))
	smtpPort, _ := strconv.Atoi(envOr("KEYCRIB_SMTP_PORT", "587"))

	cfg := &Config{
		Port:            port,
		DatabaseURL:     os.Getenv("KEYCRIB_DATABASE_URL"),
		DatabaseAdapter: envOr("KEYCRIB_DATABASE_ADAPTER", "postgres"),
		TablePrefix:     os.Getenv("KEYCRIB_TABLE_PREFIX"),
		JWTSecret:       os.Getenv("KEYCRIB_JWT_SECRET"),
		TokenExpiry:     time.Duration(expiryMinutes) * time.Minute,
		LogLevel:        envOr("KEYCRIB_LOG_LEVEL", "info"),

		SMTPHost:     os.Getenv("KEYCRIB_SMTP_HOST"),
		SMTPPort:     smtpPort,
		SMTPUsername: os.Getenv("KEYCRIB_SMTP_USERNAME"),
		SMTPPassword: os.Getenv("KEYCRIB_SMTP_PASSWORD"),
		SMTPFrom:     envOr("KEYCRIB_SMTP_FROM", "noreply@keycrib.dev"),

		OAuthGoogleClientID:     os.Getenv("KEYCRIB_OAUTH_GOOGLE_CLIENT_ID"),
		OAuthGoogleClientSecret: os.Getenv("KEYCRIB_OAUTH_GOOGLE_CLIENT_SECRET"),
		OAuthGitHubClientID:     os.Getenv("KEYCRIB_OAUTH_GITHUB_CLIENT_ID"),
		OAuthGitHubClientSecret: os.Getenv("KEYCRIB_OAUTH_GITHUB_CLIENT_SECRET"),
		OAuthCallbackBaseURL:    envOr("KEYCRIB_OAUTH_CALLBACK_BASE_URL", "http://localhost:8080"),
	}

	if cfg.DatabaseURL == "" {
		return nil, fmt.Errorf("KEYCRIB_DATABASE_URL is required")
	}
	if cfg.JWTSecret == "" {
		return nil, fmt.Errorf("KEYCRIB_JWT_SECRET is required")
	}

	return cfg, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// loadDotenv reads a .env file and sets any variables not already in the environment.
// Silently skipped if the file doesn't exist.
func loadDotenv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		val = strings.Trim(val, `"'`)
		if os.Getenv(key) == "" {
			os.Setenv(key, val)
		}
	}
}
