package config

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

type Config struct {
	Port            int
	DatabaseURL     string
	DatabaseAdapter string
	JWTSecret       string
	TokenExpiry     time.Duration
	LogLevel        string
}

func Load() (*Config, error) {
	port, _ := strconv.Atoi(envOr("KEYMODE_PORT", "8080"))
	expiryMinutes, _ := strconv.Atoi(envOr("KEYMODE_TOKEN_EXPIRY_MINUTES", "60"))

	cfg := &Config{
		Port:            port,
		DatabaseURL:     os.Getenv("KEYMODE_DATABASE_URL"),
		DatabaseAdapter: envOr("KEYMODE_DATABASE_ADAPTER", "postgres"),
		JWTSecret:       os.Getenv("KEYMODE_JWT_SECRET"),
		TokenExpiry:     time.Duration(expiryMinutes) * time.Minute,
		LogLevel:        envOr("KEYMODE_LOG_LEVEL", "info"),
	}

	if cfg.DatabaseURL == "" {
		return nil, fmt.Errorf("KEYMODE_DATABASE_URL is required")
	}
	if cfg.JWTSecret == "" {
		return nil, fmt.Errorf("KEYMODE_JWT_SECRET is required")
	}

	return cfg, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
