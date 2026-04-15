package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoad_AllEnvVarsSet(t *testing.T) {
	t.Setenv("KEYCRIB_PORT", "9090")
	t.Setenv("KEYCRIB_DATABASE_URL", "postgres://localhost/keycrib")
	t.Setenv("KEYCRIB_DATABASE_ADAPTER", "sqlite")
	t.Setenv("KEYCRIB_JWT_SECRET", "supersecret")
	t.Setenv("KEYCRIB_TOKEN_EXPIRY_MINUTES", "120")
	t.Setenv("KEYCRIB_LOG_LEVEL", "debug")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.Port != 9090 {
		t.Errorf("Port = %d, want 9090", cfg.Port)
	}
	if cfg.DatabaseURL != "postgres://localhost/keycrib" {
		t.Errorf("DatabaseURL = %q, want %q", cfg.DatabaseURL, "postgres://localhost/keycrib")
	}
	if cfg.DatabaseAdapter != "sqlite" {
		t.Errorf("DatabaseAdapter = %q, want %q", cfg.DatabaseAdapter, "sqlite")
	}
	if cfg.JWTSecret != "supersecret" {
		t.Errorf("JWTSecret = %q, want %q", cfg.JWTSecret, "supersecret")
	}
	if cfg.TokenExpiry != 120*time.Minute {
		t.Errorf("TokenExpiry = %v, want %v", cfg.TokenExpiry, 120*time.Minute)
	}
	if cfg.LogLevel != "debug" {
		t.Errorf("LogLevel = %q, want %q", cfg.LogLevel, "debug")
	}
}

func TestLoad_Defaults(t *testing.T) {
	t.Setenv("KEYCRIB_DATABASE_URL", "postgres://localhost/keycrib")
	t.Setenv("KEYCRIB_JWT_SECRET", "secret")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.Port != 8080 {
		t.Errorf("Port = %d, want 8080", cfg.Port)
	}
	if cfg.DatabaseAdapter != "postgres" {
		t.Errorf("DatabaseAdapter = %q, want %q", cfg.DatabaseAdapter, "postgres")
	}
	if cfg.TokenExpiry != 60*time.Minute {
		t.Errorf("TokenExpiry = %v, want %v", cfg.TokenExpiry, 60*time.Minute)
	}
	if cfg.LogLevel != "info" {
		t.Errorf("LogLevel = %q, want %q", cfg.LogLevel, "info")
	}
}

func TestLoad_MissingDatabaseURL(t *testing.T) {
	t.Setenv("KEYCRIB_JWT_SECRET", "secret")

	_, err := Load()
	if err == nil {
		t.Fatal("expected error for missing KEYCRIB_DATABASE_URL")
	}
	if got := err.Error(); got != "KEYCRIB_DATABASE_URL is required" {
		t.Errorf("error = %q, want %q", got, "KEYCRIB_DATABASE_URL is required")
	}
}

func TestLoad_MissingJWTSecret(t *testing.T) {
	t.Setenv("KEYCRIB_DATABASE_URL", "postgres://localhost/keycrib")

	_, err := Load()
	if err == nil {
		t.Fatal("expected error for missing KEYCRIB_JWT_SECRET")
	}
	if got := err.Error(); got != "KEYCRIB_JWT_SECRET is required" {
		t.Errorf("error = %q, want %q", got, "KEYCRIB_JWT_SECRET is required")
	}
}

func TestLoad_ReadsDotEnvFile(t *testing.T) {
	dir := t.TempDir()
	dotenv := filepath.Join(dir, ".env")
	if err := os.WriteFile(dotenv, []byte(
		"KEYCRIB_DATABASE_URL=sqlite://from-dotenv\nKEYCRIB_JWT_SECRET=dotenv-secret\nKEYCRIB_PORT=3000\n",
	), 0644); err != nil {
		t.Fatal(err)
	}

	origDir, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })

	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.DatabaseURL != "sqlite://from-dotenv" {
		t.Errorf("DatabaseURL = %q, want %q", cfg.DatabaseURL, "sqlite://from-dotenv")
	}
	if cfg.JWTSecret != "dotenv-secret" {
		t.Errorf("JWTSecret = %q, want %q", cfg.JWTSecret, "dotenv-secret")
	}
	if cfg.Port != 3000 {
		t.Errorf("Port = %d, want 3000", cfg.Port)
	}

	// Clean up env vars set by loadDotenv so they don't leak to other tests
	os.Unsetenv("KEYCRIB_DATABASE_URL")
	os.Unsetenv("KEYCRIB_JWT_SECRET")
	os.Unsetenv("KEYCRIB_PORT")
}

func TestLoad_EnvVarsPrecedeOverDotEnv(t *testing.T) {
	dir := t.TempDir()
	dotenv := filepath.Join(dir, ".env")
	if err := os.WriteFile(dotenv, []byte(
		"KEYCRIB_DATABASE_URL=from-dotenv\nKEYCRIB_JWT_SECRET=dotenv-secret\nKEYCRIB_PORT=3000\n",
	), 0644); err != nil {
		t.Fatal(err)
	}

	origDir, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })

	t.Setenv("KEYCRIB_DATABASE_URL", "from-env")
	t.Setenv("KEYCRIB_JWT_SECRET", "env-secret")
	t.Setenv("KEYCRIB_PORT", "5000")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.DatabaseURL != "from-env" {
		t.Errorf("DatabaseURL = %q, want %q", cfg.DatabaseURL, "from-env")
	}
	if cfg.JWTSecret != "env-secret" {
		t.Errorf("JWTSecret = %q, want %q", cfg.JWTSecret, "env-secret")
	}
	if cfg.Port != 5000 {
		t.Errorf("Port = %d, want 5000", cfg.Port)
	}
}

func TestLoad_DotEnvCommentsAndBlankLines(t *testing.T) {
	dir := t.TempDir()
	content := `# This is a comment
KEYCRIB_DATABASE_URL=sqlite://test

# Another comment
KEYCRIB_JWT_SECRET=secret123

`
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	origDir, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })

	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.DatabaseURL != "sqlite://test" {
		t.Errorf("DatabaseURL = %q, want %q", cfg.DatabaseURL, "sqlite://test")
	}
	if cfg.JWTSecret != "secret123" {
		t.Errorf("JWTSecret = %q, want %q", cfg.JWTSecret, "secret123")
	}

	os.Unsetenv("KEYCRIB_DATABASE_URL")
	os.Unsetenv("KEYCRIB_JWT_SECRET")
}

func TestLoad_DotEnvQuotedValues(t *testing.T) {
	dir := t.TempDir()
	content := `KEYCRIB_DATABASE_URL="postgres://localhost/quoted"
KEYCRIB_JWT_SECRET='single-quoted-secret'
`
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	origDir, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })

	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.DatabaseURL != "postgres://localhost/quoted" {
		t.Errorf("DatabaseURL = %q, want %q", cfg.DatabaseURL, "postgres://localhost/quoted")
	}
	if cfg.JWTSecret != "single-quoted-secret" {
		t.Errorf("JWTSecret = %q, want %q", cfg.JWTSecret, "single-quoted-secret")
	}

	os.Unsetenv("KEYCRIB_DATABASE_URL")
	os.Unsetenv("KEYCRIB_JWT_SECRET")
}
