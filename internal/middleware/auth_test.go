package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/brandondkong/keymode/pkg/adapter/mock"
	"github.com/brandondkong/keymode/pkg/auth"
)

const testJWTSecret = "test-secret-key"

func setupAuthService(t *testing.T) (*auth.Service, string) {
	t.Helper()

	store := mock.New()
	svc := auth.NewService(store, testJWTSecret, time.Hour)

	ctx := context.Background()
	if _, err := svc.Register(ctx, "tenant-1", "user@example.com", "password123", "Test User"); err != nil {
		t.Fatalf("failed to register user: %v", err)
	}

	result, err := svc.Login(ctx, "tenant-1", "user@example.com", "password123", "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("failed to login: %v", err)
	}

	return svc, result.Token
}

func TestJWTAuth(t *testing.T) {
	svc, validToken := setupAuthService(t)
	middleware := JWTAuth(svc)

	handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	tests := []struct {
		name       string
		authHeader string
		wantStatus int
	}{
		{"valid bearer token", "Bearer " + validToken, http.StatusOK},
		{"no authorization header", "", http.StatusUnauthorized},
		{"invalid token", "Bearer invalid-token", http.StatusUnauthorized},
		{"non-bearer scheme", "Basic dXNlcjpwYXNz", http.StatusUnauthorized},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tt.authHeader != "" {
				req.Header.Set("Authorization", tt.authHeader)
			}
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
		})
	}
}

func TestJWTAuth_SetsClaimsInContext(t *testing.T) {
	svc, validToken := setupAuthService(t)
	middleware := JWTAuth(svc)

	var gotClaims *auth.TokenClaims
	handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotClaims = GetClaims(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+validToken)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if gotClaims == nil {
		t.Fatal("expected claims in context, got nil")
	}
	if gotClaims.TenantID != "tenant-1" {
		t.Errorf("TenantID = %q, want %q", gotClaims.TenantID, "tenant-1")
	}
}

func TestGetClaims(t *testing.T) {
	t.Run("no claims in context", func(t *testing.T) {
		ctx := context.Background()
		if got := GetClaims(ctx); got != nil {
			t.Errorf("expected nil, got %v", got)
		}
	})

	t.Run("claims present in context", func(t *testing.T) {
		claims := &auth.TokenClaims{TenantID: "tenant-1"}
		ctx := context.WithValue(context.Background(), ClaimsKey, claims)
		got := GetClaims(ctx)
		if got == nil {
			t.Fatal("expected claims, got nil")
		}
		if got.TenantID != "tenant-1" {
			t.Errorf("TenantID = %q, want %q", got.TenantID, "tenant-1")
		}
	})
}
