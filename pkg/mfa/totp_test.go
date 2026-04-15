package mfa

import (
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func TestGenerateTOTP(t *testing.T) {
	issuer := "Keymode"
	email := "test@example.com"

	enrollment, err := GenerateTOTP(issuer, email)
	if err != nil {
		t.Fatalf("GenerateTOTP() returned error: %v", err)
	}

	if enrollment.Secret == "" {
		t.Error("expected non-empty secret")
	}

	if !strings.HasPrefix(enrollment.URL, "otpauth://") {
		t.Errorf("expected otpauth:// URL, got %s", enrollment.URL)
	}

	if !strings.Contains(enrollment.URL, "issuer="+issuer) {
		t.Errorf("URL missing issuer, got %s", enrollment.URL)
	}

	if !strings.Contains(enrollment.URL, email) {
		t.Errorf("URL missing email, got %s", enrollment.URL)
	}

	if len(enrollment.Secret) < 16 {
		t.Errorf("secret length = %d, want >= 16", len(enrollment.Secret))
	}

	if !strings.HasPrefix(enrollment.URL, "otpauth://totp/") {
		t.Errorf("URL should use totp type, got %s", enrollment.URL)
	}
}

func TestValidateTOTP(t *testing.T) {
	enrollment, err := GenerateTOTP("Keymode", "test@example.com")
	if err != nil {
		t.Fatalf("GenerateTOTP() returned error: %v", err)
	}

	validCode, err := totp.GenerateCode(enrollment.Secret, time.Now())
	if err != nil {
		t.Fatalf("failed to generate code: %v", err)
	}

	tests := []struct {
		name   string
		code   string
		secret string
		want   bool
	}{
		{"valid code", validCode, enrollment.Secret, true},
		{"invalid code", "000000", enrollment.Secret, false},
		{"empty secret", validCode, "", false},
		{"empty code", "", enrollment.Secret, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ValidateTOTP(tt.code, tt.secret); got != tt.want {
				t.Errorf("ValidateTOTP() = %v, want %v", got, tt.want)
			}
		})
	}
}
