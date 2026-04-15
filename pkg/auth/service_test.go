package auth

import (
	"context"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/pquerna/otp/totp"

	"github.com/brandondkong/keymode/pkg/adapter/mock"
)

const (
	testTenantID = "tenant-001"
	testSecret   = "super-secret-jwt-key"
	testEmail    = "user@example.com"
	testPassword = "correct-horse-battery-staple"
)

type testEnv struct {
	svc   *Service
	store *mock.Adapter
}

func setup(t *testing.T) *testEnv {
	t.Helper()
	store := mock.New()
	svc := NewService(store, testSecret, time.Hour)
	return &testEnv{svc: svc, store: store}
}

func registerUser(t *testing.T, env *testEnv) {
	t.Helper()
	_, err := env.svc.Register(context.Background(), testTenantID, testEmail, testPassword, "Test User")
	if err != nil {
		t.Fatalf("failed to register user: %v", err)
	}
}

func loginUser(t *testing.T, env *testEnv) *LoginResult {
	t.Helper()
	result, err := env.svc.Login(context.Background(), testTenantID, testEmail, testPassword, "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("failed to login: %v", err)
	}
	return result
}

func generateValidTOTPCode(t *testing.T, secret string) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("failed to generate TOTP code: %v", err)
	}
	return code
}

func TestRegister(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		env := setup(t)
		user, err := env.svc.Register(context.Background(), testTenantID, testEmail, testPassword, "Test User")

		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if user.Email != testEmail {
			t.Errorf("email = %q, want %q", user.Email, testEmail)
		}
		if user.TenantID != testTenantID {
			t.Errorf("tenantID = %q, want %q", user.TenantID, testTenantID)
		}
		if user.DisplayName != "Test User" {
			t.Errorf("displayName = %q, want %q", user.DisplayName, "Test User")
		}
		if user.ID == "" {
			t.Error("user ID should not be empty")
		}
	})

	t.Run("duplicate email returns ErrUserExists", func(t *testing.T) {
		env := setup(t)
		registerUser(t, env)

		_, err := env.svc.Register(context.Background(), testTenantID, testEmail, testPassword, "Duplicate")
		if err != ErrUserExists {
			t.Fatalf("err = %v, want %v", err, ErrUserExists)
		}
	})

	t.Run("creates audit entry", func(t *testing.T) {
		env := setup(t)
		registerUser(t, env)

		entries := env.store.AuditLog()
		if len(entries) == 0 {
			t.Fatal("expected at least one audit entry")
		}
		last := entries[len(entries)-1]
		if last.Action != "user.registered" {
			t.Errorf("action = %q, want %q", last.Action, "user.registered")
		}
	})
}

func TestLogin(t *testing.T) {
	t.Run("success returns token and session", func(t *testing.T) {
		env := setup(t)
		registerUser(t, env)

		result, err := env.svc.Login(context.Background(), testTenantID, testEmail, testPassword, "127.0.0.1", "test-agent")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result.Token == "" {
			t.Error("token should not be empty")
		}
		if result.SessionID == "" {
			t.Error("session ID should not be empty")
		}
		if result.MFARequired {
			t.Error("MFARequired should be false")
		}
		if result.User == nil || result.User.Email != testEmail {
			t.Error("result should include the user")
		}
	})

	t.Run("wrong password returns ErrInvalidCredentials", func(t *testing.T) {
		env := setup(t)
		registerUser(t, env)

		_, err := env.svc.Login(context.Background(), testTenantID, testEmail, "wrong-password", "127.0.0.1", "test-agent")
		if err != ErrInvalidCredentials {
			t.Fatalf("err = %v, want %v", err, ErrInvalidCredentials)
		}
	})

	t.Run("wrong email returns ErrInvalidCredentials", func(t *testing.T) {
		env := setup(t)
		registerUser(t, env)

		_, err := env.svc.Login(context.Background(), testTenantID, "nobody@example.com", testPassword, "127.0.0.1", "test-agent")
		if err != ErrInvalidCredentials {
			t.Fatalf("err = %v, want %v", err, ErrInvalidCredentials)
		}
	})

	t.Run("disabled user returns ErrUserDisabled", func(t *testing.T) {
		env := setup(t)
		registerUser(t, env)

		user, _ := env.store.GetUserByEmail(context.Background(), testTenantID, testEmail)
		user.Disabled = true
		_ = env.store.UpdateUser(context.Background(), user)

		_, err := env.svc.Login(context.Background(), testTenantID, testEmail, testPassword, "127.0.0.1", "test-agent")
		if err != ErrUserDisabled {
			t.Fatalf("err = %v, want %v", err, ErrUserDisabled)
		}
	})
}

func TestLoginWithMFA(t *testing.T) {
	t.Run("MFA enabled returns challenge token", func(t *testing.T) {
		env := setup(t)
		registerUser(t, env)

		user, _ := env.store.GetUserByEmail(context.Background(), testTenantID, testEmail)
		user.MFAEnabled = true
		user.MFASecret = "JBSWY3DPEHPK3PXP"
		_ = env.store.UpdateUser(context.Background(), user)

		result, err := env.svc.Login(context.Background(), testTenantID, testEmail, testPassword, "127.0.0.1", "test-agent")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !result.MFARequired {
			t.Error("MFARequired should be true")
		}
		if result.Token == "" {
			t.Error("challenge token should not be empty")
		}
		if result.SessionID != "" {
			t.Error("session ID should be empty for MFA challenge")
		}

		claims, err := env.svc.ValidateToken(result.Token)
		if err != nil {
			t.Fatalf("challenge token should be valid: %v", err)
		}
		if !claims.MFAChallenge {
			t.Error("MFAChallenge claim should be true")
		}
	})
}

func TestValidateToken(t *testing.T) {
	t.Run("valid token", func(t *testing.T) {
		env := setup(t)
		registerUser(t, env)
		result := loginUser(t, env)

		claims, err := env.svc.ValidateToken(result.Token)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if claims.TenantID != testTenantID {
			t.Errorf("tenantID = %q, want %q", claims.TenantID, testTenantID)
		}
		if claims.Subject == "" {
			t.Error("subject should not be empty")
		}
	})

	t.Run("expired token", func(t *testing.T) {
		env := setup(t)
		svc := NewService(env.store, testSecret, -time.Hour)

		registerUser(t, env)
		result, err := svc.Login(context.Background(), testTenantID, testEmail, testPassword, "127.0.0.1", "test-agent")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		_, err = env.svc.ValidateToken(result.Token)
		if err != ErrInvalidToken {
			t.Fatalf("err = %v, want %v", err, ErrInvalidToken)
		}
	})

	t.Run("tampered token", func(t *testing.T) {
		env := setup(t)
		registerUser(t, env)
		result := loginUser(t, env)

		tampered := result.Token + "x"
		_, err := env.svc.ValidateToken(tampered)
		if err != ErrInvalidToken {
			t.Fatalf("err = %v, want %v", err, ErrInvalidToken)
		}
	})

	t.Run("wrong signing method", func(t *testing.T) {
		env := setup(t)

		// Token signed with RSA none method instead of HMAC
		token := jwt.NewWithClaims(jwt.SigningMethodNone, &TokenClaims{
			RegisteredClaims: jwt.RegisteredClaims{
				Subject:   "user-123",
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			},
			TenantID: testTenantID,
		})
		signed, _ := token.SignedString(jwt.UnsafeAllowNoneSignatureType)

		_, err := env.svc.ValidateToken(signed)
		if err != ErrInvalidToken {
			t.Fatalf("err = %v, want %v", err, ErrInvalidToken)
		}
	})
}

func TestLogout(t *testing.T) {
	t.Run("deletes session", func(t *testing.T) {
		env := setup(t)
		registerUser(t, env)
		result := loginUser(t, env)

		before := env.store.SessionCount()
		if before == 0 {
			t.Fatal("expected at least one session")
		}

		err := env.svc.Logout(context.Background(), result.SessionID)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		after := env.store.SessionCount()
		if after != before-1 {
			t.Errorf("session count = %d, want %d", after, before-1)
		}
	})
}

func TestEnrollTOTP(t *testing.T) {
	t.Run("success returns enrollment", func(t *testing.T) {
		env := setup(t)
		registerUser(t, env)
		user, _ := env.store.GetUserByEmail(context.Background(), testTenantID, testEmail)

		enrollment, err := env.svc.EnrollTOTP(context.Background(), testTenantID, user.ID)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if enrollment.Secret == "" {
			t.Error("secret should not be empty")
		}
		if enrollment.URL == "" {
			t.Error("URL should not be empty")
		}
	})

	t.Run("already enabled returns ErrMFAAlreadyEnabled", func(t *testing.T) {
		env := setup(t)
		registerUser(t, env)
		user, _ := env.store.GetUserByEmail(context.Background(), testTenantID, testEmail)
		user.MFAEnabled = true
		_ = env.store.UpdateUser(context.Background(), user)

		_, err := env.svc.EnrollTOTP(context.Background(), testTenantID, user.ID)
		if err != ErrMFAAlreadyEnabled {
			t.Fatalf("err = %v, want %v", err, ErrMFAAlreadyEnabled)
		}
	})

	t.Run("nonexistent user returns ErrUserNotFound", func(t *testing.T) {
		env := setup(t)

		_, err := env.svc.EnrollTOTP(context.Background(), testTenantID, "no-such-user")
		if err != ErrUserNotFound {
			t.Fatalf("err = %v, want %v", err, ErrUserNotFound)
		}
	})
}

func TestConfirmTOTP(t *testing.T) {
	t.Run("success enables MFA", func(t *testing.T) {
		env := setup(t)
		registerUser(t, env)
		user, _ := env.store.GetUserByEmail(context.Background(), testTenantID, testEmail)

		enrollment, err := env.svc.EnrollTOTP(context.Background(), testTenantID, user.ID)
		if err != nil {
			t.Fatalf("enroll failed: %v", err)
		}

		code := generateValidTOTPCode(t, enrollment.Secret)
		err = env.svc.ConfirmTOTP(context.Background(), testTenantID, user.ID, code)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		updated, _ := env.store.GetUserByID(context.Background(), testTenantID, user.ID)
		if !updated.MFAEnabled {
			t.Error("MFAEnabled should be true after confirmation")
		}
	})

	t.Run("invalid code returns ErrInvalidMFACode", func(t *testing.T) {
		env := setup(t)
		registerUser(t, env)
		user, _ := env.store.GetUserByEmail(context.Background(), testTenantID, testEmail)
		_, _ = env.svc.EnrollTOTP(context.Background(), testTenantID, user.ID)

		err := env.svc.ConfirmTOTP(context.Background(), testTenantID, user.ID, "000000")
		if err != ErrInvalidMFACode {
			t.Fatalf("err = %v, want %v", err, ErrInvalidMFACode)
		}
	})

	t.Run("already enabled returns ErrMFAAlreadyEnabled", func(t *testing.T) {
		env := setup(t)
		registerUser(t, env)
		user, _ := env.store.GetUserByEmail(context.Background(), testTenantID, testEmail)
		user.MFAEnabled = true
		user.MFASecret = "JBSWY3DPEHPK3PXP"
		_ = env.store.UpdateUser(context.Background(), user)

		err := env.svc.ConfirmTOTP(context.Background(), testTenantID, user.ID, "123456")
		if err != ErrMFAAlreadyEnabled {
			t.Fatalf("err = %v, want %v", err, ErrMFAAlreadyEnabled)
		}
	})

	t.Run("no secret returns ErrMFANotEnabled", func(t *testing.T) {
		env := setup(t)
		registerUser(t, env)
		user, _ := env.store.GetUserByEmail(context.Background(), testTenantID, testEmail)

		err := env.svc.ConfirmTOTP(context.Background(), testTenantID, user.ID, "123456")
		if err != ErrMFANotEnabled {
			t.Fatalf("err = %v, want %v", err, ErrMFANotEnabled)
		}
	})
}

func TestVerifyMFA(t *testing.T) {
	setupMFAUser := func(t *testing.T, env *testEnv) (challengeToken string, secret string) {
		t.Helper()
		registerUser(t, env)
		user, _ := env.store.GetUserByEmail(context.Background(), testTenantID, testEmail)

		enrollment, err := env.svc.EnrollTOTP(context.Background(), testTenantID, user.ID)
		if err != nil {
			t.Fatalf("enroll failed: %v", err)
		}

		code := generateValidTOTPCode(t, enrollment.Secret)
		if err := env.svc.ConfirmTOTP(context.Background(), testTenantID, user.ID, code); err != nil {
			t.Fatalf("confirm failed: %v", err)
		}

		result, err := env.svc.Login(context.Background(), testTenantID, testEmail, testPassword, "127.0.0.1", "test-agent")
		if err != nil {
			t.Fatalf("login failed: %v", err)
		}
		if !result.MFARequired {
			t.Fatal("expected MFA challenge")
		}

		return result.Token, enrollment.Secret
	}

	t.Run("success returns full session", func(t *testing.T) {
		env := setup(t)
		challengeToken, secret := setupMFAUser(t, env)

		code := generateValidTOTPCode(t, secret)
		result, err := env.svc.VerifyMFA(context.Background(), challengeToken, code, "127.0.0.1", "test-agent")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result.Token == "" {
			t.Error("token should not be empty")
		}
		if result.SessionID == "" {
			t.Error("session ID should not be empty")
		}
		if result.MFARequired {
			t.Error("MFARequired should be false after verification")
		}

		claims, err := env.svc.ValidateToken(result.Token)
		if err != nil {
			t.Fatalf("session token should be valid: %v", err)
		}
		if claims.MFAChallenge {
			t.Error("MFAChallenge should be false on session token")
		}
	})

	t.Run("invalid token fails", func(t *testing.T) {
		env := setup(t)

		_, err := env.svc.VerifyMFA(context.Background(), "garbage-token", "123456", "127.0.0.1", "test-agent")
		if err != ErrInvalidToken {
			t.Fatalf("err = %v, want %v", err, ErrInvalidToken)
		}
	})

	t.Run("non-challenge token fails", func(t *testing.T) {
		env := setup(t)
		registerUser(t, env)

		// Get a regular session token (not a challenge token)
		result := loginUser(t, env)

		_, err := env.svc.VerifyMFA(context.Background(), result.Token, "123456", "127.0.0.1", "test-agent")
		if err != ErrInvalidToken {
			t.Fatalf("err = %v, want %v", err, ErrInvalidToken)
		}
	})

	t.Run("wrong code fails", func(t *testing.T) {
		env := setup(t)
		challengeToken, _ := setupMFAUser(t, env)

		_, err := env.svc.VerifyMFA(context.Background(), challengeToken, "000000", "127.0.0.1", "test-agent")
		if err != ErrInvalidMFACode {
			t.Fatalf("err = %v, want %v", err, ErrInvalidMFACode)
		}
	})
}
