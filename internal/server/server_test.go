package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"log/slog"

	"github.com/pquerna/otp/totp"

	"github.com/keycrib/keycrib/pkg/adapter"
	"github.com/keycrib/keycrib/pkg/adapter/mock"
	"github.com/keycrib/keycrib/pkg/auth"
	"github.com/keycrib/keycrib/pkg/oauth"
	"github.com/keycrib/keycrib/pkg/ratelimit"
)

const (
	testJWTSecret = "test-secret-key-for-jwt-signing"
	testTenantID  = "tenant-1"
	testEmail     = "test@example.com"
	testPassword  = "securePassword123!"
)

type testEnv struct {
	srv   *Server
	store *mock.Adapter
	auth  *auth.Service
}

func setupTest(t *testing.T) *testEnv {
	t.Helper()

	store := mock.New()
	authSvc := auth.NewService(store, testJWTSecret, time.Hour)
	oauthSvc := oauth.NewService(store, authSvc)
	limiter := ratelimit.NewManager(time.Minute)
	logger := slog.Default()
	srv := New(authSvc, oauthSvc, store, limiter, logger)

	tenant := &adapter.Tenant{
		ID:   testTenantID,
		Name: "Test Tenant",
		Slug: "test-tenant",
	}
	if err := store.CreateTenant(context.TODO(), tenant); err != nil {
		t.Fatal(err)
	}

	return &testEnv{srv: srv, store: store, auth: authSvc}
}

func (e *testEnv) registerUser(t *testing.T) *adapter.User {
	t.Helper()
	user, err := e.auth.Register(context.TODO(), testTenantID, testEmail, testPassword, "Test User")
	if err != nil {
		t.Fatal(err)
	}
	return user
}

func (e *testEnv) loginToken(t *testing.T) string {
	t.Helper()
	body := jsonBody(t, map[string]string{
		"tenant_id": testTenantID,
		"email":     testEmail,
		"password":  testPassword,
	})
	rr := e.do(t, http.MethodPost, "/v1/auth/login", body, "")
	assertStatus(t, rr, http.StatusOK)

	var result auth.LoginResult
	decodeBody(t, rr, &result)
	if result.Token == "" {
		t.Fatal("expected token in login response")
	}
	return result.Token
}

func (e *testEnv) do(t *testing.T, method, path string, body *bytes.Buffer, token string) *httptest.ResponseRecorder {
	t.Helper()
	if body == nil {
		body = &bytes.Buffer{}
	}
	req := httptest.NewRequest(method, path, body)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	e.srv.ServeHTTP(rr, req)
	return rr
}

func jsonBody(t *testing.T, v any) *bytes.Buffer {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.NewBuffer(b)
}

func assertStatus(t *testing.T, rr *httptest.ResponseRecorder, want int) {
	t.Helper()
	if rr.Code != want {
		t.Errorf("status = %d, want %d; body: %s", rr.Code, want, rr.Body.String())
	}
}

func decodeBody(t *testing.T, rr *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.NewDecoder(rr.Body).Decode(v); err != nil {
		t.Fatalf("decode response: %v", err)
	}
}

func TestHealth(t *testing.T) {
	env := setupTest(t)
	rr := env.do(t, http.MethodGet, "/health", nil, "")
	assertStatus(t, rr, http.StatusOK)

	var resp map[string]string
	decodeBody(t, rr, &resp)
	if resp["status"] != "ok" {
		t.Errorf("status = %q, want %q", resp["status"], "ok")
	}
}

func TestRegister(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		env := setupTest(t)
		body := jsonBody(t, map[string]string{
			"tenant_id":    testTenantID,
			"email":        testEmail,
			"password":     testPassword,
			"display_name": "Test User",
		})
		rr := env.do(t, http.MethodPost, "/v1/auth/register", body, "")
		assertStatus(t, rr, http.StatusCreated)

		var user adapter.User
		decodeBody(t, rr, &user)
		if user.Email != testEmail {
			t.Errorf("email = %q, want %q", user.Email, testEmail)
		}
	})

	t.Run("duplicate email", func(t *testing.T) {
		env := setupTest(t)
		env.registerUser(t)

		body := jsonBody(t, map[string]string{
			"tenant_id":    testTenantID,
			"email":        testEmail,
			"password":     testPassword,
			"display_name": "Test User",
		})
		rr := env.do(t, http.MethodPost, "/v1/auth/register", body, "")
		assertStatus(t, rr, http.StatusConflict)
	})

	t.Run("invalid body", func(t *testing.T) {
		env := setupTest(t)
		rr := env.do(t, http.MethodPost, "/v1/auth/register", bytes.NewBufferString("{bad"), "")
		assertStatus(t, rr, http.StatusBadRequest)
	})
}

func TestLogin(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		env := setupTest(t)
		env.registerUser(t)

		body := jsonBody(t, map[string]string{
			"tenant_id": testTenantID,
			"email":     testEmail,
			"password":  testPassword,
		})
		rr := env.do(t, http.MethodPost, "/v1/auth/login", body, "")
		assertStatus(t, rr, http.StatusOK)

		var result auth.LoginResult
		decodeBody(t, rr, &result)
		if result.Token == "" {
			t.Error("expected non-empty token")
		}
	})

	t.Run("wrong password", func(t *testing.T) {
		env := setupTest(t)
		env.registerUser(t)

		body := jsonBody(t, map[string]string{
			"tenant_id": testTenantID,
			"email":     testEmail,
			"password":  "wrong-password",
		})
		rr := env.do(t, http.MethodPost, "/v1/auth/login", body, "")
		assertStatus(t, rr, http.StatusUnauthorized)
	})

	t.Run("disabled user", func(t *testing.T) {
		env := setupTest(t)
		user := env.registerUser(t)
		user.Disabled = true
		if err := env.store.UpdateUser(context.TODO(), user); err != nil {
			t.Fatal(err)
		}

		body := jsonBody(t, map[string]string{
			"tenant_id": testTenantID,
			"email":     testEmail,
			"password":  testPassword,
		})
		rr := env.do(t, http.MethodPost, "/v1/auth/login", body, "")
		assertStatus(t, rr, http.StatusForbidden)
	})

	t.Run("invalid body", func(t *testing.T) {
		env := setupTest(t)
		rr := env.do(t, http.MethodPost, "/v1/auth/login", bytes.NewBufferString("{bad"), "")
		assertStatus(t, rr, http.StatusBadRequest)
	})
}

func TestLogout(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		env := setupTest(t)
		env.registerUser(t)
		token := env.loginToken(t)

		rr := env.do(t, http.MethodPost, "/v1/auth/logout", nil, token)
		assertStatus(t, rr, http.StatusOK)
	})

	t.Run("no token", func(t *testing.T) {
		env := setupTest(t)
		rr := env.do(t, http.MethodPost, "/v1/auth/logout", nil, "")
		assertStatus(t, rr, http.StatusUnauthorized)
	})
}

func TestMe(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		env := setupTest(t)
		env.registerUser(t)
		token := env.loginToken(t)

		rr := env.do(t, http.MethodGet, "/v1/auth/me", nil, token)
		assertStatus(t, rr, http.StatusOK)

		var user adapter.User
		decodeBody(t, rr, &user)
		if user.Email != testEmail {
			t.Errorf("email = %q, want %q", user.Email, testEmail)
		}
	})

	t.Run("no token", func(t *testing.T) {
		env := setupTest(t)
		rr := env.do(t, http.MethodGet, "/v1/auth/me", nil, "")
		assertStatus(t, rr, http.StatusUnauthorized)
	})
}

func TestMFAEnroll(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		env := setupTest(t)
		env.registerUser(t)
		token := env.loginToken(t)

		rr := env.do(t, http.MethodPost, "/v1/auth/mfa/enroll", nil, token)
		assertStatus(t, rr, http.StatusOK)

		var enrollment map[string]string
		decodeBody(t, rr, &enrollment)
		if enrollment["secret"] == "" {
			t.Error("expected secret in enrollment response")
		}
		if enrollment["url"] == "" {
			t.Error("expected url in enrollment response")
		}
	})

	t.Run("already enabled", func(t *testing.T) {
		env := setupTest(t)
		user := env.registerUser(t)
		token := env.loginToken(t)

		user.MFAEnabled = true
		if err := env.store.UpdateUser(context.TODO(), user); err != nil {
			t.Fatal(err)
		}

		rr := env.do(t, http.MethodPost, "/v1/auth/mfa/enroll", nil, token)
		assertStatus(t, rr, http.StatusConflict)
	})
}

func TestMFAConfirm(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		env := setupTest(t)
		user := env.registerUser(t)
		token := env.loginToken(t)

		env.do(t, http.MethodPost, "/v1/auth/mfa/enroll", nil, token)

		refreshedUser, _ := env.store.GetUserByID(context.TODO(), testTenantID, user.ID)
		code, err := totp.GenerateCode(refreshedUser.MFASecret, time.Now())
		if err != nil {
			t.Fatal(err)
		}

		body := jsonBody(t, map[string]string{"code": code})
		rr := env.do(t, http.MethodPost, "/v1/auth/mfa/confirm", body, token)
		assertStatus(t, rr, http.StatusOK)
	})

	t.Run("invalid code", func(t *testing.T) {
		env := setupTest(t)
		env.registerUser(t)
		token := env.loginToken(t)

		env.do(t, http.MethodPost, "/v1/auth/mfa/enroll", nil, token)

		body := jsonBody(t, map[string]string{"code": "000000"})
		rr := env.do(t, http.MethodPost, "/v1/auth/mfa/confirm", body, token)
		assertStatus(t, rr, http.StatusUnauthorized)
	})
}

func TestMFAVerify(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		env := setupTest(t)
		user := env.registerUser(t)
		token := env.loginToken(t)

		env.do(t, http.MethodPost, "/v1/auth/mfa/enroll", nil, token)

		refreshedUser, _ := env.store.GetUserByID(context.TODO(), testTenantID, user.ID)
		confirmCode, _ := totp.GenerateCode(refreshedUser.MFASecret, time.Now())
		env.do(t, http.MethodPost, "/v1/auth/mfa/confirm", jsonBody(t, map[string]string{"code": confirmCode}), token)

		loginBody := jsonBody(t, map[string]string{
			"tenant_id": testTenantID,
			"email":     testEmail,
			"password":  testPassword,
		})
		loginRR := env.do(t, http.MethodPost, "/v1/auth/login", loginBody, "")
		assertStatus(t, loginRR, http.StatusOK)

		var loginResult auth.LoginResult
		decodeBody(t, loginRR, &loginResult)
		if !loginResult.MFARequired {
			t.Fatal("expected mfa_required=true")
		}

		verifyCode, _ := totp.GenerateCode(refreshedUser.MFASecret, time.Now())
		verifyBody := jsonBody(t, map[string]string{
			"token": loginResult.Token,
			"code":  verifyCode,
		})
		rr := env.do(t, http.MethodPost, "/v1/auth/mfa/verify", verifyBody, "")
		assertStatus(t, rr, http.StatusOK)

		var result auth.LoginResult
		decodeBody(t, rr, &result)
		if result.Token == "" {
			t.Error("expected session token after MFA verify")
		}
	})

	t.Run("invalid challenge token", func(t *testing.T) {
		env := setupTest(t)
		body := jsonBody(t, map[string]string{
			"token": "invalid-token",
			"code":  "123456",
		})
		rr := env.do(t, http.MethodPost, "/v1/auth/mfa/verify", body, "")
		assertStatus(t, rr, http.StatusUnauthorized)
	})

	t.Run("wrong code", func(t *testing.T) {
		env := setupTest(t)
		user := env.registerUser(t)
		token := env.loginToken(t)

		env.do(t, http.MethodPost, "/v1/auth/mfa/enroll", nil, token)
		refreshedUser, _ := env.store.GetUserByID(context.TODO(), testTenantID, user.ID)
		confirmCode, _ := totp.GenerateCode(refreshedUser.MFASecret, time.Now())
		env.do(t, http.MethodPost, "/v1/auth/mfa/confirm", jsonBody(t, map[string]string{"code": confirmCode}), token)

		loginBody := jsonBody(t, map[string]string{
			"tenant_id": testTenantID,
			"email":     testEmail,
			"password":  testPassword,
		})
		loginRR := env.do(t, http.MethodPost, "/v1/auth/login", loginBody, "")
		var loginResult auth.LoginResult
		decodeBody(t, loginRR, &loginResult)

		body := jsonBody(t, map[string]string{
			"token": loginResult.Token,
			"code":  "000000",
		})
		rr := env.do(t, http.MethodPost, "/v1/auth/mfa/verify", body, "")
		assertStatus(t, rr, http.StatusUnauthorized)
	})
}

func TestTenants(t *testing.T) {
	t.Run("list", func(t *testing.T) {
		env := setupTest(t)
		env.registerUser(t)
		token := env.loginToken(t)

		rr := env.do(t, http.MethodGet, "/v1/tenants", nil, token)
		assertStatus(t, rr, http.StatusOK)

		var tenants []*adapter.Tenant
		decodeBody(t, rr, &tenants)
		if len(tenants) == 0 {
			t.Error("expected at least one tenant")
		}
	})

	t.Run("create", func(t *testing.T) {
		env := setupTest(t)
		env.registerUser(t)
		token := env.loginToken(t)

		body := jsonBody(t, adapter.Tenant{
			ID:   "tenant-2",
			Name: "New Tenant",
			Slug: "new-tenant",
		})
		rr := env.do(t, http.MethodPost, "/v1/tenants", body, token)
		assertStatus(t, rr, http.StatusCreated)
	})

	t.Run("get", func(t *testing.T) {
		env := setupTest(t)
		env.registerUser(t)
		token := env.loginToken(t)

		rr := env.do(t, http.MethodGet, "/v1/tenants/"+testTenantID, nil, token)
		assertStatus(t, rr, http.StatusOK)

		var tenant adapter.Tenant
		decodeBody(t, rr, &tenant)
		if tenant.ID != testTenantID {
			t.Errorf("id = %q, want %q", tenant.ID, testTenantID)
		}
	})

	t.Run("get not found", func(t *testing.T) {
		env := setupTest(t)
		env.registerUser(t)
		token := env.loginToken(t)

		rr := env.do(t, http.MethodGet, "/v1/tenants/nonexistent", nil, token)
		assertStatus(t, rr, http.StatusNotFound)
	})

	t.Run("update", func(t *testing.T) {
		env := setupTest(t)
		env.registerUser(t)
		token := env.loginToken(t)

		body := jsonBody(t, adapter.Tenant{Name: "Updated Tenant", Slug: "updated-tenant"})
		rr := env.do(t, http.MethodPut, "/v1/tenants/"+testTenantID, body, token)
		assertStatus(t, rr, http.StatusOK)

		var tenant adapter.Tenant
		decodeBody(t, rr, &tenant)
		if tenant.Name != "Updated Tenant" {
			t.Errorf("name = %q, want %q", tenant.Name, "Updated Tenant")
		}
	})

	t.Run("delete", func(t *testing.T) {
		env := setupTest(t)
		env.registerUser(t)
		token := env.loginToken(t)

		rr := env.do(t, http.MethodDelete, "/v1/tenants/"+testTenantID, nil, token)
		assertStatus(t, rr, http.StatusOK)
	})
}

func TestUsers(t *testing.T) {
	t.Run("list", func(t *testing.T) {
		env := setupTest(t)
		env.registerUser(t)
		token := env.loginToken(t)

		rr := env.do(t, http.MethodGet, "/v1/users", nil, token)
		assertStatus(t, rr, http.StatusOK)

		var users []*adapter.User
		decodeBody(t, rr, &users)
		if len(users) == 0 {
			t.Error("expected at least one user")
		}
	})

	t.Run("get", func(t *testing.T) {
		env := setupTest(t)
		user := env.registerUser(t)
		token := env.loginToken(t)

		rr := env.do(t, http.MethodGet, "/v1/users/"+user.ID, nil, token)
		assertStatus(t, rr, http.StatusOK)

		var got adapter.User
		decodeBody(t, rr, &got)
		if got.Email != testEmail {
			t.Errorf("email = %q, want %q", got.Email, testEmail)
		}
	})

	t.Run("get not found", func(t *testing.T) {
		env := setupTest(t)
		env.registerUser(t)
		token := env.loginToken(t)

		rr := env.do(t, http.MethodGet, "/v1/users/nonexistent", nil, token)
		assertStatus(t, rr, http.StatusNotFound)
	})

	t.Run("update", func(t *testing.T) {
		env := setupTest(t)
		user := env.registerUser(t)
		token := env.loginToken(t)

		body := jsonBody(t, adapter.User{DisplayName: "Updated Name"})
		rr := env.do(t, http.MethodPut, "/v1/users/"+user.ID, body, token)
		assertStatus(t, rr, http.StatusOK)

		var got adapter.User
		decodeBody(t, rr, &got)
		if got.DisplayName != "Updated Name" {
			t.Errorf("display_name = %q, want %q", got.DisplayName, "Updated Name")
		}
	})

	t.Run("delete", func(t *testing.T) {
		env := setupTest(t)
		user := env.registerUser(t)
		token := env.loginToken(t)

		rr := env.do(t, http.MethodDelete, "/v1/users/"+user.ID, nil, token)
		assertStatus(t, rr, http.StatusOK)
	})
}

func TestRoles(t *testing.T) {
	t.Run("create and list", func(t *testing.T) {
		env := setupTest(t)
		env.registerUser(t)
		token := env.loginToken(t)

		body := jsonBody(t, adapter.Role{
			ID:   "role-1",
			Name: "admin",
		})
		rr := env.do(t, http.MethodPost, "/v1/roles", body, token)
		assertStatus(t, rr, http.StatusCreated)

		rr = env.do(t, http.MethodGet, "/v1/roles", nil, token)
		assertStatus(t, rr, http.StatusOK)

		var roles []*adapter.Role
		decodeBody(t, rr, &roles)
		if len(roles) != 1 {
			t.Errorf("roles count = %d, want 1", len(roles))
		}
	})

	t.Run("delete", func(t *testing.T) {
		env := setupTest(t)
		env.registerUser(t)
		token := env.loginToken(t)

		body := jsonBody(t, adapter.Role{ID: "role-del", Name: "delete-me"})
		env.do(t, http.MethodPost, "/v1/roles", body, token)

		rr := env.do(t, http.MethodDelete, "/v1/roles/role-del", nil, token)
		assertStatus(t, rr, http.StatusOK)
	})

	t.Run("assign and remove", func(t *testing.T) {
		env := setupTest(t)
		user := env.registerUser(t)
		token := env.loginToken(t)

		body := jsonBody(t, adapter.Role{ID: "role-assign", Name: "assignable"})
		env.do(t, http.MethodPost, "/v1/roles", body, token)

		rr := env.do(t, http.MethodPost, "/v1/roles/role-assign/assign/"+user.ID, nil, token)
		assertStatus(t, rr, http.StatusOK)

		rr = env.do(t, http.MethodDelete, "/v1/roles/role-assign/assign/"+user.ID, nil, token)
		assertStatus(t, rr, http.StatusOK)
	})
}

func TestAudit(t *testing.T) {
	env := setupTest(t)
	env.registerUser(t)
	token := env.loginToken(t)

	rr := env.do(t, http.MethodGet, "/v1/audit", nil, token)
	assertStatus(t, rr, http.StatusOK)

	var entries []*adapter.AuditEntry
	decodeBody(t, rr, &entries)
	// Registration and login create audit entries
	if len(entries) == 0 {
		t.Error("expected audit entries from registration and login")
	}
}

func TestLoginUserNotFound(t *testing.T) {
	env := setupTest(t)

	body := jsonBody(t, map[string]string{
		"tenant_id": testTenantID,
		"email":     "nonexistent@example.com",
		"password":  testPassword,
	})
	rr := env.do(t, http.MethodPost, "/v1/auth/login", body, "")
	assertStatus(t, rr, http.StatusUnauthorized)
}

func TestMFAConfirmInvalidBody(t *testing.T) {
	env := setupTest(t)
	env.registerUser(t)
	token := env.loginToken(t)

	rr := env.do(t, http.MethodPost, "/v1/auth/mfa/confirm", bytes.NewBufferString("{bad"), token)
	assertStatus(t, rr, http.StatusBadRequest)
}

func TestMFAConfirmNotEnrolled(t *testing.T) {
	env := setupTest(t)
	env.registerUser(t)
	token := env.loginToken(t)

	body := jsonBody(t, map[string]string{"code": "123456"})
	rr := env.do(t, http.MethodPost, "/v1/auth/mfa/confirm", body, token)
	assertStatus(t, rr, http.StatusInternalServerError)
}

func TestMFAVerifyInvalidBody(t *testing.T) {
	env := setupTest(t)

	rr := env.do(t, http.MethodPost, "/v1/auth/mfa/verify", bytes.NewBufferString("{bad"), "")
	assertStatus(t, rr, http.StatusBadRequest)
}

func TestCreateTenantInvalidBody(t *testing.T) {
	env := setupTest(t)
	env.registerUser(t)
	token := env.loginToken(t)

	rr := env.do(t, http.MethodPost, "/v1/tenants", bytes.NewBufferString("{bad"), token)
	assertStatus(t, rr, http.StatusBadRequest)
}

func TestUpdateUserInvalidBody(t *testing.T) {
	env := setupTest(t)
	user := env.registerUser(t)
	token := env.loginToken(t)

	rr := env.do(t, http.MethodPut, "/v1/users/"+user.ID, bytes.NewBufferString("{bad"), token)
	assertStatus(t, rr, http.StatusBadRequest)
}

func TestCreateRoleInvalidBody(t *testing.T) {
	env := setupTest(t)
	env.registerUser(t)
	token := env.loginToken(t)

	rr := env.do(t, http.MethodPost, "/v1/roles", bytes.NewBufferString("{bad"), token)
	assertStatus(t, rr, http.StatusBadRequest)
}

func TestSendVerification(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		env := setupTest(t)
		env.registerUser(t)
		token := env.loginToken(t)

		rr := env.do(t, http.MethodPost, "/v1/auth/verify/send", nil, token)
		assertStatus(t, rr, http.StatusOK)
	})

	t.Run("already verified", func(t *testing.T) {
		env := setupTest(t)
		user := env.registerUser(t)
		token := env.loginToken(t)

		user.Verified = true
		if err := env.store.UpdateUser(context.TODO(), user); err != nil {
			t.Fatal(err)
		}

		rr := env.do(t, http.MethodPost, "/v1/auth/verify/send", nil, token)
		assertStatus(t, rr, http.StatusConflict)
	})

	t.Run("requires auth", func(t *testing.T) {
		env := setupTest(t)
		rr := env.do(t, http.MethodPost, "/v1/auth/verify/send", nil, "")
		assertStatus(t, rr, http.StatusUnauthorized)
	})
}

func TestVerifyEmailConfirm(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		env := setupTest(t)
		user := env.registerUser(t)
		token := env.loginToken(t)

		env.do(t, http.MethodPost, "/v1/auth/verify/send", nil, token)

		tokens := env.store.VerificationTokens()
		var verifyToken string
		for _, vt := range tokens {
			if vt.UserID == user.ID && vt.Kind == "email_verification" {
				verifyToken = vt.Token
			}
		}
		if verifyToken == "" {
			t.Fatal("expected verification token to be created")
		}

		body := jsonBody(t, map[string]string{"token": verifyToken})
		rr := env.do(t, http.MethodPost, "/v1/auth/verify/confirm", body, "")
		assertStatus(t, rr, http.StatusOK)

		updated, _ := env.store.GetUserByID(context.TODO(), testTenantID, user.ID)
		if !updated.Verified {
			t.Error("expected user to be verified")
		}
	})

	t.Run("invalid token", func(t *testing.T) {
		env := setupTest(t)
		body := jsonBody(t, map[string]string{"token": "bogus-token"})
		rr := env.do(t, http.MethodPost, "/v1/auth/verify/confirm", body, "")
		assertStatus(t, rr, http.StatusUnauthorized)
	})

	t.Run("invalid body", func(t *testing.T) {
		env := setupTest(t)
		rr := env.do(t, http.MethodPost, "/v1/auth/verify/confirm", bytes.NewBufferString("{bad"), "")
		assertStatus(t, rr, http.StatusBadRequest)
	})
}

func TestPasswordResetRequest(t *testing.T) {
	t.Run("always returns 200", func(t *testing.T) {
		env := setupTest(t)
		env.registerUser(t)

		body := jsonBody(t, map[string]string{
			"tenant_id": testTenantID,
			"email":     testEmail,
		})
		rr := env.do(t, http.MethodPost, "/v1/auth/password/reset", body, "")
		assertStatus(t, rr, http.StatusOK)
	})

	t.Run("nonexistent email returns 200", func(t *testing.T) {
		env := setupTest(t)
		body := jsonBody(t, map[string]string{
			"tenant_id": testTenantID,
			"email":     "nobody@example.com",
		})
		rr := env.do(t, http.MethodPost, "/v1/auth/password/reset", body, "")
		assertStatus(t, rr, http.StatusOK)
	})

	t.Run("invalid body", func(t *testing.T) {
		env := setupTest(t)
		rr := env.do(t, http.MethodPost, "/v1/auth/password/reset", bytes.NewBufferString("{bad"), "")
		assertStatus(t, rr, http.StatusBadRequest)
	})
}

func TestPasswordResetConfirm(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		env := setupTest(t)
		user := env.registerUser(t)

		body := jsonBody(t, map[string]string{
			"tenant_id": testTenantID,
			"email":     testEmail,
		})
		env.do(t, http.MethodPost, "/v1/auth/password/reset", body, "")

		tokens := env.store.VerificationTokens()
		var resetToken string
		for _, vt := range tokens {
			if vt.UserID == user.ID && vt.Kind == "password_reset" {
				resetToken = vt.Token
			}
		}
		if resetToken == "" {
			t.Fatal("expected password reset token to be created")
		}

		newPassword := "newSecurePassword456!"
		confirmBody := jsonBody(t, map[string]string{
			"token":        resetToken,
			"new_password": newPassword,
		})
		rr := env.do(t, http.MethodPost, "/v1/auth/password/confirm", confirmBody, "")
		assertStatus(t, rr, http.StatusOK)

		loginBody := jsonBody(t, map[string]string{
			"tenant_id": testTenantID,
			"email":     testEmail,
			"password":  newPassword,
		})
		loginRR := env.do(t, http.MethodPost, "/v1/auth/login", loginBody, "")
		assertStatus(t, loginRR, http.StatusOK)
	})

	t.Run("invalid token", func(t *testing.T) {
		env := setupTest(t)
		body := jsonBody(t, map[string]string{
			"token":        "bogus-token",
			"new_password": "whatever123!",
		})
		rr := env.do(t, http.MethodPost, "/v1/auth/password/confirm", body, "")
		assertStatus(t, rr, http.StatusUnauthorized)
	})

	t.Run("invalid body", func(t *testing.T) {
		env := setupTest(t)
		rr := env.do(t, http.MethodPost, "/v1/auth/password/confirm", bytes.NewBufferString("{bad"), "")
		assertStatus(t, rr, http.StatusBadRequest)
	})
}

func TestOAuthRedirect(t *testing.T) {
	t.Run("missing tenant_id", func(t *testing.T) {
		env := setupTest(t)
		rr := env.do(t, http.MethodGet, "/v1/auth/oauth/google", nil, "")
		assertStatus(t, rr, http.StatusBadRequest)
	})

	t.Run("unknown provider", func(t *testing.T) {
		env := setupTest(t)
		rr := env.do(t, http.MethodGet, "/v1/auth/oauth/fakeprovider?tenant_id="+testTenantID, nil, "")
		assertStatus(t, rr, http.StatusBadRequest)
	})
}

func TestOAuthCallback(t *testing.T) {
	t.Run("missing code and state", func(t *testing.T) {
		env := setupTest(t)
		rr := env.do(t, http.MethodGet, "/v1/auth/oauth/google/callback", nil, "")
		assertStatus(t, rr, http.StatusBadRequest)
	})

	t.Run("missing code", func(t *testing.T) {
		env := setupTest(t)
		rr := env.do(t, http.MethodGet, "/v1/auth/oauth/google/callback?state="+testTenantID, nil, "")
		assertStatus(t, rr, http.StatusBadRequest)
	})

	t.Run("missing state", func(t *testing.T) {
		env := setupTest(t)
		rr := env.do(t, http.MethodGet, "/v1/auth/oauth/google/callback?code=abc123", nil, "")
		assertStatus(t, rr, http.StatusBadRequest)
	})
}

func TestLoginRateLimiting(t *testing.T) {
	env := setupTest(t)

	tenant := &adapter.Tenant{
		ID:   testTenantID,
		Name: "Test Tenant",
		Slug: "test-tenant",
		Settings: adapter.TenantSettings{
			LoginRateLimit: 3,
		},
	}
	if err := env.store.UpdateTenant(context.TODO(), tenant); err != nil {
		t.Fatal(err)
	}

	loginBody := func() *bytes.Buffer {
		return jsonBody(t, map[string]string{
			"tenant_id": testTenantID,
			"email":     "anyone@example.com",
			"password":  "wrong",
		})
	}

	for i := range 3 {
		rr := env.do(t, http.MethodPost, "/v1/auth/login", loginBody(), "")
		if rr.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d should not be rate limited", i+1)
		}
	}

	rr := env.do(t, http.MethodPost, "/v1/auth/login", loginBody(), "")
	assertStatus(t, rr, http.StatusTooManyRequests)
}

func TestRegisterRateLimiting(t *testing.T) {
	env := setupTest(t)

	tenant := &adapter.Tenant{
		ID:   testTenantID,
		Name: "Test Tenant",
		Slug: "test-tenant",
		Settings: adapter.TenantSettings{
			RegisterRateLimit: 2,
		},
	}
	if err := env.store.UpdateTenant(context.TODO(), tenant); err != nil {
		t.Fatal(err)
	}

	for i := range 2 {
		body := jsonBody(t, map[string]string{
			"tenant_id":    testTenantID,
			"email":        fmt.Sprintf("user%d@example.com", i),
			"password":     testPassword,
			"display_name": "Test",
		})
		rr := env.do(t, http.MethodPost, "/v1/auth/register", body, "")
		if rr.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d should not be rate limited", i+1)
		}
	}

	body := jsonBody(t, map[string]string{
		"tenant_id":    testTenantID,
		"email":        "extra@example.com",
		"password":     testPassword,
		"display_name": "Test",
	})
	rr := env.do(t, http.MethodPost, "/v1/auth/register", body, "")
	assertStatus(t, rr, http.StatusTooManyRequests)
}

func TestAuthenticatedEndpointsRequireToken(t *testing.T) {
	env := setupTest(t)

	endpoints := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/v1/auth/logout"},
		{http.MethodGet, "/v1/auth/me"},
		{http.MethodPost, "/v1/auth/mfa/enroll"},
		{http.MethodPost, "/v1/auth/mfa/confirm"},
		{http.MethodPost, "/v1/auth/verify/send"},
		{http.MethodGet, "/v1/tenants"},
		{http.MethodPost, "/v1/tenants"},
		{http.MethodGet, "/v1/tenants/any"},
		{http.MethodPut, "/v1/tenants/any"},
		{http.MethodDelete, "/v1/tenants/any"},
		{http.MethodGet, "/v1/users"},
		{http.MethodGet, "/v1/users/any"},
		{http.MethodPut, "/v1/users/any"},
		{http.MethodDelete, "/v1/users/any"},
		{http.MethodGet, "/v1/roles"},
		{http.MethodPost, "/v1/roles"},
		{http.MethodDelete, "/v1/roles/any"},
		{http.MethodPost, "/v1/roles/any/assign/any"},
		{http.MethodDelete, "/v1/roles/any/assign/any"},
		{http.MethodGet, "/v1/audit"},
	}

	for _, ep := range endpoints {
		t.Run(ep.method+" "+ep.path, func(t *testing.T) {
			rr := env.do(t, ep.method, ep.path, nil, "")
			assertStatus(t, rr, http.StatusUnauthorized)
		})
	}
}
