package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/keycrib/keycrib/internal/middleware"
	"github.com/keycrib/keycrib/pkg/adapter"
	"github.com/keycrib/keycrib/pkg/auth"
	"github.com/keycrib/keycrib/pkg/oauth"
	"github.com/keycrib/keycrib/pkg/ratelimit"
)

type Server struct {
	router  *chi.Mux
	auth    *auth.Service
	oauth   *oauth.Service
	store   adapter.StorageAdapter
	logger  *slog.Logger
	limiter *ratelimit.Manager
}

func New(authSvc *auth.Service, oauthSvc *oauth.Service, store adapter.StorageAdapter, limiter *ratelimit.Manager, logger *slog.Logger) *Server {
	s := &Server{
		router:  chi.NewRouter(),
		auth:    authSvc,
		oauth:   oauthSvc,
		store:   store,
		logger:  logger,
		limiter: limiter,
	}
	s.routes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.router.ServeHTTP(w, r)
}

func (s *Server) ListenAndServe(port int) error {
	addr := fmt.Sprintf(":%d", port)
	s.logger.Info("starting keycrib server", "addr", addr)
	return http.ListenAndServe(addr, s.router)
}

func (s *Server) routes() {
	s.router.Use(chimw.RequestID)
	s.router.Use(chimw.RealIP)
	s.router.Use(chimw.Recoverer)
	s.router.Use(jsonContentType)

	s.router.Get("/health", s.handleHealth)

	s.router.Route("/v1", func(r chi.Router) {
		r.Post("/auth/register", s.handleRegister)
		r.Post("/auth/login", s.handleLogin)
		r.Post("/auth/mfa/verify", s.handleMFAVerify)
		r.Post("/auth/verify/confirm", s.handleVerifyEmail)
		r.Post("/auth/password/reset", s.handlePasswordResetRequest)
		r.Post("/auth/password/confirm", s.handlePasswordResetConfirm)
		r.Get("/auth/oauth/{provider}", s.handleOAuthRedirect)
		r.Get("/auth/oauth/{provider}/callback", s.handleOAuthCallback)

		r.Group(func(r chi.Router) {
			r.Use(middleware.JWTAuth(s.auth))

			r.Post("/auth/logout", s.handleLogout)
			r.Get("/auth/me", s.handleMe)
			r.Post("/auth/mfa/enroll", s.handleMFAEnroll)
			r.Post("/auth/mfa/confirm", s.handleMFAConfirm)
			r.Post("/auth/verify/send", s.handleSendVerification)

			r.Route("/tenants", func(r chi.Router) {
				r.Get("/", s.handleListTenants)
				r.Post("/", s.handleCreateTenant)
				r.Get("/{tenantID}", s.handleGetTenant)
				r.Put("/{tenantID}", s.handleUpdateTenant)
				r.Delete("/{tenantID}", s.handleDeleteTenant)
			})

			r.Route("/users", func(r chi.Router) {
				r.Get("/", s.handleListUsers)
				r.Get("/{userID}", s.handleGetUser)
				r.Put("/{userID}", s.handleUpdateUser)
				r.Delete("/{userID}", s.handleDeleteUser)
			})

			r.Route("/roles", func(r chi.Router) {
				r.Get("/", s.handleListRoles)
				r.Post("/", s.handleCreateRole)
				r.Delete("/{roleID}", s.handleDeleteRole)
				r.Post("/{roleID}/assign/{userID}", s.handleAssignRole)
				r.Delete("/{roleID}/assign/{userID}", s.handleRemoveRole)
			})

			r.Get("/audit", s.handleListAudit)
		})
	})
}


func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID    string `json:"tenant_id"`
		Email       string `json:"email"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if !s.checkRegisterLimit(r, req.TenantID) {
		writeErr(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}

	user, err := s.auth.Register(r.Context(), req.TenantID, req.Email, req.Password, req.DisplayName)
	if err != nil {
		switch err {
		case auth.ErrUserExists:
			writeErr(w, http.StatusConflict, err.Error())
		default:
			s.logger.Error("register failed", "error", err)
			writeErr(w, http.StatusInternalServerError, "registration failed")
		}
		return
	}

	writeJSON(w, http.StatusCreated, user)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string `json:"tenant_id"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if !s.checkLoginLimit(r, req.TenantID) {
		writeErr(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}

	result, err := s.auth.Login(r.Context(), req.TenantID, req.Email, req.Password, r.RemoteAddr, r.UserAgent())
	if err != nil {
		switch err {
		case auth.ErrInvalidCredentials, auth.ErrUserNotFound:
			writeErr(w, http.StatusUnauthorized, "invalid email or password")
		case auth.ErrUserDisabled:
			writeErr(w, http.StatusForbidden, err.Error())
		default:
			s.logger.Error("login failed", "error", err)
			writeErr(w, http.StatusInternalServerError, "login failed")
		}
		return
	}

	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		writeErr(w, http.StatusUnauthorized, "missing claims")
		return
	}
	if err := s.auth.Logout(r.Context(), claims.ID); err != nil {
		s.logger.Error("logout failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "logout failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged out"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	user, err := s.store.GetUserByID(r.Context(), claims.TenantID, claims.Subject)
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	writeJSON(w, http.StatusOK, user)
}

func (s *Server) handleMFAEnroll(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	enrollment, err := s.auth.EnrollTOTP(r.Context(), claims.TenantID, claims.Subject)
	if err != nil {
		switch err {
		case auth.ErrMFAAlreadyEnabled:
			writeErr(w, http.StatusConflict, err.Error())
		default:
			s.logger.Error("mfa enroll failed", "error", err)
			writeErr(w, http.StatusInternalServerError, "failed to enroll mfa")
		}
		return
	}
	writeJSON(w, http.StatusOK, enrollment)
}

func (s *Server) handleMFAConfirm(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if err := s.auth.ConfirmTOTP(r.Context(), claims.TenantID, claims.Subject, req.Code); err != nil {
		switch err {
		case auth.ErrInvalidMFACode:
			writeErr(w, http.StatusUnauthorized, err.Error())
		case auth.ErrMFAAlreadyEnabled:
			writeErr(w, http.StatusConflict, err.Error())
		default:
			s.logger.Error("mfa confirm failed", "error", err)
			writeErr(w, http.StatusInternalServerError, "failed to confirm mfa")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "mfa enabled"})
}

func (s *Server) handleMFAVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
		Code  string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}

	result, err := s.auth.VerifyMFA(r.Context(), req.Token, req.Code, r.RemoteAddr, r.UserAgent())
	if err != nil {
		switch err {
		case auth.ErrInvalidToken:
			writeErr(w, http.StatusUnauthorized, "invalid or expired mfa challenge")
		case auth.ErrInvalidMFACode:
			writeErr(w, http.StatusUnauthorized, err.Error())
		default:
			s.logger.Error("mfa verify failed", "error", err)
			writeErr(w, http.StatusInternalServerError, "failed to verify mfa")
		}
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleListTenants(w http.ResponseWriter, r *http.Request) {
	tenants, err := s.store.ListTenants(r.Context(), 100, 0)
	if err != nil {
		s.logger.Error("list tenants failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "failed to list tenants")
		return
	}
	writeJSON(w, http.StatusOK, tenants)
}

func (s *Server) handleCreateTenant(w http.ResponseWriter, r *http.Request) {
	var tenant adapter.Tenant
	if err := json.NewDecoder(r.Body).Decode(&tenant); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.store.CreateTenant(r.Context(), &tenant); err != nil {
		s.logger.Error("create tenant failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "failed to create tenant")
		return
	}
	writeJSON(w, http.StatusCreated, tenant)
}

func (s *Server) handleGetTenant(w http.ResponseWriter, r *http.Request) {
	tenant, err := s.store.GetTenantByID(r.Context(), chi.URLParam(r, "tenantID"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "tenant not found")
		return
	}
	writeJSON(w, http.StatusOK, tenant)
}

func (s *Server) handleUpdateTenant(w http.ResponseWriter, r *http.Request) {
	var tenant adapter.Tenant
	if err := json.NewDecoder(r.Body).Decode(&tenant); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	tenant.ID = chi.URLParam(r, "tenantID")
	if err := s.store.UpdateTenant(r.Context(), &tenant); err != nil {
		s.logger.Error("update tenant failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "failed to update tenant")
		return
	}
	writeJSON(w, http.StatusOK, tenant)
}

func (s *Server) handleDeleteTenant(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteTenant(r.Context(), chi.URLParam(r, "tenantID")); err != nil {
		s.logger.Error("delete tenant failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "failed to delete tenant")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}


func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	users, err := s.store.ListUsers(r.Context(), adapter.UserQuery{TenantID: claims.TenantID, Limit: 100})
	if err != nil {
		s.logger.Error("list users failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "failed to list users")
		return
	}
	writeJSON(w, http.StatusOK, users)
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	user, err := s.store.GetUserByID(r.Context(), claims.TenantID, chi.URLParam(r, "userID"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	writeJSON(w, http.StatusOK, user)
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	var user adapter.User
	if err := json.NewDecoder(r.Body).Decode(&user); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	user.ID = chi.URLParam(r, "userID")
	user.TenantID = claims.TenantID
	if err := s.store.UpdateUser(r.Context(), &user); err != nil {
		s.logger.Error("update user failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "failed to update user")
		return
	}
	writeJSON(w, http.StatusOK, user)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if err := s.store.DeleteUser(r.Context(), claims.TenantID, chi.URLParam(r, "userID")); err != nil {
		s.logger.Error("delete user failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "failed to delete user")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}


func (s *Server) handleListRoles(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	roles, err := s.store.ListRoles(r.Context(), claims.TenantID)
	if err != nil {
		s.logger.Error("list roles failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "failed to list roles")
		return
	}
	writeJSON(w, http.StatusOK, roles)
}

func (s *Server) handleCreateRole(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	var role adapter.Role
	if err := json.NewDecoder(r.Body).Decode(&role); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	role.TenantID = claims.TenantID
	if err := s.store.CreateRole(r.Context(), &role); err != nil {
		s.logger.Error("create role failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "failed to create role")
		return
	}
	writeJSON(w, http.StatusCreated, role)
}

func (s *Server) handleDeleteRole(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if err := s.store.DeleteRole(r.Context(), claims.TenantID, chi.URLParam(r, "roleID")); err != nil {
		s.logger.Error("delete role failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "failed to delete role")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleAssignRole(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	err := s.store.AssignRoleToUser(r.Context(), claims.TenantID, chi.URLParam(r, "userID"), chi.URLParam(r, "roleID"))
	if err != nil {
		s.logger.Error("assign role failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "failed to assign role")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "assigned"})
}

func (s *Server) handleRemoveRole(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	err := s.store.RemoveRoleFromUser(r.Context(), claims.TenantID, chi.URLParam(r, "userID"), chi.URLParam(r, "roleID"))
	if err != nil {
		s.logger.Error("remove role failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "failed to remove role")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}


func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	entries, err := s.store.ListAuditEntries(r.Context(), claims.TenantID, 100, 0)
	if err != nil {
		s.logger.Error("list audit failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "failed to list audit entries")
		return
	}
	writeJSON(w, http.StatusOK, entries)
}


func (s *Server) handleSendVerification(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if err := s.auth.SendVerification(r.Context(), claims.TenantID, claims.Subject); err != nil {
		switch err {
		case auth.ErrAlreadyVerified:
			writeErr(w, http.StatusConflict, err.Error())
		default:
			s.logger.Error("send verification failed", "error", err)
			writeErr(w, http.StatusInternalServerError, "failed to send verification")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "verification email sent"})
}

func (s *Server) handleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.auth.VerifyEmail(r.Context(), req.Token); err != nil {
		switch err {
		case auth.ErrInvalidToken:
			writeErr(w, http.StatusUnauthorized, "invalid verification token")
		case auth.ErrTokenExpired:
			writeErr(w, http.StatusGone, "verification token expired")
		default:
			s.logger.Error("verify email failed", "error", err)
			writeErr(w, http.StatusInternalServerError, "failed to verify email")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "email verified"})
}

func (s *Server) handlePasswordResetRequest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string `json:"tenant_id"`
		Email    string `json:"email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if !s.checkPasswordResetLimit(r, req.TenantID) {
		writeErr(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}

	_ = s.auth.RequestPasswordReset(r.Context(), req.TenantID, req.Email)
	writeJSON(w, http.StatusOK, map[string]string{"status": "if the email exists, a reset link has been sent"})
}

func (s *Server) handlePasswordResetConfirm(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token       string `json:"token"`
		NewPassword string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.auth.ConfirmPasswordReset(r.Context(), req.Token, req.NewPassword); err != nil {
		switch err {
		case auth.ErrInvalidToken:
			writeErr(w, http.StatusUnauthorized, "invalid reset token")
		case auth.ErrTokenExpired:
			writeErr(w, http.StatusGone, "reset token expired")
		default:
			s.logger.Error("password reset failed", "error", err)
			writeErr(w, http.StatusInternalServerError, "failed to reset password")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "password reset successfully"})
}

func (s *Server) handleOAuthRedirect(w http.ResponseWriter, r *http.Request) {
	provider := chi.URLParam(r, "provider")
	tenantID := r.URL.Query().Get("tenant_id")
	if tenantID == "" {
		writeErr(w, http.StatusBadRequest, "tenant_id query parameter is required")
		return
	}

	state := tenantID
	url, err := s.oauth.GetAuthURL(provider, state)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	http.Redirect(w, r, url, http.StatusTemporaryRedirect)
}

func (s *Server) handleOAuthCallback(w http.ResponseWriter, r *http.Request) {
	provider := chi.URLParam(r, "provider")
	code := r.URL.Query().Get("code")
	tenantID := r.URL.Query().Get("state")

	if code == "" || tenantID == "" {
		writeErr(w, http.StatusBadRequest, "missing code or state")
		return
	}

	result, err := s.oauth.HandleCallback(r.Context(), provider, code, tenantID, r.RemoteAddr, r.UserAgent())
	if err != nil {
		s.logger.Error("oauth callback failed", "error", err, "provider", provider)
		writeErr(w, http.StatusInternalServerError, "oauth authentication failed")
		return
	}

	writeJSON(w, http.StatusOK, result)
}

func jsonContentType(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *Server) tenantRateLimits(tenantID string) adapter.TenantSettings {
	if tenant, err := s.store.GetTenantByID(context.TODO(), tenantID); err == nil {
		return tenant.Settings
	}
	return adapter.TenantSettings{}
}

func (s *Server) checkLoginLimit(r *http.Request, tenantID string) bool {
	settings := s.tenantRateLimits(tenantID)
	return s.limiter.AllowLogin(tenantID, r.RemoteAddr, settings.LoginRateLimit)
}

func (s *Server) checkRegisterLimit(r *http.Request, tenantID string) bool {
	settings := s.tenantRateLimits(tenantID)
	return s.limiter.AllowRegister(tenantID, r.RemoteAddr, settings.RegisterRateLimit)
}

func (s *Server) checkPasswordResetLimit(r *http.Request, tenantID string) bool {
	settings := s.tenantRateLimits(tenantID)
	return s.limiter.AllowPasswordReset(tenantID, r.RemoteAddr, settings.PasswordResetRateLimit)
}
