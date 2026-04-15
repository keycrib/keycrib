package auth

import (
	"context"
	"errors"
	"time"

	"github.com/alexedwards/argon2id"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/brandondkong/keymode/pkg/adapter"
	"github.com/brandondkong/keymode/pkg/mfa"
)

var (
	ErrInvalidCredentials = errors.New("invalid email or password")
	ErrUserExists         = errors.New("user already exists")
	ErrUserNotFound       = errors.New("user not found")
	ErrUserDisabled       = errors.New("user account is disabled")
	ErrInvalidToken       = errors.New("invalid or expired token")
	ErrMFAAlreadyEnabled  = errors.New("mfa is already enabled")
	ErrMFANotEnabled      = errors.New("mfa is not enabled")
	ErrInvalidMFACode     = errors.New("invalid mfa code")
)

type TokenClaims struct {
	jwt.RegisteredClaims
	TenantID     string   `json:"tenant_id"`
	Roles        []string `json:"roles,omitempty"`
	MFAChallenge bool     `json:"mfa_challenge,omitempty"`
}

type LoginResult struct {
	Token       string       `json:"token,omitempty"`
	User        *adapter.User `json:"user"`
	MFARequired bool         `json:"mfa_required,omitempty"`
	SessionID   string       `json:"session_id,omitempty"`
}

type Service struct {
	store       adapter.StorageAdapter
	jwtSecret   []byte
	tokenExpiry time.Duration
}

func NewService(store adapter.StorageAdapter, jwtSecret string, tokenExpiry time.Duration) *Service {
	return &Service{
		store:       store,
		jwtSecret:   []byte(jwtSecret),
		tokenExpiry: tokenExpiry,
	}
}

func (s *Service) Register(ctx context.Context, tenantID, email, password, displayName string) (*adapter.User, error) {
	existing, _ := s.store.GetUserByEmail(ctx, tenantID, email)
	if existing != nil {
		return nil, ErrUserExists
	}

	hash, err := argon2id.CreateHash(password, argon2id.DefaultParams)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	user := &adapter.User{
		ID:           uuid.NewString(),
		TenantID:     tenantID,
		Email:        email,
		PasswordHash: hash,
		DisplayName:  displayName,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	if err := s.store.CreateUser(ctx, user); err != nil {
		return nil, err
	}

	_ = s.store.LogAudit(ctx, &adapter.AuditEntry{
		ID:       uuid.NewString(),
		TenantID: tenantID,
		UserID:   user.ID,
		Action:   "user.registered",
		Resource: "user",
		CreatedAt: now,
	})

	return user, nil
}

func (s *Service) Login(ctx context.Context, tenantID, email, password, ipAddress, userAgent string) (*LoginResult, error) {
	user, err := s.store.GetUserByEmail(ctx, tenantID, email)
	if err != nil || user == nil {
		return nil, ErrInvalidCredentials
	}

	if user.Disabled {
		return nil, ErrUserDisabled
	}

	match, err := argon2id.ComparePasswordAndHash(password, user.PasswordHash)
	if err != nil || !match {
		return nil, ErrInvalidCredentials
	}

	if user.MFAEnabled {
		challengeToken, err := s.issueMFAChallengeToken(user)
		if err != nil {
			return nil, err
		}
		_ = s.store.LogAudit(ctx, &adapter.AuditEntry{
			ID:        uuid.NewString(),
			TenantID:  tenantID,
			UserID:    user.ID,
			Action:    "user.mfa_challenged",
			Resource:  "session",
			IPAddress: ipAddress,
			CreatedAt: time.Now().UTC(),
		})
		return &LoginResult{Token: challengeToken, User: user, MFARequired: true}, nil
	}

	return s.issueSession(ctx, user, ipAddress, userAgent)
}

func (s *Service) ValidateToken(tokenString string) (*TokenClaims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &TokenClaims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, ErrInvalidToken
		}
		return s.jwtSecret, nil
	})
	if err != nil || !token.Valid {
		return nil, ErrInvalidToken
	}

	claims, ok := token.Claims.(*TokenClaims)
	if !ok {
		return nil, ErrInvalidToken
	}

	return claims, nil
}

func (s *Service) Logout(ctx context.Context, sessionID string) error {
	return s.store.DeleteSession(ctx, sessionID)
}

func (s *Service) issueSession(ctx context.Context, user *adapter.User, ipAddress, userAgent string) (*LoginResult, error) {
	now := time.Now().UTC()
	expiresAt := now.Add(s.tokenExpiry)

	claims := &TokenClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   user.ID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			ID:        uuid.NewString(),
		},
		TenantID: user.TenantID,
		Roles:    user.Roles,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString(s.jwtSecret)
	if err != nil {
		return nil, err
	}

	session := &adapter.Session{
		ID:        claims.ID,
		UserID:    user.ID,
		TenantID:  user.TenantID,
		Token:     signed,
		IPAddress: ipAddress,
		UserAgent: userAgent,
		ExpiresAt: expiresAt,
		CreatedAt: now,
	}

	if err := s.store.CreateSession(ctx, session); err != nil {
		return nil, err
	}

	_ = s.store.LogAudit(ctx, &adapter.AuditEntry{
		ID:        uuid.NewString(),
		TenantID:  user.TenantID,
		UserID:    user.ID,
		Action:    "user.login",
		Resource:  "session",
		IPAddress: ipAddress,
		CreatedAt: now,
	})

	return &LoginResult{
		Token:     signed,
		User:      user,
		SessionID: session.ID,
	}, nil
}

func (s *Service) EnrollTOTP(ctx context.Context, tenantID, userID string) (*mfa.TOTPEnrollment, error) {
	user, err := s.store.GetUserByID(ctx, tenantID, userID)
	if err != nil {
		return nil, ErrUserNotFound
	}
	if user.MFAEnabled {
		return nil, ErrMFAAlreadyEnabled
	}

	enrollment, err := mfa.GenerateTOTP("Keymode", user.Email)
	if err != nil {
		return nil, err
	}

	user.MFASecret = enrollment.Secret
	user.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateUser(ctx, user); err != nil {
		return nil, err
	}

	return enrollment, nil
}

func (s *Service) ConfirmTOTP(ctx context.Context, tenantID, userID, code string) error {
	user, err := s.store.GetUserByID(ctx, tenantID, userID)
	if err != nil {
		return ErrUserNotFound
	}
	if user.MFAEnabled {
		return ErrMFAAlreadyEnabled
	}
	if user.MFASecret == "" {
		return ErrMFANotEnabled
	}

	if !mfa.ValidateTOTP(code, user.MFASecret) {
		return ErrInvalidMFACode
	}

	user.MFAEnabled = true
	user.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateUser(ctx, user); err != nil {
		return err
	}

	_ = s.store.LogAudit(ctx, &adapter.AuditEntry{
		ID:        uuid.NewString(),
		TenantID:  tenantID,
		UserID:    userID,
		Action:    "user.mfa_enabled",
		Resource:  "user",
		CreatedAt: time.Now().UTC(),
	})

	return nil
}

func (s *Service) VerifyMFA(ctx context.Context, challengeToken, code, ipAddress, userAgent string) (*LoginResult, error) {
	claims, err := s.ValidateToken(challengeToken)
	if err != nil {
		return nil, ErrInvalidToken
	}
	if !claims.MFAChallenge {
		return nil, ErrInvalidToken
	}

	user, err := s.store.GetUserByID(ctx, claims.TenantID, claims.Subject)
	if err != nil {
		return nil, ErrUserNotFound
	}

	if !mfa.ValidateTOTP(code, user.MFASecret) {
		return nil, ErrInvalidMFACode
	}

	_ = s.store.LogAudit(ctx, &adapter.AuditEntry{
		ID:        uuid.NewString(),
		TenantID:  user.TenantID,
		UserID:    user.ID,
		Action:    "user.mfa_verified",
		Resource:  "session",
		IPAddress: ipAddress,
		CreatedAt: time.Now().UTC(),
	})

	return s.issueSession(ctx, user, ipAddress, userAgent)
}

func (s *Service) issueMFAChallengeToken(user *adapter.User) (string, error) {
	now := time.Now().UTC()
	claims := &TokenClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   user.ID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
			ID:        uuid.NewString(),
		},
		TenantID:     user.TenantID,
		MFAChallenge: true,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(s.jwtSecret)
}
