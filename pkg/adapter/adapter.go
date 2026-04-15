package adapter

import (
	"context"
	"time"
)

type User struct {
	ID           string            `json:"id"`
	TenantID     string            `json:"tenant_id"`
	Email        string            `json:"email"`
	PasswordHash string            `json:"-"`
	DisplayName  string            `json:"display_name,omitempty"`
	MFAEnabled   bool              `json:"mfa_enabled"`
	MFASecret    string            `json:"-"`
	Roles        []string          `json:"roles,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
	Verified     bool              `json:"verified"`
	Disabled     bool              `json:"disabled"`
	CreatedAt    time.Time         `json:"created_at"`
	UpdatedAt    time.Time         `json:"updated_at"`
}

type Tenant struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Slug        string            `json:"slug"`
	Settings    TenantSettings    `json:"settings"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

type TenantSettings struct {
	MFARequired            bool     `json:"mfa_required"`
	AllowedMFAMethods      []string `json:"allowed_mfa_methods,omitempty"`
	SessionMaxAge          int      `json:"session_max_age_seconds"`
	AllowSignup            bool     `json:"allow_signup"`
	LoginRateLimit         int      `json:"login_rate_limit,omitempty"`
	RegisterRateLimit      int      `json:"register_rate_limit,omitempty"`
	PasswordResetRateLimit int      `json:"password_reset_rate_limit,omitempty"`
}

type Session struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	TenantID  string    `json:"tenant_id"`
	Token     string    `json:"-"`
	IPAddress string    `json:"ip_address,omitempty"`
	UserAgent string    `json:"user_agent,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

type Role struct {
	ID          string   `json:"id"`
	TenantID    string   `json:"tenant_id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

type Permission struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	Name     string `json:"name"`
	Resource string `json:"resource"`
	Action   string `json:"action"`
}

type AuditEntry struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	UserID    string    `json:"user_id,omitempty"`
	Action    string    `json:"action"`
	Resource  string    `json:"resource"`
	Detail    string    `json:"detail,omitempty"`
	IPAddress string    `json:"ip_address,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type OAuthConnection struct {
	ID           string    `json:"id"`
	TenantID     string    `json:"tenant_id"`
	UserID       string    `json:"user_id"`
	Provider     string    `json:"provider"`
	ProviderUID  string    `json:"provider_uid"`
	AccessToken  string    `json:"-"`
	RefreshToken string    `json:"-"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

type VerificationToken struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	UserID    string    `json:"user_id"`
	Kind      string    `json:"kind"`
	Token     string    `json:"-"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

type WebAuthnCredential struct {
	ID              string    `json:"id"`
	TenantID        string    `json:"tenant_id"`
	UserID          string    `json:"user_id"`
	CredentialID    []byte    `json:"-"`
	PublicKey       []byte    `json:"-"`
	AttestationType string    `json:"attestation_type"`
	SignCount       uint32    `json:"sign_count"`
	Name            string    `json:"name"`
	CreatedAt       time.Time `json:"created_at"`
}

type UserQuery struct {
	TenantID string
	Email    string
	Role     string
	Limit    int
	Offset   int
}

type StorageAdapter interface {
	Migrate(ctx context.Context) error
	Close() error

	// Users
	CreateUser(ctx context.Context, user *User) error
	GetUserByID(ctx context.Context, tenantID, userID string) (*User, error)
	GetUserByEmail(ctx context.Context, tenantID, email string) (*User, error)
	UpdateUser(ctx context.Context, user *User) error
	DeleteUser(ctx context.Context, tenantID, userID string) error
	ListUsers(ctx context.Context, query UserQuery) ([]*User, error)

	// Tenants
	CreateTenant(ctx context.Context, tenant *Tenant) error
	GetTenantByID(ctx context.Context, tenantID string) (*Tenant, error)
	GetTenantBySlug(ctx context.Context, slug string) (*Tenant, error)
	UpdateTenant(ctx context.Context, tenant *Tenant) error
	DeleteTenant(ctx context.Context, tenantID string) error
	ListTenants(ctx context.Context, limit, offset int) ([]*Tenant, error)

	// Sessions
	CreateSession(ctx context.Context, session *Session) error
	GetSessionByID(ctx context.Context, sessionID string) (*Session, error)
	DeleteSession(ctx context.Context, sessionID string) error
	DeleteUserSessions(ctx context.Context, tenantID, userID string) error

	// Roles & Permissions
	CreateRole(ctx context.Context, role *Role) error
	GetRoleByID(ctx context.Context, tenantID, roleID string) (*Role, error)
	GetRoleByName(ctx context.Context, tenantID, name string) (*Role, error)
	ListRoles(ctx context.Context, tenantID string) ([]*Role, error)
	DeleteRole(ctx context.Context, tenantID, roleID string) error
	AssignRoleToUser(ctx context.Context, tenantID, userID, roleID string) error
	RemoveRoleFromUser(ctx context.Context, tenantID, userID, roleID string) error

	CreatePermission(ctx context.Context, perm *Permission) error
	ListPermissions(ctx context.Context, tenantID string) ([]*Permission, error)
	AssignPermissionToRole(ctx context.Context, tenantID, roleID, permID string) error
	RemovePermissionFromRole(ctx context.Context, tenantID, roleID, permID string) error

	// OAuth
	CreateOAuthConnection(ctx context.Context, conn *OAuthConnection) error
	GetOAuthConnection(ctx context.Context, tenantID, provider, providerUID string) (*OAuthConnection, error)
	GetOAuthConnectionsByUser(ctx context.Context, tenantID, userID string) ([]*OAuthConnection, error)
	DeleteOAuthConnection(ctx context.Context, tenantID, connectionID string) error

	// Verification tokens (email verification, password reset)
	CreateVerificationToken(ctx context.Context, token *VerificationToken) error
	GetVerificationToken(ctx context.Context, token string) (*VerificationToken, error)
	DeleteVerificationToken(ctx context.Context, tokenID string) error
	DeleteVerificationTokensByUser(ctx context.Context, tenantID, userID, kind string) error

	// WebAuthn
	CreateWebAuthnCredential(ctx context.Context, cred *WebAuthnCredential) error
	GetWebAuthnCredentialsByUser(ctx context.Context, tenantID, userID string) ([]*WebAuthnCredential, error)
	DeleteWebAuthnCredential(ctx context.Context, tenantID, credID string) error
	UpdateWebAuthnCredentialSignCount(ctx context.Context, tenantID, credID string, signCount uint32) error

	// Audit
	LogAudit(ctx context.Context, entry *AuditEntry) error
	ListAuditEntries(ctx context.Context, tenantID string, limit, offset int) ([]*AuditEntry, error)
}
