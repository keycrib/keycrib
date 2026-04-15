package mysql

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	_ "github.com/go-sql-driver/mysql"

	"github.com/keycrib/keycrib/pkg/adapter"
)

type Adapter struct {
	db *sql.DB
}

func New(dsn string) (*Adapter, error) {
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("mysql: open: %w", err)
	}

	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(5)

	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("mysql: ping: %w", err)
	}

	return &Adapter{db: db}, nil
}

func (a *Adapter) Close() error {
	return a.db.Close()
}

func (a *Adapter) Migrate(ctx context.Context) error {
	for _, stmt := range schemaStatements {
		if _, err := a.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("mysql: migrate: %w", err)
		}
	}
	return nil
}

func (a *Adapter) CreateUser(ctx context.Context, u *adapter.User) error {
	meta, _ := json.Marshal(u.Metadata)
	_, err := a.db.ExecContext(ctx,
		`INSERT INTO users (id, tenant_id, email, password_hash, display_name, mfa_enabled, mfa_secret, verified, disabled, metadata, created_at, updated_at)
		 VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		u.ID, u.TenantID, u.Email, u.PasswordHash, u.DisplayName,
		u.MFAEnabled, u.MFASecret, u.Verified, u.Disabled, meta,
		u.CreatedAt, u.UpdatedAt,
	)
	return err
}

func (a *Adapter) GetUserByID(ctx context.Context, tenantID, userID string) (*adapter.User, error) {
	return a.scanUser(a.db.QueryRowContext(ctx,
		`SELECT id, tenant_id, email, password_hash, display_name, mfa_enabled, mfa_secret, verified, disabled, metadata, created_at, updated_at
		 FROM users WHERE tenant_id=? AND id=?`, tenantID, userID))
}

func (a *Adapter) GetUserByEmail(ctx context.Context, tenantID, email string) (*adapter.User, error) {
	return a.scanUser(a.db.QueryRowContext(ctx,
		`SELECT id, tenant_id, email, password_hash, display_name, mfa_enabled, mfa_secret, verified, disabled, metadata, created_at, updated_at
		 FROM users WHERE tenant_id=? AND email=?`, tenantID, email))
}

func (a *Adapter) UpdateUser(ctx context.Context, u *adapter.User) error {
	meta, _ := json.Marshal(u.Metadata)
	_, err := a.db.ExecContext(ctx,
		`UPDATE users SET email=?, display_name=?, mfa_enabled=?, mfa_secret=?, verified=?, disabled=?, metadata=?, updated_at=?
		 WHERE tenant_id=? AND id=?`,
		u.Email, u.DisplayName, u.MFAEnabled, u.MFASecret, u.Verified, u.Disabled, meta, u.UpdatedAt,
		u.TenantID, u.ID,
	)
	return err
}

func (a *Adapter) DeleteUser(ctx context.Context, tenantID, userID string) error {
	_, err := a.db.ExecContext(ctx, `DELETE FROM users WHERE tenant_id=? AND id=?`, tenantID, userID)
	return err
}

func (a *Adapter) ListUsers(ctx context.Context, q adapter.UserQuery) ([]*adapter.User, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 100
	}
	rows, err := a.db.QueryContext(ctx,
		`SELECT id, tenant_id, email, password_hash, display_name, mfa_enabled, mfa_secret, verified, disabled, metadata, created_at, updated_at
		 FROM users WHERE tenant_id=? ORDER BY created_at DESC LIMIT ? OFFSET ?`,
		q.TenantID, limit, q.Offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []*adapter.User
	for rows.Next() {
		u, err := a.scanUserRows(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

func (a *Adapter) CreateTenant(ctx context.Context, t *adapter.Tenant) error {
	settings, _ := json.Marshal(t.Settings)
	meta, _ := json.Marshal(t.Metadata)
	_, err := a.db.ExecContext(ctx,
		`INSERT INTO tenants (id, name, slug, settings, metadata, created_at, updated_at)
		 VALUES (?,?,?,?,?,?,?)`,
		t.ID, t.Name, t.Slug, settings, meta, t.CreatedAt, t.UpdatedAt,
	)
	return err
}

func (a *Adapter) GetTenantByID(ctx context.Context, tenantID string) (*adapter.Tenant, error) {
	return a.scanTenant(a.db.QueryRowContext(ctx,
		`SELECT id, name, slug, settings, metadata, created_at, updated_at FROM tenants WHERE id=?`, tenantID))
}

func (a *Adapter) GetTenantBySlug(ctx context.Context, slug string) (*adapter.Tenant, error) {
	return a.scanTenant(a.db.QueryRowContext(ctx,
		`SELECT id, name, slug, settings, metadata, created_at, updated_at FROM tenants WHERE slug=?`, slug))
}

func (a *Adapter) UpdateTenant(ctx context.Context, t *adapter.Tenant) error {
	settings, _ := json.Marshal(t.Settings)
	meta, _ := json.Marshal(t.Metadata)
	_, err := a.db.ExecContext(ctx,
		`UPDATE tenants SET name=?, slug=?, settings=?, metadata=?, updated_at=? WHERE id=?`,
		t.Name, t.Slug, settings, meta, t.UpdatedAt, t.ID,
	)
	return err
}

func (a *Adapter) DeleteTenant(ctx context.Context, tenantID string) error {
	_, err := a.db.ExecContext(ctx, `DELETE FROM tenants WHERE id=?`, tenantID)
	return err
}

func (a *Adapter) ListTenants(ctx context.Context, limit, offset int) ([]*adapter.Tenant, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := a.db.QueryContext(ctx,
		`SELECT id, name, slug, settings, metadata, created_at, updated_at FROM tenants ORDER BY created_at DESC LIMIT ? OFFSET ?`,
		limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tenants []*adapter.Tenant
	for rows.Next() {
		t, err := a.scanTenantRows(rows)
		if err != nil {
			return nil, err
		}
		tenants = append(tenants, t)
	}
	return tenants, rows.Err()
}

func (a *Adapter) CreateSession(ctx context.Context, s *adapter.Session) error {
	_, err := a.db.ExecContext(ctx,
		`INSERT INTO sessions (id, user_id, tenant_id, token, ip_address, user_agent, expires_at, created_at)
		 VALUES (?,?,?,?,?,?,?,?)`,
		s.ID, s.UserID, s.TenantID, s.Token, s.IPAddress, s.UserAgent, s.ExpiresAt, s.CreatedAt,
	)
	return err
}

func (a *Adapter) GetSessionByID(ctx context.Context, sessionID string) (*adapter.Session, error) {
	s := &adapter.Session{}
	err := a.db.QueryRowContext(ctx,
		`SELECT id, user_id, tenant_id, token, ip_address, user_agent, expires_at, created_at
		 FROM sessions WHERE id=?`, sessionID,
	).Scan(&s.ID, &s.UserID, &s.TenantID, &s.Token, &s.IPAddress, &s.UserAgent, &s.ExpiresAt, &s.CreatedAt)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (a *Adapter) DeleteSession(ctx context.Context, sessionID string) error {
	_, err := a.db.ExecContext(ctx, `DELETE FROM sessions WHERE id=?`, sessionID)
	return err
}

func (a *Adapter) DeleteUserSessions(ctx context.Context, tenantID, userID string) error {
	_, err := a.db.ExecContext(ctx, `DELETE FROM sessions WHERE tenant_id=? AND user_id=?`, tenantID, userID)
	return err
}

func (a *Adapter) CreateRole(ctx context.Context, r *adapter.Role) error {
	_, err := a.db.ExecContext(ctx,
		`INSERT INTO roles (id, tenant_id, name, description, created_at) VALUES (?,?,?,?,?)`,
		r.ID, r.TenantID, r.Name, r.Description, r.CreatedAt,
	)
	return err
}

func (a *Adapter) GetRoleByID(ctx context.Context, tenantID, roleID string) (*adapter.Role, error) {
	r := &adapter.Role{}
	err := a.db.QueryRowContext(ctx,
		`SELECT id, tenant_id, name, description, created_at FROM roles WHERE tenant_id=? AND id=?`,
		tenantID, roleID,
	).Scan(&r.ID, &r.TenantID, &r.Name, &r.Description, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (a *Adapter) GetRoleByName(ctx context.Context, tenantID, name string) (*adapter.Role, error) {
	r := &adapter.Role{}
	err := a.db.QueryRowContext(ctx,
		`SELECT id, tenant_id, name, description, created_at FROM roles WHERE tenant_id=? AND name=?`,
		tenantID, name,
	).Scan(&r.ID, &r.TenantID, &r.Name, &r.Description, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (a *Adapter) ListRoles(ctx context.Context, tenantID string) ([]*adapter.Role, error) {
	rows, err := a.db.QueryContext(ctx,
		`SELECT id, tenant_id, name, description, created_at FROM roles WHERE tenant_id=? ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var roles []*adapter.Role
	for rows.Next() {
		r := &adapter.Role{}
		if err := rows.Scan(&r.ID, &r.TenantID, &r.Name, &r.Description, &r.CreatedAt); err != nil {
			return nil, err
		}
		roles = append(roles, r)
	}
	return roles, rows.Err()
}

func (a *Adapter) DeleteRole(ctx context.Context, tenantID, roleID string) error {
	_, err := a.db.ExecContext(ctx, `DELETE FROM roles WHERE tenant_id=? AND id=?`, tenantID, roleID)
	return err
}

func (a *Adapter) AssignRoleToUser(ctx context.Context, tenantID, userID, roleID string) error {
	_, err := a.db.ExecContext(ctx,
		`INSERT IGNORE INTO user_roles (tenant_id, user_id, role_id) VALUES (?,?,?)`,
		tenantID, userID, roleID,
	)
	return err
}

func (a *Adapter) RemoveRoleFromUser(ctx context.Context, tenantID, userID, roleID string) error {
	_, err := a.db.ExecContext(ctx,
		`DELETE FROM user_roles WHERE tenant_id=? AND user_id=? AND role_id=?`,
		tenantID, userID, roleID,
	)
	return err
}

func (a *Adapter) CreatePermission(ctx context.Context, p *adapter.Permission) error {
	_, err := a.db.ExecContext(ctx,
		`INSERT INTO permissions (id, tenant_id, name, resource, action) VALUES (?,?,?,?,?)`,
		p.ID, p.TenantID, p.Name, p.Resource, p.Action,
	)
	return err
}

func (a *Adapter) ListPermissions(ctx context.Context, tenantID string) ([]*adapter.Permission, error) {
	rows, err := a.db.QueryContext(ctx,
		`SELECT id, tenant_id, name, resource, action FROM permissions WHERE tenant_id=? ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var perms []*adapter.Permission
	for rows.Next() {
		p := &adapter.Permission{}
		if err := rows.Scan(&p.ID, &p.TenantID, &p.Name, &p.Resource, &p.Action); err != nil {
			return nil, err
		}
		perms = append(perms, p)
	}
	return perms, rows.Err()
}

func (a *Adapter) AssignPermissionToRole(ctx context.Context, tenantID, roleID, permID string) error {
	_, err := a.db.ExecContext(ctx,
		`INSERT IGNORE INTO role_permissions (tenant_id, role_id, permission_id) VALUES (?,?,?)`,
		tenantID, roleID, permID,
	)
	return err
}

func (a *Adapter) RemovePermissionFromRole(ctx context.Context, tenantID, roleID, permID string) error {
	_, err := a.db.ExecContext(ctx,
		`DELETE FROM role_permissions WHERE tenant_id=? AND role_id=? AND permission_id=?`,
		tenantID, roleID, permID,
	)
	return err
}

func (a *Adapter) LogAudit(ctx context.Context, e *adapter.AuditEntry) error {
	_, err := a.db.ExecContext(ctx,
		`INSERT INTO audit_log (id, tenant_id, user_id, action, resource, detail, ip_address, created_at)
		 VALUES (?,?,?,?,?,?,?,?)`,
		e.ID, e.TenantID, e.UserID, e.Action, e.Resource, e.Detail, e.IPAddress, e.CreatedAt,
	)
	return err
}

func (a *Adapter) ListAuditEntries(ctx context.Context, tenantID string, limit, offset int) ([]*adapter.AuditEntry, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := a.db.QueryContext(ctx,
		`SELECT id, tenant_id, user_id, action, resource, detail, ip_address, created_at
		 FROM audit_log WHERE tenant_id=? ORDER BY created_at DESC LIMIT ? OFFSET ?`,
		tenantID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []*adapter.AuditEntry
	for rows.Next() {
		e := &adapter.AuditEntry{}
		if err := rows.Scan(&e.ID, &e.TenantID, &e.UserID, &e.Action, &e.Resource, &e.Detail, &e.IPAddress, &e.CreatedAt); err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

func (a *Adapter) CreateOAuthConnection(ctx context.Context, c *adapter.OAuthConnection) error {
	_, err := a.db.ExecContext(ctx,
		`INSERT INTO oauth_connections (id, tenant_id, user_id, provider, provider_uid, access_token, refresh_token, expires_at, created_at)
		 VALUES (?,?,?,?,?,?,?,?,?)`,
		c.ID, c.TenantID, c.UserID, c.Provider, c.ProviderUID, c.AccessToken, c.RefreshToken, c.ExpiresAt, c.CreatedAt,
	)
	return err
}

func (a *Adapter) GetOAuthConnection(ctx context.Context, tenantID, provider, providerUID string) (*adapter.OAuthConnection, error) {
	c := &adapter.OAuthConnection{}
	err := a.db.QueryRowContext(ctx,
		`SELECT id, tenant_id, user_id, provider, provider_uid, access_token, refresh_token, expires_at, created_at
		 FROM oauth_connections WHERE tenant_id=? AND provider=? AND provider_uid=?`,
		tenantID, provider, providerUID,
	).Scan(&c.ID, &c.TenantID, &c.UserID, &c.Provider, &c.ProviderUID, &c.AccessToken, &c.RefreshToken, &c.ExpiresAt, &c.CreatedAt)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (a *Adapter) GetOAuthConnectionsByUser(ctx context.Context, tenantID, userID string) ([]*adapter.OAuthConnection, error) {
	rows, err := a.db.QueryContext(ctx,
		`SELECT id, tenant_id, user_id, provider, provider_uid, access_token, refresh_token, expires_at, created_at
		 FROM oauth_connections WHERE tenant_id=? AND user_id=?`, tenantID, userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var conns []*adapter.OAuthConnection
	for rows.Next() {
		c := &adapter.OAuthConnection{}
		if err := rows.Scan(&c.ID, &c.TenantID, &c.UserID, &c.Provider, &c.ProviderUID, &c.AccessToken, &c.RefreshToken, &c.ExpiresAt, &c.CreatedAt); err != nil {
			return nil, err
		}
		conns = append(conns, c)
	}
	return conns, rows.Err()
}

func (a *Adapter) DeleteOAuthConnection(ctx context.Context, tenantID, connectionID string) error {
	_, err := a.db.ExecContext(ctx, `DELETE FROM oauth_connections WHERE tenant_id=? AND id=?`, tenantID, connectionID)
	return err
}

func (a *Adapter) CreateVerificationToken(ctx context.Context, t *adapter.VerificationToken) error {
	_, err := a.db.ExecContext(ctx,
		`INSERT INTO verification_tokens (id, tenant_id, user_id, kind, token, expires_at, created_at)
		 VALUES (?,?,?,?,?,?,?)`,
		t.ID, t.TenantID, t.UserID, t.Kind, t.Token, t.ExpiresAt, t.CreatedAt,
	)
	return err
}

func (a *Adapter) GetVerificationToken(ctx context.Context, token string) (*adapter.VerificationToken, error) {
	t := &adapter.VerificationToken{}
	err := a.db.QueryRowContext(ctx,
		`SELECT id, tenant_id, user_id, kind, token, expires_at, created_at
		 FROM verification_tokens WHERE token=?`, token,
	).Scan(&t.ID, &t.TenantID, &t.UserID, &t.Kind, &t.Token, &t.ExpiresAt, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	return t, nil
}

func (a *Adapter) DeleteVerificationToken(ctx context.Context, tokenID string) error {
	_, err := a.db.ExecContext(ctx, `DELETE FROM verification_tokens WHERE id=?`, tokenID)
	return err
}

func (a *Adapter) DeleteVerificationTokensByUser(ctx context.Context, tenantID, userID, kind string) error {
	_, err := a.db.ExecContext(ctx, `DELETE FROM verification_tokens WHERE tenant_id=? AND user_id=? AND kind=?`, tenantID, userID, kind)
	return err
}

func (a *Adapter) CreateWebAuthnCredential(ctx context.Context, c *adapter.WebAuthnCredential) error {
	_, err := a.db.ExecContext(ctx,
		`INSERT INTO webauthn_credentials (id, tenant_id, user_id, credential_id, public_key, attestation_type, sign_count, name, created_at)
		 VALUES (?,?,?,?,?,?,?,?,?)`,
		c.ID, c.TenantID, c.UserID, c.CredentialID, c.PublicKey, c.AttestationType, c.SignCount, c.Name, c.CreatedAt,
	)
	return err
}

func (a *Adapter) GetWebAuthnCredentialsByUser(ctx context.Context, tenantID, userID string) ([]*adapter.WebAuthnCredential, error) {
	rows, err := a.db.QueryContext(ctx,
		`SELECT id, tenant_id, user_id, credential_id, public_key, attestation_type, sign_count, name, created_at
		 FROM webauthn_credentials WHERE tenant_id=? AND user_id=?`, tenantID, userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var creds []*adapter.WebAuthnCredential
	for rows.Next() {
		c := &adapter.WebAuthnCredential{}
		if err := rows.Scan(&c.ID, &c.TenantID, &c.UserID, &c.CredentialID, &c.PublicKey, &c.AttestationType, &c.SignCount, &c.Name, &c.CreatedAt); err != nil {
			return nil, err
		}
		creds = append(creds, c)
	}
	return creds, rows.Err()
}

func (a *Adapter) DeleteWebAuthnCredential(ctx context.Context, tenantID, credID string) error {
	_, err := a.db.ExecContext(ctx, `DELETE FROM webauthn_credentials WHERE tenant_id=? AND id=?`, tenantID, credID)
	return err
}

func (a *Adapter) UpdateWebAuthnCredentialSignCount(ctx context.Context, tenantID, credID string, signCount uint32) error {
	_, err := a.db.ExecContext(ctx, `UPDATE webauthn_credentials SET sign_count=? WHERE tenant_id=? AND id=?`, signCount, tenantID, credID)
	return err
}

func (a *Adapter) scanUser(row *sql.Row) (*adapter.User, error) {
	u := &adapter.User{}
	var meta []byte
	err := row.Scan(&u.ID, &u.TenantID, &u.Email, &u.PasswordHash, &u.DisplayName,
		&u.MFAEnabled, &u.MFASecret, &u.Verified, &u.Disabled, &meta,
		&u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if meta != nil {
		json.Unmarshal(meta, &u.Metadata)
	}
	return u, nil
}

func (a *Adapter) scanUserRows(rows *sql.Rows) (*adapter.User, error) {
	u := &adapter.User{}
	var meta []byte
	err := rows.Scan(&u.ID, &u.TenantID, &u.Email, &u.PasswordHash, &u.DisplayName,
		&u.MFAEnabled, &u.MFASecret, &u.Verified, &u.Disabled, &meta,
		&u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if meta != nil {
		json.Unmarshal(meta, &u.Metadata)
	}
	return u, nil
}

func (a *Adapter) scanTenant(row *sql.Row) (*adapter.Tenant, error) {
	t := &adapter.Tenant{}
	var settings, meta []byte
	err := row.Scan(&t.ID, &t.Name, &t.Slug, &settings, &meta, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if settings != nil {
		json.Unmarshal(settings, &t.Settings)
	}
	if meta != nil {
		json.Unmarshal(meta, &t.Metadata)
	}
	return t, nil
}

func (a *Adapter) scanTenantRows(rows *sql.Rows) (*adapter.Tenant, error) {
	t := &adapter.Tenant{}
	var settings, meta []byte
	err := rows.Scan(&t.ID, &t.Name, &t.Slug, &settings, &meta, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if settings != nil {
		json.Unmarshal(settings, &t.Settings)
	}
	if meta != nil {
		json.Unmarshal(meta, &t.Metadata)
	}
	return t, nil
}

// MySQL does not support multi-statement execution in a single Exec call,
// so the schema is split into individual statements.
var schemaStatements = []string{
	`CREATE TABLE IF NOT EXISTS tenants (
    id         VARCHAR(255) PRIMARY KEY,
    name       VARCHAR(255) NOT NULL,
    slug       VARCHAR(255) NOT NULL UNIQUE,
    settings   JSON NOT NULL,
    metadata   JSON NOT NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
)`,
	`CREATE TABLE IF NOT EXISTS users (
    id            VARCHAR(255) NOT NULL,
    tenant_id     VARCHAR(255) NOT NULL,
    email         VARCHAR(255) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    display_name  VARCHAR(255) NOT NULL DEFAULT '',
    mfa_enabled   TINYINT(1) NOT NULL DEFAULT 0,
    mfa_secret    VARCHAR(255) NOT NULL DEFAULT '',
    verified      TINYINT(1) NOT NULL DEFAULT 0,
    disabled      TINYINT(1) NOT NULL DEFAULT 0,
    metadata      JSON NOT NULL,
    created_at    DATETIME NOT NULL,
    updated_at    DATETIME NOT NULL,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users (tenant_id, email)`,
	`CREATE TABLE IF NOT EXISTS sessions (
    id         VARCHAR(255) PRIMARY KEY,
    user_id    VARCHAR(255) NOT NULL,
    tenant_id  VARCHAR(255) NOT NULL,
    token      VARCHAR(255) NOT NULL,
    ip_address VARCHAR(255) NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL
)`,
	`CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (tenant_id, user_id)`,
	`CREATE TABLE IF NOT EXISTS roles (
    id          VARCHAR(255) NOT NULL,
    tenant_id   VARCHAR(255) NOT NULL,
    name        VARCHAR(255) NOT NULL,
    description TEXT NOT NULL,
    created_at  DATETIME NOT NULL,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_roles_name ON roles (tenant_id, name)`,
	`CREATE TABLE IF NOT EXISTS permissions (
    id        VARCHAR(255) NOT NULL,
    tenant_id VARCHAR(255) NOT NULL,
    name      VARCHAR(255) NOT NULL,
    resource  VARCHAR(255) NOT NULL,
    action    VARCHAR(255) NOT NULL,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
)`,
	`CREATE TABLE IF NOT EXISTS user_roles (
    tenant_id VARCHAR(255) NOT NULL,
    user_id   VARCHAR(255) NOT NULL,
    role_id   VARCHAR(255) NOT NULL,
    PRIMARY KEY (tenant_id, user_id, role_id)
)`,
	`CREATE TABLE IF NOT EXISTS role_permissions (
    tenant_id     VARCHAR(255) NOT NULL,
    role_id       VARCHAR(255) NOT NULL,
    permission_id VARCHAR(255) NOT NULL,
    PRIMARY KEY (tenant_id, role_id, permission_id)
)`,
	`CREATE TABLE IF NOT EXISTS audit_log (
    id         VARCHAR(255) PRIMARY KEY,
    tenant_id  VARCHAR(255) NOT NULL,
    user_id    VARCHAR(255) NOT NULL DEFAULT '',
    action     VARCHAR(255) NOT NULL,
    resource   VARCHAR(255) NOT NULL,
    detail     TEXT NOT NULL,
    ip_address VARCHAR(255) NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL
)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit_log (tenant_id, created_at)`,
	`CREATE TABLE IF NOT EXISTS oauth_connections (
    id            VARCHAR(255) PRIMARY KEY,
    tenant_id     VARCHAR(255) NOT NULL,
    user_id       VARCHAR(255) NOT NULL,
    provider      VARCHAR(255) NOT NULL,
    provider_uid  VARCHAR(255) NOT NULL,
    access_token  TEXT NOT NULL,
    refresh_token TEXT NOT NULL,
    expires_at    DATETIME NOT NULL,
    created_at    DATETIME NOT NULL
)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_oauth_provider ON oauth_connections (tenant_id, provider, provider_uid)`,
	`CREATE TABLE IF NOT EXISTS verification_tokens (
    id         VARCHAR(255) PRIMARY KEY,
    tenant_id  VARCHAR(255) NOT NULL,
    user_id    VARCHAR(255) NOT NULL,
    kind       VARCHAR(255) NOT NULL,
    token      VARCHAR(255) NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL
)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_verification_token ON verification_tokens (token)`,
	`CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id               VARCHAR(255) PRIMARY KEY,
    tenant_id        VARCHAR(255) NOT NULL,
    user_id          VARCHAR(255) NOT NULL,
    credential_id    LONGBLOB NOT NULL,
    public_key       LONGBLOB NOT NULL,
    attestation_type VARCHAR(255) NOT NULL DEFAULT '',
    sign_count       INT UNSIGNED NOT NULL DEFAULT 0,
    name             VARCHAR(255) NOT NULL DEFAULT '',
    created_at       DATETIME NOT NULL
)`,
}

var _ adapter.StorageAdapter = (*Adapter)(nil)
