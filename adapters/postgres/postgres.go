package postgres

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/brandondkong/keymode/pkg/adapter"
)

type Adapter struct {
	pool *pgxpool.Pool
}

func New(ctx context.Context, databaseURL string) (*Adapter, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("postgres: connect: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres: ping: %w", err)
	}
	return &Adapter{pool: pool}, nil
}

func (a *Adapter) Close() error {
	a.pool.Close()
	return nil
}

func (a *Adapter) Migrate(ctx context.Context) error {
	_, err := a.pool.Exec(ctx, schema)
	return err
}

func (a *Adapter) CreateUser(ctx context.Context, u *adapter.User) error {
	meta, _ := json.Marshal(u.Metadata)
	_, err := a.pool.Exec(ctx,
		`INSERT INTO users (id, tenant_id, email, password_hash, display_name, mfa_enabled, mfa_secret, verified, disabled, metadata, created_at, updated_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		u.ID, u.TenantID, u.Email, u.PasswordHash, u.DisplayName,
		u.MFAEnabled, u.MFASecret, u.Verified, u.Disabled, meta,
		u.CreatedAt, u.UpdatedAt,
	)
	return err
}

func (a *Adapter) GetUserByID(ctx context.Context, tenantID, userID string) (*adapter.User, error) {
	return a.scanUser(a.pool.QueryRow(ctx,
		`SELECT id, tenant_id, email, password_hash, display_name, mfa_enabled, mfa_secret, verified, disabled, metadata, created_at, updated_at
		 FROM users WHERE tenant_id=$1 AND id=$2`, tenantID, userID))
}

func (a *Adapter) GetUserByEmail(ctx context.Context, tenantID, email string) (*adapter.User, error) {
	return a.scanUser(a.pool.QueryRow(ctx,
		`SELECT id, tenant_id, email, password_hash, display_name, mfa_enabled, mfa_secret, verified, disabled, metadata, created_at, updated_at
		 FROM users WHERE tenant_id=$1 AND email=$2`, tenantID, email))
}

func (a *Adapter) UpdateUser(ctx context.Context, u *adapter.User) error {
	meta, _ := json.Marshal(u.Metadata)
	_, err := a.pool.Exec(ctx,
		`UPDATE users SET email=$1, display_name=$2, mfa_enabled=$3, mfa_secret=$4, verified=$5, disabled=$6, metadata=$7, updated_at=$8
		 WHERE tenant_id=$9 AND id=$10`,
		u.Email, u.DisplayName, u.MFAEnabled, u.MFASecret, u.Verified, u.Disabled, meta, u.UpdatedAt,
		u.TenantID, u.ID,
	)
	return err
}

func (a *Adapter) DeleteUser(ctx context.Context, tenantID, userID string) error {
	_, err := a.pool.Exec(ctx, `DELETE FROM users WHERE tenant_id=$1 AND id=$2`, tenantID, userID)
	return err
}

func (a *Adapter) ListUsers(ctx context.Context, q adapter.UserQuery) ([]*adapter.User, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 100
	}
	rows, err := a.pool.Query(ctx,
		`SELECT id, tenant_id, email, password_hash, display_name, mfa_enabled, mfa_secret, verified, disabled, metadata, created_at, updated_at
		 FROM users WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT $2 OFFSET $3`,
		q.TenantID, limit, q.Offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []*adapter.User
	for rows.Next() {
		u, err := a.scanUserRow(rows)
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
	_, err := a.pool.Exec(ctx,
		`INSERT INTO tenants (id, name, slug, settings, metadata, created_at, updated_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		t.ID, t.Name, t.Slug, settings, meta, t.CreatedAt, t.UpdatedAt,
	)
	return err
}

func (a *Adapter) GetTenantByID(ctx context.Context, tenantID string) (*adapter.Tenant, error) {
	return a.scanTenant(a.pool.QueryRow(ctx,
		`SELECT id, name, slug, settings, metadata, created_at, updated_at FROM tenants WHERE id=$1`, tenantID))
}

func (a *Adapter) GetTenantBySlug(ctx context.Context, slug string) (*adapter.Tenant, error) {
	return a.scanTenant(a.pool.QueryRow(ctx,
		`SELECT id, name, slug, settings, metadata, created_at, updated_at FROM tenants WHERE slug=$1`, slug))
}

func (a *Adapter) UpdateTenant(ctx context.Context, t *adapter.Tenant) error {
	settings, _ := json.Marshal(t.Settings)
	meta, _ := json.Marshal(t.Metadata)
	_, err := a.pool.Exec(ctx,
		`UPDATE tenants SET name=$1, slug=$2, settings=$3, metadata=$4, updated_at=$5 WHERE id=$6`,
		t.Name, t.Slug, settings, meta, t.UpdatedAt, t.ID,
	)
	return err
}

func (a *Adapter) DeleteTenant(ctx context.Context, tenantID string) error {
	_, err := a.pool.Exec(ctx, `DELETE FROM tenants WHERE id=$1`, tenantID)
	return err
}

func (a *Adapter) ListTenants(ctx context.Context, limit, offset int) ([]*adapter.Tenant, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := a.pool.Query(ctx,
		`SELECT id, name, slug, settings, metadata, created_at, updated_at FROM tenants ORDER BY created_at DESC LIMIT $1 OFFSET $2`,
		limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tenants []*adapter.Tenant
	for rows.Next() {
		t, err := a.scanTenantRow(rows)
		if err != nil {
			return nil, err
		}
		tenants = append(tenants, t)
	}
	return tenants, rows.Err()
}

func (a *Adapter) CreateSession(ctx context.Context, s *adapter.Session) error {
	_, err := a.pool.Exec(ctx,
		`INSERT INTO sessions (id, user_id, tenant_id, token, ip_address, user_agent, expires_at, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		s.ID, s.UserID, s.TenantID, s.Token, s.IPAddress, s.UserAgent, s.ExpiresAt, s.CreatedAt,
	)
	return err
}

func (a *Adapter) GetSessionByID(ctx context.Context, sessionID string) (*adapter.Session, error) {
	s := &adapter.Session{}
	err := a.pool.QueryRow(ctx,
		`SELECT id, user_id, tenant_id, token, ip_address, user_agent, expires_at, created_at
		 FROM sessions WHERE id=$1`, sessionID,
	).Scan(&s.ID, &s.UserID, &s.TenantID, &s.Token, &s.IPAddress, &s.UserAgent, &s.ExpiresAt, &s.CreatedAt)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (a *Adapter) DeleteSession(ctx context.Context, sessionID string) error {
	_, err := a.pool.Exec(ctx, `DELETE FROM sessions WHERE id=$1`, sessionID)
	return err
}

func (a *Adapter) DeleteUserSessions(ctx context.Context, tenantID, userID string) error {
	_, err := a.pool.Exec(ctx, `DELETE FROM sessions WHERE tenant_id=$1 AND user_id=$2`, tenantID, userID)
	return err
}

func (a *Adapter) CreateRole(ctx context.Context, r *adapter.Role) error {
	_, err := a.pool.Exec(ctx,
		`INSERT INTO roles (id, tenant_id, name, description, created_at) VALUES ($1,$2,$3,$4,$5)`,
		r.ID, r.TenantID, r.Name, r.Description, r.CreatedAt,
	)
	return err
}

func (a *Adapter) GetRoleByID(ctx context.Context, tenantID, roleID string) (*adapter.Role, error) {
	r := &adapter.Role{}
	err := a.pool.QueryRow(ctx,
		`SELECT id, tenant_id, name, description, created_at FROM roles WHERE tenant_id=$1 AND id=$2`,
		tenantID, roleID,
	).Scan(&r.ID, &r.TenantID, &r.Name, &r.Description, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (a *Adapter) GetRoleByName(ctx context.Context, tenantID, name string) (*adapter.Role, error) {
	r := &adapter.Role{}
	err := a.pool.QueryRow(ctx,
		`SELECT id, tenant_id, name, description, created_at FROM roles WHERE tenant_id=$1 AND name=$2`,
		tenantID, name,
	).Scan(&r.ID, &r.TenantID, &r.Name, &r.Description, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (a *Adapter) ListRoles(ctx context.Context, tenantID string) ([]*adapter.Role, error) {
	rows, err := a.pool.Query(ctx,
		`SELECT id, tenant_id, name, description, created_at FROM roles WHERE tenant_id=$1 ORDER BY name`, tenantID)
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
	_, err := a.pool.Exec(ctx, `DELETE FROM roles WHERE tenant_id=$1 AND id=$2`, tenantID, roleID)
	return err
}

func (a *Adapter) AssignRoleToUser(ctx context.Context, tenantID, userID, roleID string) error {
	_, err := a.pool.Exec(ctx,
		`INSERT INTO user_roles (tenant_id, user_id, role_id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`,
		tenantID, userID, roleID,
	)
	return err
}

func (a *Adapter) RemoveRoleFromUser(ctx context.Context, tenantID, userID, roleID string) error {
	_, err := a.pool.Exec(ctx,
		`DELETE FROM user_roles WHERE tenant_id=$1 AND user_id=$2 AND role_id=$3`,
		tenantID, userID, roleID,
	)
	return err
}

func (a *Adapter) CreatePermission(ctx context.Context, p *adapter.Permission) error {
	_, err := a.pool.Exec(ctx,
		`INSERT INTO permissions (id, tenant_id, name, resource, action) VALUES ($1,$2,$3,$4,$5)`,
		p.ID, p.TenantID, p.Name, p.Resource, p.Action,
	)
	return err
}

func (a *Adapter) ListPermissions(ctx context.Context, tenantID string) ([]*adapter.Permission, error) {
	rows, err := a.pool.Query(ctx,
		`SELECT id, tenant_id, name, resource, action FROM permissions WHERE tenant_id=$1 ORDER BY name`, tenantID)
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
	_, err := a.pool.Exec(ctx,
		`INSERT INTO role_permissions (tenant_id, role_id, permission_id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`,
		tenantID, roleID, permID,
	)
	return err
}

func (a *Adapter) RemovePermissionFromRole(ctx context.Context, tenantID, roleID, permID string) error {
	_, err := a.pool.Exec(ctx,
		`DELETE FROM role_permissions WHERE tenant_id=$1 AND role_id=$2 AND permission_id=$3`,
		tenantID, roleID, permID,
	)
	return err
}

func (a *Adapter) LogAudit(ctx context.Context, e *adapter.AuditEntry) error {
	_, err := a.pool.Exec(ctx,
		`INSERT INTO audit_log (id, tenant_id, user_id, action, resource, detail, ip_address, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		e.ID, e.TenantID, e.UserID, e.Action, e.Resource, e.Detail, e.IPAddress, e.CreatedAt,
	)
	return err
}

func (a *Adapter) ListAuditEntries(ctx context.Context, tenantID string, limit, offset int) ([]*adapter.AuditEntry, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := a.pool.Query(ctx,
		`SELECT id, tenant_id, user_id, action, resource, detail, ip_address, created_at
		 FROM audit_log WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT $2 OFFSET $3`,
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
	_, err := a.pool.Exec(ctx,
		`INSERT INTO oauth_connections (id, tenant_id, user_id, provider, provider_uid, access_token, refresh_token, expires_at, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		c.ID, c.TenantID, c.UserID, c.Provider, c.ProviderUID, c.AccessToken, c.RefreshToken, c.ExpiresAt, c.CreatedAt,
	)
	return err
}

func (a *Adapter) GetOAuthConnection(ctx context.Context, tenantID, provider, providerUID string) (*adapter.OAuthConnection, error) {
	c := &adapter.OAuthConnection{}
	err := a.pool.QueryRow(ctx,
		`SELECT id, tenant_id, user_id, provider, provider_uid, access_token, refresh_token, expires_at, created_at
		 FROM oauth_connections WHERE tenant_id=$1 AND provider=$2 AND provider_uid=$3`,
		tenantID, provider, providerUID,
	).Scan(&c.ID, &c.TenantID, &c.UserID, &c.Provider, &c.ProviderUID, &c.AccessToken, &c.RefreshToken, &c.ExpiresAt, &c.CreatedAt)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (a *Adapter) GetOAuthConnectionsByUser(ctx context.Context, tenantID, userID string) ([]*adapter.OAuthConnection, error) {
	rows, err := a.pool.Query(ctx,
		`SELECT id, tenant_id, user_id, provider, provider_uid, access_token, refresh_token, expires_at, created_at
		 FROM oauth_connections WHERE tenant_id=$1 AND user_id=$2`,
		tenantID, userID,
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
	_, err := a.pool.Exec(ctx, `DELETE FROM oauth_connections WHERE tenant_id=$1 AND id=$2`, tenantID, connectionID)
	return err
}

func (a *Adapter) CreateVerificationToken(ctx context.Context, t *adapter.VerificationToken) error {
	_, err := a.pool.Exec(ctx,
		`INSERT INTO verification_tokens (id, tenant_id, user_id, kind, token, expires_at, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		t.ID, t.TenantID, t.UserID, t.Kind, t.Token, t.ExpiresAt, t.CreatedAt,
	)
	return err
}

func (a *Adapter) GetVerificationToken(ctx context.Context, token string) (*adapter.VerificationToken, error) {
	t := &adapter.VerificationToken{}
	err := a.pool.QueryRow(ctx,
		`SELECT id, tenant_id, user_id, kind, token, expires_at, created_at
		 FROM verification_tokens WHERE token=$1`, token,
	).Scan(&t.ID, &t.TenantID, &t.UserID, &t.Kind, &t.Token, &t.ExpiresAt, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	return t, nil
}

func (a *Adapter) DeleteVerificationToken(ctx context.Context, tokenID string) error {
	_, err := a.pool.Exec(ctx, `DELETE FROM verification_tokens WHERE id=$1`, tokenID)
	return err
}

func (a *Adapter) DeleteVerificationTokensByUser(ctx context.Context, tenantID, userID, kind string) error {
	_, err := a.pool.Exec(ctx, `DELETE FROM verification_tokens WHERE tenant_id=$1 AND user_id=$2 AND kind=$3`, tenantID, userID, kind)
	return err
}

func (a *Adapter) CreateWebAuthnCredential(ctx context.Context, c *adapter.WebAuthnCredential) error {
	_, err := a.pool.Exec(ctx,
		`INSERT INTO webauthn_credentials (id, tenant_id, user_id, credential_id, public_key, attestation_type, sign_count, name, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		c.ID, c.TenantID, c.UserID, c.CredentialID, c.PublicKey, c.AttestationType, c.SignCount, c.Name, c.CreatedAt,
	)
	return err
}

func (a *Adapter) GetWebAuthnCredentialsByUser(ctx context.Context, tenantID, userID string) ([]*adapter.WebAuthnCredential, error) {
	rows, err := a.pool.Query(ctx,
		`SELECT id, tenant_id, user_id, credential_id, public_key, attestation_type, sign_count, name, created_at
		 FROM webauthn_credentials WHERE tenant_id=$1 AND user_id=$2`,
		tenantID, userID,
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
	_, err := a.pool.Exec(ctx, `DELETE FROM webauthn_credentials WHERE tenant_id=$1 AND id=$2`, tenantID, credID)
	return err
}

func (a *Adapter) UpdateWebAuthnCredentialSignCount(ctx context.Context, tenantID, credID string, signCount uint32) error {
	_, err := a.pool.Exec(ctx, `UPDATE webauthn_credentials SET sign_count=$1 WHERE tenant_id=$2 AND id=$3`, signCount, tenantID, credID)
	return err
}

func (a *Adapter) scanUser(row pgx.Row) (*adapter.User, error) {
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

func (a *Adapter) scanUserRow(rows pgx.Rows) (*adapter.User, error) {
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

func (a *Adapter) scanTenant(row pgx.Row) (*adapter.Tenant, error) {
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

func (a *Adapter) scanTenantRow(rows pgx.Rows) (*adapter.Tenant, error) {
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

const schema = `
CREATE TABLE IF NOT EXISTS tenants (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    slug       TEXT UNIQUE NOT NULL,
    settings   JSONB NOT NULL DEFAULT '{}',
    metadata   JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS users (
    id            TEXT NOT NULL,
    tenant_id     TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    email         TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    display_name  TEXT NOT NULL DEFAULT '',
    mfa_enabled   BOOLEAN NOT NULL DEFAULT false,
    mfa_secret    TEXT NOT NULL DEFAULT '',
    verified      BOOLEAN NOT NULL DEFAULT false,
    disabled      BOOLEAN NOT NULL DEFAULT false,
    metadata      JSONB NOT NULL DEFAULT '{}',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users (tenant_id, email);

CREATE TABLE IF NOT EXISTS sessions (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL,
    tenant_id  TEXT NOT NULL,
    token      TEXT NOT NULL,
    ip_address TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (tenant_id, user_id);

CREATE TABLE IF NOT EXISTS roles (
    id          TEXT NOT NULL,
    tenant_id   TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_roles_name ON roles (tenant_id, name);

CREATE TABLE IF NOT EXISTS permissions (
    id        TEXT NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name      TEXT NOT NULL,
    resource  TEXT NOT NULL,
    action    TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS user_roles (
    tenant_id TEXT NOT NULL,
    user_id   TEXT NOT NULL,
    role_id   TEXT NOT NULL,
    PRIMARY KEY (tenant_id, user_id, role_id)
);

CREATE TABLE IF NOT EXISTS role_permissions (
    tenant_id     TEXT NOT NULL,
    role_id       TEXT NOT NULL,
    permission_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id         TEXT PRIMARY KEY,
    tenant_id  TEXT NOT NULL,
    user_id    TEXT NOT NULL DEFAULT '',
    action     TEXT NOT NULL,
    resource   TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit_log (tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS oauth_connections (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL,
    user_id       TEXT NOT NULL,
    provider      TEXT NOT NULL,
    provider_uid  TEXT NOT NULL,
    access_token  TEXT NOT NULL DEFAULT '',
    refresh_token TEXT NOT NULL DEFAULT '',
    expires_at    TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_oauth_provider ON oauth_connections (tenant_id, provider, provider_uid);

CREATE TABLE IF NOT EXISTS verification_tokens (
    id         TEXT PRIMARY KEY,
    tenant_id  TEXT NOT NULL,
    user_id    TEXT NOT NULL,
    kind       TEXT NOT NULL,
    token      TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_verification_token ON verification_tokens (token);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id               TEXT PRIMARY KEY,
    tenant_id        TEXT NOT NULL,
    user_id          TEXT NOT NULL,
    credential_id    BYTEA NOT NULL,
    public_key       BYTEA NOT NULL,
    attestation_type TEXT NOT NULL DEFAULT '',
    sign_count       INTEGER NOT NULL DEFAULT 0,
    name             TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
`
