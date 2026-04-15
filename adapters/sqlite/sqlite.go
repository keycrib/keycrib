package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "modernc.org/sqlite"

	"github.com/brandondkong/keymode/pkg/adapter"
)

type Adapter struct {
	db *sql.DB
}

func New(databaseURL string) (*Adapter, error) {
	db, err := sql.Open("sqlite", databaseURL)
	if err != nil {
		return nil, fmt.Errorf("sqlite: open: %w", err)
	}

	// SQLite performance tuning for concurrent access
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		db.Close()
		return nil, fmt.Errorf("sqlite: pragma wal: %w", err)
	}
	if _, err := db.Exec("PRAGMA foreign_keys=ON"); err != nil {
		db.Close()
		return nil, fmt.Errorf("sqlite: pragma fk: %w", err)
	}

	return &Adapter{db: db}, nil
}

func (a *Adapter) Close() error {
	return a.db.Close()
}

func (a *Adapter) Migrate(ctx context.Context) error {
	_, err := a.db.ExecContext(ctx, schema)
	return err
}

// --- Users ---

func (a *Adapter) CreateUser(ctx context.Context, u *adapter.User) error {
	meta, _ := json.Marshal(u.Metadata)
	_, err := a.db.ExecContext(ctx,
		`INSERT INTO users (id, tenant_id, email, password_hash, display_name, mfa_enabled, mfa_secret, verified, disabled, metadata, created_at, updated_at)
		 VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		u.ID, u.TenantID, u.Email, u.PasswordHash, u.DisplayName,
		u.MFAEnabled, u.MFASecret, u.Verified, u.Disabled, string(meta),
		u.CreatedAt.Format(time.RFC3339Nano), u.UpdatedAt.Format(time.RFC3339Nano),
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
		u.Email, u.DisplayName, u.MFAEnabled, u.MFASecret, u.Verified, u.Disabled, string(meta),
		u.UpdatedAt.Format(time.RFC3339Nano), u.TenantID, u.ID,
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

// --- Tenants ---

func (a *Adapter) CreateTenant(ctx context.Context, t *adapter.Tenant) error {
	settings, _ := json.Marshal(t.Settings)
	meta, _ := json.Marshal(t.Metadata)
	_, err := a.db.ExecContext(ctx,
		`INSERT INTO tenants (id, name, slug, settings, metadata, created_at, updated_at)
		 VALUES (?,?,?,?,?,?,?)`,
		t.ID, t.Name, t.Slug, string(settings), string(meta),
		t.CreatedAt.Format(time.RFC3339Nano), t.UpdatedAt.Format(time.RFC3339Nano),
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
		t.Name, t.Slug, string(settings), string(meta),
		t.UpdatedAt.Format(time.RFC3339Nano), t.ID,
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

// --- Sessions ---

func (a *Adapter) CreateSession(ctx context.Context, s *adapter.Session) error {
	_, err := a.db.ExecContext(ctx,
		`INSERT INTO sessions (id, user_id, tenant_id, token, ip_address, user_agent, expires_at, created_at)
		 VALUES (?,?,?,?,?,?,?,?)`,
		s.ID, s.UserID, s.TenantID, s.Token, s.IPAddress, s.UserAgent,
		s.ExpiresAt.Format(time.RFC3339Nano), s.CreatedAt.Format(time.RFC3339Nano),
	)
	return err
}

func (a *Adapter) GetSessionByID(ctx context.Context, sessionID string) (*adapter.Session, error) {
	s := &adapter.Session{}
	var expiresAt, createdAt string
	err := a.db.QueryRowContext(ctx,
		`SELECT id, user_id, tenant_id, token, ip_address, user_agent, expires_at, created_at
		 FROM sessions WHERE id=?`, sessionID,
	).Scan(&s.ID, &s.UserID, &s.TenantID, &s.Token, &s.IPAddress, &s.UserAgent, &expiresAt, &createdAt)
	if err != nil {
		return nil, err
	}
	s.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expiresAt)
	s.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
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

// --- Roles & Permissions ---

func (a *Adapter) CreateRole(ctx context.Context, r *adapter.Role) error {
	_, err := a.db.ExecContext(ctx,
		`INSERT INTO roles (id, tenant_id, name, description, created_at) VALUES (?,?,?,?,?)`,
		r.ID, r.TenantID, r.Name, r.Description, r.CreatedAt.Format(time.RFC3339Nano),
	)
	return err
}

func (a *Adapter) GetRoleByID(ctx context.Context, tenantID, roleID string) (*adapter.Role, error) {
	r := &adapter.Role{}
	var createdAt string
	err := a.db.QueryRowContext(ctx,
		`SELECT id, tenant_id, name, description, created_at FROM roles WHERE tenant_id=? AND id=?`,
		tenantID, roleID,
	).Scan(&r.ID, &r.TenantID, &r.Name, &r.Description, &createdAt)
	if err != nil {
		return nil, err
	}
	r.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
	return r, nil
}

func (a *Adapter) GetRoleByName(ctx context.Context, tenantID, name string) (*adapter.Role, error) {
	r := &adapter.Role{}
	var createdAt string
	err := a.db.QueryRowContext(ctx,
		`SELECT id, tenant_id, name, description, created_at FROM roles WHERE tenant_id=? AND name=?`,
		tenantID, name,
	).Scan(&r.ID, &r.TenantID, &r.Name, &r.Description, &createdAt)
	if err != nil {
		return nil, err
	}
	r.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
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
		var createdAt string
		if err := rows.Scan(&r.ID, &r.TenantID, &r.Name, &r.Description, &createdAt); err != nil {
			return nil, err
		}
		r.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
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
		`INSERT OR IGNORE INTO user_roles (tenant_id, user_id, role_id) VALUES (?,?,?)`,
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
		`INSERT OR IGNORE INTO role_permissions (tenant_id, role_id, permission_id) VALUES (?,?,?)`,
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

// --- Audit ---

func (a *Adapter) LogAudit(ctx context.Context, e *adapter.AuditEntry) error {
	_, err := a.db.ExecContext(ctx,
		`INSERT INTO audit_log (id, tenant_id, user_id, action, resource, detail, ip_address, created_at)
		 VALUES (?,?,?,?,?,?,?,?)`,
		e.ID, e.TenantID, e.UserID, e.Action, e.Resource, e.Detail, e.IPAddress,
		e.CreatedAt.Format(time.RFC3339Nano),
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
		var createdAt string
		if err := rows.Scan(&e.ID, &e.TenantID, &e.UserID, &e.Action, &e.Resource, &e.Detail, &e.IPAddress, &createdAt); err != nil {
			return nil, err
		}
		e.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// --- Scanners ---

func (a *Adapter) scanUser(row *sql.Row) (*adapter.User, error) {
	u := &adapter.User{}
	var meta, createdAt, updatedAt string
	err := row.Scan(&u.ID, &u.TenantID, &u.Email, &u.PasswordHash, &u.DisplayName,
		&u.MFAEnabled, &u.MFASecret, &u.Verified, &u.Disabled, &meta,
		&createdAt, &updatedAt)
	if err != nil {
		return nil, err
	}
	if meta != "" {
		json.Unmarshal([]byte(meta), &u.Metadata)
	}
	u.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
	u.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedAt)
	return u, nil
}

func (a *Adapter) scanUserRows(rows *sql.Rows) (*adapter.User, error) {
	u := &adapter.User{}
	var meta, createdAt, updatedAt string
	err := rows.Scan(&u.ID, &u.TenantID, &u.Email, &u.PasswordHash, &u.DisplayName,
		&u.MFAEnabled, &u.MFASecret, &u.Verified, &u.Disabled, &meta,
		&createdAt, &updatedAt)
	if err != nil {
		return nil, err
	}
	if meta != "" {
		json.Unmarshal([]byte(meta), &u.Metadata)
	}
	u.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
	u.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedAt)
	return u, nil
}

func (a *Adapter) scanTenant(row *sql.Row) (*adapter.Tenant, error) {
	t := &adapter.Tenant{}
	var settings, meta, createdAt, updatedAt string
	err := row.Scan(&t.ID, &t.Name, &t.Slug, &settings, &meta, &createdAt, &updatedAt)
	if err != nil {
		return nil, err
	}
	if settings != "" {
		json.Unmarshal([]byte(settings), &t.Settings)
	}
	if meta != "" {
		json.Unmarshal([]byte(meta), &t.Metadata)
	}
	t.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
	t.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedAt)
	return t, nil
}

func (a *Adapter) scanTenantRows(rows *sql.Rows) (*adapter.Tenant, error) {
	t := &adapter.Tenant{}
	var settings, meta, createdAt, updatedAt string
	err := rows.Scan(&t.ID, &t.Name, &t.Slug, &settings, &meta, &createdAt, &updatedAt)
	if err != nil {
		return nil, err
	}
	if settings != "" {
		json.Unmarshal([]byte(settings), &t.Settings)
	}
	if meta != "" {
		json.Unmarshal([]byte(meta), &t.Metadata)
	}
	t.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
	t.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedAt)
	return t, nil
}

// --- Schema ---

const schema = `
CREATE TABLE IF NOT EXISTS tenants (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    slug       TEXT UNIQUE NOT NULL,
    settings   TEXT NOT NULL DEFAULT '{}',
    metadata   TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id            TEXT NOT NULL,
    tenant_id     TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    email         TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    display_name  TEXT NOT NULL DEFAULT '',
    mfa_enabled   INTEGER NOT NULL DEFAULT 0,
    mfa_secret    TEXT NOT NULL DEFAULT '',
    verified      INTEGER NOT NULL DEFAULT 0,
    disabled      INTEGER NOT NULL DEFAULT 0,
    metadata      TEXT NOT NULL DEFAULT '{}',
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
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
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (tenant_id, user_id);

CREATE TABLE IF NOT EXISTS roles (
    id          TEXT NOT NULL,
    tenant_id   TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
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
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit_log (tenant_id, created_at);
`
