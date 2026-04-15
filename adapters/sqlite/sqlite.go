package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "modernc.org/sqlite"

	"github.com/keycrib/keycrib/pkg/adapter"
)

type Adapter struct {
	db     *sql.DB
	tables adapter.TableNames
}

func New(databaseURL, tablePrefix string) (*Adapter, error) {
	db, err := sql.Open("sqlite", databaseURL)
	if err != nil {
		return nil, fmt.Errorf("sqlite: open: %w", err)
	}

	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		db.Close()
		return nil, fmt.Errorf("sqlite: pragma wal: %w", err)
	}
	if _, err := db.Exec("PRAGMA foreign_keys=ON"); err != nil {
		db.Close()
		return nil, fmt.Errorf("sqlite: pragma fk: %w", err)
	}

	return &Adapter{db: db, tables: adapter.NewTableNames(tablePrefix)}, nil
}

func (a *Adapter) Close() error {
	return a.db.Close()
}

func (a *Adapter) Migrate(ctx context.Context) error {
	_, err := a.db.ExecContext(ctx, a.buildSchema())
	return err
}


func (a *Adapter) CreateUser(ctx context.Context, u *adapter.User) error {
	meta, _ := json.Marshal(u.Metadata)
	_, err := a.db.ExecContext(ctx,
		fmt.Sprintf(`INSERT INTO %s (id, tenant_id, email, password_hash, display_name, mfa_enabled, mfa_secret, verified, disabled, metadata, created_at, updated_at)
		 VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`, a.tables.Users),
		u.ID, u.TenantID, u.Email, u.PasswordHash, u.DisplayName,
		u.MFAEnabled, u.MFASecret, u.Verified, u.Disabled, string(meta),
		u.CreatedAt.Format(time.RFC3339Nano), u.UpdatedAt.Format(time.RFC3339Nano),
	)
	return err
}

func (a *Adapter) GetUserByID(ctx context.Context, tenantID, userID string) (*adapter.User, error) {
	return a.scanUser(a.db.QueryRowContext(ctx,
		fmt.Sprintf(`SELECT id, tenant_id, email, password_hash, display_name, mfa_enabled, mfa_secret, verified, disabled, metadata, created_at, updated_at
		 FROM %s WHERE tenant_id=? AND id=?`, a.tables.Users), tenantID, userID))
}

func (a *Adapter) GetUserByEmail(ctx context.Context, tenantID, email string) (*adapter.User, error) {
	return a.scanUser(a.db.QueryRowContext(ctx,
		fmt.Sprintf(`SELECT id, tenant_id, email, password_hash, display_name, mfa_enabled, mfa_secret, verified, disabled, metadata, created_at, updated_at
		 FROM %s WHERE tenant_id=? AND email=?`, a.tables.Users), tenantID, email))
}

func (a *Adapter) UpdateUser(ctx context.Context, u *adapter.User) error {
	meta, _ := json.Marshal(u.Metadata)
	_, err := a.db.ExecContext(ctx,
		fmt.Sprintf(`UPDATE %s SET email=?, display_name=?, mfa_enabled=?, mfa_secret=?, verified=?, disabled=?, metadata=?, updated_at=?
		 WHERE tenant_id=? AND id=?`, a.tables.Users),
		u.Email, u.DisplayName, u.MFAEnabled, u.MFASecret, u.Verified, u.Disabled, string(meta),
		u.UpdatedAt.Format(time.RFC3339Nano), u.TenantID, u.ID,
	)
	return err
}

func (a *Adapter) DeleteUser(ctx context.Context, tenantID, userID string) error {
	_, err := a.db.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE tenant_id=? AND id=?`, a.tables.Users), tenantID, userID)
	return err
}

func (a *Adapter) ListUsers(ctx context.Context, q adapter.UserQuery) ([]*adapter.User, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 100
	}
	rows, err := a.db.QueryContext(ctx,
		fmt.Sprintf(`SELECT id, tenant_id, email, password_hash, display_name, mfa_enabled, mfa_secret, verified, disabled, metadata, created_at, updated_at
		 FROM %s WHERE tenant_id=? ORDER BY created_at DESC LIMIT ? OFFSET ?`, a.tables.Users),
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
		fmt.Sprintf(`INSERT INTO %s (id, name, slug, settings, metadata, created_at, updated_at)
		 VALUES (?,?,?,?,?,?,?)`, a.tables.Tenants),
		t.ID, t.Name, t.Slug, string(settings), string(meta),
		t.CreatedAt.Format(time.RFC3339Nano), t.UpdatedAt.Format(time.RFC3339Nano),
	)
	return err
}

func (a *Adapter) GetTenantByID(ctx context.Context, tenantID string) (*adapter.Tenant, error) {
	return a.scanTenant(a.db.QueryRowContext(ctx,
		fmt.Sprintf(`SELECT id, name, slug, settings, metadata, created_at, updated_at FROM %s WHERE id=?`, a.tables.Tenants), tenantID))
}

func (a *Adapter) GetTenantBySlug(ctx context.Context, slug string) (*adapter.Tenant, error) {
	return a.scanTenant(a.db.QueryRowContext(ctx,
		fmt.Sprintf(`SELECT id, name, slug, settings, metadata, created_at, updated_at FROM %s WHERE slug=?`, a.tables.Tenants), slug))
}

func (a *Adapter) UpdateTenant(ctx context.Context, t *adapter.Tenant) error {
	settings, _ := json.Marshal(t.Settings)
	meta, _ := json.Marshal(t.Metadata)
	_, err := a.db.ExecContext(ctx,
		fmt.Sprintf(`UPDATE %s SET name=?, slug=?, settings=?, metadata=?, updated_at=? WHERE id=?`, a.tables.Tenants),
		t.Name, t.Slug, string(settings), string(meta),
		t.UpdatedAt.Format(time.RFC3339Nano), t.ID,
	)
	return err
}

func (a *Adapter) DeleteTenant(ctx context.Context, tenantID string) error {
	_, err := a.db.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE id=?`, a.tables.Tenants), tenantID)
	return err
}

func (a *Adapter) ListTenants(ctx context.Context, limit, offset int) ([]*adapter.Tenant, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := a.db.QueryContext(ctx,
		fmt.Sprintf(`SELECT id, name, slug, settings, metadata, created_at, updated_at FROM %s ORDER BY created_at DESC LIMIT ? OFFSET ?`, a.tables.Tenants),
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
		fmt.Sprintf(`INSERT INTO %s (id, user_id, tenant_id, token, ip_address, user_agent, expires_at, created_at)
		 VALUES (?,?,?,?,?,?,?,?)`, a.tables.Sessions),
		s.ID, s.UserID, s.TenantID, s.Token, s.IPAddress, s.UserAgent,
		s.ExpiresAt.Format(time.RFC3339Nano), s.CreatedAt.Format(time.RFC3339Nano),
	)
	return err
}

func (a *Adapter) GetSessionByID(ctx context.Context, sessionID string) (*adapter.Session, error) {
	s := &adapter.Session{}
	var expiresAt, createdAt string
	err := a.db.QueryRowContext(ctx,
		fmt.Sprintf(`SELECT id, user_id, tenant_id, token, ip_address, user_agent, expires_at, created_at
		 FROM %s WHERE id=?`, a.tables.Sessions), sessionID,
	).Scan(&s.ID, &s.UserID, &s.TenantID, &s.Token, &s.IPAddress, &s.UserAgent, &expiresAt, &createdAt)
	if err != nil {
		return nil, err
	}
	s.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expiresAt)
	s.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
	return s, nil
}

func (a *Adapter) DeleteSession(ctx context.Context, sessionID string) error {
	_, err := a.db.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE id=?`, a.tables.Sessions), sessionID)
	return err
}

func (a *Adapter) DeleteUserSessions(ctx context.Context, tenantID, userID string) error {
	_, err := a.db.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE tenant_id=? AND user_id=?`, a.tables.Sessions), tenantID, userID)
	return err
}


func (a *Adapter) CreateRole(ctx context.Context, r *adapter.Role) error {
	_, err := a.db.ExecContext(ctx,
		fmt.Sprintf(`INSERT INTO %s (id, tenant_id, name, description, created_at) VALUES (?,?,?,?,?)`, a.tables.Roles),
		r.ID, r.TenantID, r.Name, r.Description, r.CreatedAt.Format(time.RFC3339Nano),
	)
	return err
}

func (a *Adapter) GetRoleByID(ctx context.Context, tenantID, roleID string) (*adapter.Role, error) {
	r := &adapter.Role{}
	var createdAt string
	err := a.db.QueryRowContext(ctx,
		fmt.Sprintf(`SELECT id, tenant_id, name, description, created_at FROM %s WHERE tenant_id=? AND id=?`, a.tables.Roles),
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
		fmt.Sprintf(`SELECT id, tenant_id, name, description, created_at FROM %s WHERE tenant_id=? AND name=?`, a.tables.Roles),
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
		fmt.Sprintf(`SELECT id, tenant_id, name, description, created_at FROM %s WHERE tenant_id=? ORDER BY name`, a.tables.Roles), tenantID)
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
	_, err := a.db.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE tenant_id=? AND id=?`, a.tables.Roles), tenantID, roleID)
	return err
}

func (a *Adapter) AssignRoleToUser(ctx context.Context, tenantID, userID, roleID string) error {
	_, err := a.db.ExecContext(ctx,
		fmt.Sprintf(`INSERT OR IGNORE INTO %s (tenant_id, user_id, role_id) VALUES (?,?,?)`, a.tables.UserRoles),
		tenantID, userID, roleID,
	)
	return err
}

func (a *Adapter) RemoveRoleFromUser(ctx context.Context, tenantID, userID, roleID string) error {
	_, err := a.db.ExecContext(ctx,
		fmt.Sprintf(`DELETE FROM %s WHERE tenant_id=? AND user_id=? AND role_id=?`, a.tables.UserRoles),
		tenantID, userID, roleID,
	)
	return err
}

func (a *Adapter) CreatePermission(ctx context.Context, p *adapter.Permission) error {
	_, err := a.db.ExecContext(ctx,
		fmt.Sprintf(`INSERT INTO %s (id, tenant_id, name, resource, action) VALUES (?,?,?,?,?)`, a.tables.Permissions),
		p.ID, p.TenantID, p.Name, p.Resource, p.Action,
	)
	return err
}

func (a *Adapter) ListPermissions(ctx context.Context, tenantID string) ([]*adapter.Permission, error) {
	rows, err := a.db.QueryContext(ctx,
		fmt.Sprintf(`SELECT id, tenant_id, name, resource, action FROM %s WHERE tenant_id=? ORDER BY name`, a.tables.Permissions), tenantID)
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
		fmt.Sprintf(`INSERT OR IGNORE INTO %s (tenant_id, role_id, permission_id) VALUES (?,?,?)`, a.tables.RolePermissions),
		tenantID, roleID, permID,
	)
	return err
}

func (a *Adapter) RemovePermissionFromRole(ctx context.Context, tenantID, roleID, permID string) error {
	_, err := a.db.ExecContext(ctx,
		fmt.Sprintf(`DELETE FROM %s WHERE tenant_id=? AND role_id=? AND permission_id=?`, a.tables.RolePermissions),
		tenantID, roleID, permID,
	)
	return err
}


func (a *Adapter) LogAudit(ctx context.Context, e *adapter.AuditEntry) error {
	_, err := a.db.ExecContext(ctx,
		fmt.Sprintf(`INSERT INTO %s (id, tenant_id, user_id, action, resource, detail, ip_address, created_at)
		 VALUES (?,?,?,?,?,?,?,?)`, a.tables.AuditLog),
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
		fmt.Sprintf(`SELECT id, tenant_id, user_id, action, resource, detail, ip_address, created_at
		 FROM %s WHERE tenant_id=? ORDER BY created_at DESC LIMIT ? OFFSET ?`, a.tables.AuditLog),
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


func (a *Adapter) CreateOAuthConnection(ctx context.Context, c *adapter.OAuthConnection) error {
	_, err := a.db.ExecContext(ctx,
		fmt.Sprintf(`INSERT INTO %s (id, tenant_id, user_id, provider, provider_uid, access_token, refresh_token, expires_at, created_at)
		 VALUES (?,?,?,?,?,?,?,?,?)`, a.tables.OAuthConnections),
		c.ID, c.TenantID, c.UserID, c.Provider, c.ProviderUID, c.AccessToken, c.RefreshToken,
		c.ExpiresAt.Format(time.RFC3339Nano), c.CreatedAt.Format(time.RFC3339Nano),
	)
	return err
}

func (a *Adapter) GetOAuthConnection(ctx context.Context, tenantID, provider, providerUID string) (*adapter.OAuthConnection, error) {
	c := &adapter.OAuthConnection{}
	var expiresAt, createdAt string
	err := a.db.QueryRowContext(ctx,
		fmt.Sprintf(`SELECT id, tenant_id, user_id, provider, provider_uid, access_token, refresh_token, expires_at, created_at
		 FROM %s WHERE tenant_id=? AND provider=? AND provider_uid=?`, a.tables.OAuthConnections),
		tenantID, provider, providerUID,
	).Scan(&c.ID, &c.TenantID, &c.UserID, &c.Provider, &c.ProviderUID, &c.AccessToken, &c.RefreshToken, &expiresAt, &createdAt)
	if err != nil {
		return nil, err
	}
	c.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expiresAt)
	c.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
	return c, nil
}

func (a *Adapter) GetOAuthConnectionsByUser(ctx context.Context, tenantID, userID string) ([]*adapter.OAuthConnection, error) {
	rows, err := a.db.QueryContext(ctx,
		fmt.Sprintf(`SELECT id, tenant_id, user_id, provider, provider_uid, access_token, refresh_token, expires_at, created_at
		 FROM %s WHERE tenant_id=? AND user_id=?`, a.tables.OAuthConnections), tenantID, userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var conns []*adapter.OAuthConnection
	for rows.Next() {
		c := &adapter.OAuthConnection{}
		var expiresAt, createdAt string
		if err := rows.Scan(&c.ID, &c.TenantID, &c.UserID, &c.Provider, &c.ProviderUID, &c.AccessToken, &c.RefreshToken, &expiresAt, &createdAt); err != nil {
			return nil, err
		}
		c.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expiresAt)
		c.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
		conns = append(conns, c)
	}
	return conns, rows.Err()
}

func (a *Adapter) DeleteOAuthConnection(ctx context.Context, tenantID, connectionID string) error {
	_, err := a.db.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE tenant_id=? AND id=?`, a.tables.OAuthConnections), tenantID, connectionID)
	return err
}


func (a *Adapter) CreateVerificationToken(ctx context.Context, t *adapter.VerificationToken) error {
	_, err := a.db.ExecContext(ctx,
		fmt.Sprintf(`INSERT INTO %s (id, tenant_id, user_id, kind, token, expires_at, created_at)
		 VALUES (?,?,?,?,?,?,?)`, a.tables.VerificationTokens),
		t.ID, t.TenantID, t.UserID, t.Kind, t.Token,
		t.ExpiresAt.Format(time.RFC3339Nano), t.CreatedAt.Format(time.RFC3339Nano),
	)
	return err
}

func (a *Adapter) GetVerificationToken(ctx context.Context, token string) (*adapter.VerificationToken, error) {
	t := &adapter.VerificationToken{}
	var expiresAt, createdAt string
	err := a.db.QueryRowContext(ctx,
		fmt.Sprintf(`SELECT id, tenant_id, user_id, kind, token, expires_at, created_at
		 FROM %s WHERE token=?`, a.tables.VerificationTokens), token,
	).Scan(&t.ID, &t.TenantID, &t.UserID, &t.Kind, &t.Token, &expiresAt, &createdAt)
	if err != nil {
		return nil, err
	}
	t.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expiresAt)
	t.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
	return t, nil
}

func (a *Adapter) DeleteVerificationToken(ctx context.Context, tokenID string) error {
	_, err := a.db.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE id=?`, a.tables.VerificationTokens), tokenID)
	return err
}

func (a *Adapter) DeleteVerificationTokensByUser(ctx context.Context, tenantID, userID, kind string) error {
	_, err := a.db.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE tenant_id=? AND user_id=? AND kind=?`, a.tables.VerificationTokens), tenantID, userID, kind)
	return err
}


func (a *Adapter) CreateWebAuthnCredential(ctx context.Context, c *adapter.WebAuthnCredential) error {
	_, err := a.db.ExecContext(ctx,
		fmt.Sprintf(`INSERT INTO %s (id, tenant_id, user_id, credential_id, public_key, attestation_type, sign_count, name, created_at)
		 VALUES (?,?,?,?,?,?,?,?,?)`, a.tables.WebAuthnCredentials),
		c.ID, c.TenantID, c.UserID, c.CredentialID, c.PublicKey, c.AttestationType, c.SignCount, c.Name,
		c.CreatedAt.Format(time.RFC3339Nano),
	)
	return err
}

func (a *Adapter) GetWebAuthnCredentialsByUser(ctx context.Context, tenantID, userID string) ([]*adapter.WebAuthnCredential, error) {
	rows, err := a.db.QueryContext(ctx,
		fmt.Sprintf(`SELECT id, tenant_id, user_id, credential_id, public_key, attestation_type, sign_count, name, created_at
		 FROM %s WHERE tenant_id=? AND user_id=?`, a.tables.WebAuthnCredentials), tenantID, userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var creds []*adapter.WebAuthnCredential
	for rows.Next() {
		c := &adapter.WebAuthnCredential{}
		var createdAt string
		if err := rows.Scan(&c.ID, &c.TenantID, &c.UserID, &c.CredentialID, &c.PublicKey, &c.AttestationType, &c.SignCount, &c.Name, &createdAt); err != nil {
			return nil, err
		}
		c.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
		creds = append(creds, c)
	}
	return creds, rows.Err()
}

func (a *Adapter) DeleteWebAuthnCredential(ctx context.Context, tenantID, credID string) error {
	_, err := a.db.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE tenant_id=? AND id=?`, a.tables.WebAuthnCredentials), tenantID, credID)
	return err
}

func (a *Adapter) UpdateWebAuthnCredentialSignCount(ctx context.Context, tenantID, credID string, signCount uint32) error {
	_, err := a.db.ExecContext(ctx, fmt.Sprintf(`UPDATE %s SET sign_count=? WHERE tenant_id=? AND id=?`, a.tables.WebAuthnCredentials), signCount, tenantID, credID)
	return err
}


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
		if err := json.Unmarshal([]byte(meta), &u.Metadata); err != nil {
			return nil, err
		}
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
		if err := json.Unmarshal([]byte(meta), &u.Metadata); err != nil {
			return nil, err
		}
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
		if err := json.Unmarshal([]byte(settings), &t.Settings); err != nil {
			return nil, err
		}
	}
	if meta != "" {
		if err := json.Unmarshal([]byte(meta), &t.Metadata); err != nil {
			return nil, err
		}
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
		if err := json.Unmarshal([]byte(settings), &t.Settings); err != nil {
			return nil, err
		}
	}
	if meta != "" {
		if err := json.Unmarshal([]byte(meta), &t.Metadata); err != nil {
			return nil, err
		}
	}
	t.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
	t.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedAt)
	return t, nil
}


func (a *Adapter) buildSchema() string {
	t := a.tables
	return fmt.Sprintf(`
CREATE TABLE IF NOT EXISTS %s (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    slug       TEXT UNIQUE NOT NULL,
    settings   TEXT NOT NULL DEFAULT '{}',
    metadata   TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS %s (
    id            TEXT NOT NULL,
    tenant_id     TEXT NOT NULL REFERENCES %s(id) ON DELETE CASCADE,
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
CREATE UNIQUE INDEX IF NOT EXISTS idx_%s_email ON %s (tenant_id, email);

CREATE TABLE IF NOT EXISTS %s (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL,
    tenant_id  TEXT NOT NULL,
    token      TEXT NOT NULL,
    ip_address TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_%s_user ON %s (tenant_id, user_id);

CREATE TABLE IF NOT EXISTS %s (
    id          TEXT NOT NULL,
    tenant_id   TEXT NOT NULL REFERENCES %s(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_%s_name ON %s (tenant_id, name);

CREATE TABLE IF NOT EXISTS %s (
    id        TEXT NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES %s(id) ON DELETE CASCADE,
    name      TEXT NOT NULL,
    resource  TEXT NOT NULL,
    action    TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS %s (
    tenant_id TEXT NOT NULL,
    user_id   TEXT NOT NULL,
    role_id   TEXT NOT NULL,
    PRIMARY KEY (tenant_id, user_id, role_id)
);

CREATE TABLE IF NOT EXISTS %s (
    tenant_id     TEXT NOT NULL,
    role_id       TEXT NOT NULL,
    permission_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS %s (
    id         TEXT PRIMARY KEY,
    tenant_id  TEXT NOT NULL,
    user_id    TEXT NOT NULL DEFAULT '',
    action     TEXT NOT NULL,
    resource   TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_%s_tenant ON %s (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS %s (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL,
    user_id       TEXT NOT NULL,
    provider      TEXT NOT NULL,
    provider_uid  TEXT NOT NULL,
    access_token  TEXT NOT NULL DEFAULT '',
    refresh_token TEXT NOT NULL DEFAULT '',
    expires_at    TEXT NOT NULL,
    created_at    TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_%s_provider ON %s (tenant_id, provider, provider_uid);

CREATE TABLE IF NOT EXISTS %s (
    id         TEXT PRIMARY KEY,
    tenant_id  TEXT NOT NULL,
    user_id    TEXT NOT NULL,
    kind       TEXT NOT NULL,
    token      TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_%s_token ON %s (token);

CREATE TABLE IF NOT EXISTS %s (
    id               TEXT PRIMARY KEY,
    tenant_id        TEXT NOT NULL,
    user_id          TEXT NOT NULL,
    credential_id    BLOB NOT NULL,
    public_key       BLOB NOT NULL,
    attestation_type TEXT NOT NULL DEFAULT '',
    sign_count       INTEGER NOT NULL DEFAULT 0,
    name             TEXT NOT NULL DEFAULT '',
    created_at       TEXT NOT NULL
);
`,
		t.Tenants,
		t.Users, t.Tenants,
		t.Users, t.Users,
		t.Sessions,
		t.Sessions, t.Sessions,
		t.Roles, t.Tenants,
		t.Roles, t.Roles,
		t.Permissions, t.Tenants,
		t.UserRoles,
		t.RolePermissions,
		t.AuditLog,
		t.AuditLog, t.AuditLog,
		t.OAuthConnections,
		t.OAuthConnections, t.OAuthConnections,
		t.VerificationTokens,
		t.VerificationTokens, t.VerificationTokens,
		t.WebAuthnCredentials,
	)
}
