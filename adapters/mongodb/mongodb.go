package mongodb

import (
	"context"
	"fmt"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/keycrib/keycrib/pkg/adapter"
)

type Adapter struct {
	client *mongo.Client
	db     *mongo.Database
	tables adapter.TableNames
}

var _ adapter.StorageAdapter = (*Adapter)(nil)

func New(uri, dbName, tablePrefix string) (*Adapter, error) {
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		return nil, fmt.Errorf("mongodb: connect: %w", err)
	}
	return &Adapter{client: client, db: client.Database(dbName), tables: adapter.NewTableNames(tablePrefix)}, nil
}

func (a *Adapter) Close() error {
	return a.client.Disconnect(context.Background())
}

func (a *Adapter) col(name string) *mongo.Collection {
	return a.db.Collection(name)
}

func (a *Adapter) Migrate(ctx context.Context) error {
	t := a.tables
	indexes := map[string][]mongo.IndexModel{
		t.Users: {
			{Keys: bson.D{{Key: "tenant_id", Value: 1}, {Key: "email", Value: 1}}, Options: options.Index().SetUnique(true)},
			{Keys: bson.D{{Key: "tenant_id", Value: 1}, {Key: "id", Value: 1}}, Options: options.Index().SetUnique(true)},
		},
		t.Tenants: {
			{Keys: bson.D{{Key: "slug", Value: 1}}, Options: options.Index().SetUnique(true)},
		},
		t.Sessions: {
			{Keys: bson.D{{Key: "tenant_id", Value: 1}, {Key: "user_id", Value: 1}}},
		},
		t.Roles: {
			{Keys: bson.D{{Key: "tenant_id", Value: 1}, {Key: "id", Value: 1}}, Options: options.Index().SetUnique(true)},
			{Keys: bson.D{{Key: "tenant_id", Value: 1}, {Key: "name", Value: 1}}, Options: options.Index().SetUnique(true)},
		},
		t.Permissions: {
			{Keys: bson.D{{Key: "tenant_id", Value: 1}, {Key: "id", Value: 1}}, Options: options.Index().SetUnique(true)},
		},
		t.UserRoles: {
			{Keys: bson.D{{Key: "tenant_id", Value: 1}, {Key: "user_id", Value: 1}, {Key: "role_id", Value: 1}}, Options: options.Index().SetUnique(true)},
		},
		t.RolePermissions: {
			{Keys: bson.D{{Key: "tenant_id", Value: 1}, {Key: "role_id", Value: 1}, {Key: "permission_id", Value: 1}}, Options: options.Index().SetUnique(true)},
		},
		t.OAuthConnections: {
			{Keys: bson.D{{Key: "tenant_id", Value: 1}, {Key: "provider", Value: 1}, {Key: "provider_uid", Value: 1}}, Options: options.Index().SetUnique(true)},
			{Keys: bson.D{{Key: "tenant_id", Value: 1}, {Key: "user_id", Value: 1}}},
		},
		t.VerificationTokens: {
			{Keys: bson.D{{Key: "token", Value: 1}}, Options: options.Index().SetUnique(true)},
		},
		t.WebAuthnCredentials: {
			{Keys: bson.D{{Key: "tenant_id", Value: 1}, {Key: "user_id", Value: 1}}},
			{Keys: bson.D{{Key: "tenant_id", Value: 1}, {Key: "id", Value: 1}}, Options: options.Index().SetUnique(true)},
		},
		t.AuditLog: {
			{Keys: bson.D{{Key: "tenant_id", Value: 1}, {Key: "created_at", Value: -1}}},
		},
	}

	for col, models := range indexes {
		if _, err := a.col(col).Indexes().CreateMany(ctx, models); err != nil {
			return fmt.Errorf("mongodb: create indexes for %s: %w", col, err)
		}
	}
	return nil
}

// --- Users ---

func (a *Adapter) CreateUser(ctx context.Context, u *adapter.User) error {
	_, err := a.col(a.tables.Users).InsertOne(ctx, userToDoc(u))
	return err
}

func (a *Adapter) GetUserByID(ctx context.Context, tenantID, userID string) (*adapter.User, error) {
	return a.findOneUser(ctx, bson.M{"tenant_id": tenantID, "id": userID})
}

func (a *Adapter) GetUserByEmail(ctx context.Context, tenantID, email string) (*adapter.User, error) {
	return a.findOneUser(ctx, bson.M{"tenant_id": tenantID, "email": email})
}

func (a *Adapter) UpdateUser(ctx context.Context, u *adapter.User) error {
	_, err := a.col(a.tables.Users).ReplaceOne(ctx, bson.M{"tenant_id": u.TenantID, "id": u.ID}, userToDoc(u))
	return err
}

func (a *Adapter) DeleteUser(ctx context.Context, tenantID, userID string) error {
	_, err := a.col(a.tables.Users).DeleteOne(ctx, bson.M{"tenant_id": tenantID, "id": userID})
	return err
}

func (a *Adapter) ListUsers(ctx context.Context, q adapter.UserQuery) ([]*adapter.User, error) {
	limit := int64(q.Limit)
	if limit <= 0 {
		limit = 100
	}
	filter := bson.M{"tenant_id": q.TenantID}
	if q.Email != "" {
		filter["email"] = q.Email
	}

	opts := options.Find().SetLimit(limit).SetSkip(int64(q.Offset)).SetSort(bson.D{{Key: "created_at", Value: -1}})
	cursor, err := a.col(a.tables.Users).Find(ctx, filter, opts)
	if err != nil {
		return nil, err
	}
	defer cursor.Close(ctx)

	var users []*adapter.User
	for cursor.Next(ctx) {
		u, err := decodeUser(cursor)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, cursor.Err()
}

func (a *Adapter) findOneUser(ctx context.Context, filter bson.M) (*adapter.User, error) {
	result := a.col(a.tables.Users).FindOne(ctx, filter)
	if err := result.Err(); err != nil {
		return nil, err
	}
	var doc bson.M
	if err := result.Decode(&doc); err != nil {
		return nil, err
	}
	return docToUser(doc), nil
}

func userToDoc(u *adapter.User) bson.M {
	return bson.M{
		"id":            u.ID,
		"tenant_id":     u.TenantID,
		"email":         u.Email,
		"password_hash": u.PasswordHash,
		"display_name":  u.DisplayName,
		"mfa_enabled":   u.MFAEnabled,
		"mfa_secret":    u.MFASecret,
		"verified":      u.Verified,
		"disabled":      u.Disabled,
		"metadata":      u.Metadata,
		"created_at":    u.CreatedAt,
		"updated_at":    u.UpdatedAt,
	}
}

func docToUser(d bson.M) *adapter.User {
	u := &adapter.User{
		ID:           str(d, "id"),
		TenantID:     str(d, "tenant_id"),
		Email:        str(d, "email"),
		PasswordHash: str(d, "password_hash"),
		DisplayName:  str(d, "display_name"),
		MFAEnabled:   boolean(d, "mfa_enabled"),
		MFASecret:    str(d, "mfa_secret"),
		Verified:     boolean(d, "verified"),
		Disabled:     boolean(d, "disabled"),
		CreatedAt:    ts(d, "created_at"),
		UpdatedAt:    ts(d, "updated_at"),
	}
	if m, ok := d["metadata"].(bson.M); ok {
		u.Metadata = make(map[string]string, len(m))
		for k, v := range m {
			u.Metadata[k] = fmt.Sprint(v)
		}
	}
	return u
}

func decodeUser(cursor *mongo.Cursor) (*adapter.User, error) {
	var doc bson.M
	if err := cursor.Decode(&doc); err != nil {
		return nil, err
	}
	return docToUser(doc), nil
}

// --- Tenants ---

func (a *Adapter) CreateTenant(ctx context.Context, t *adapter.Tenant) error {
	_, err := a.col(a.tables.Tenants).InsertOne(ctx, tenantToDoc(t))
	return err
}

func (a *Adapter) GetTenantByID(ctx context.Context, tenantID string) (*adapter.Tenant, error) {
	return a.findOneTenant(ctx, bson.M{"id": tenantID})
}

func (a *Adapter) GetTenantBySlug(ctx context.Context, slug string) (*adapter.Tenant, error) {
	return a.findOneTenant(ctx, bson.M{"slug": slug})
}

func (a *Adapter) UpdateTenant(ctx context.Context, t *adapter.Tenant) error {
	_, err := a.col(a.tables.Tenants).ReplaceOne(ctx, bson.M{"id": t.ID}, tenantToDoc(t))
	return err
}

func (a *Adapter) DeleteTenant(ctx context.Context, tenantID string) error {
	_, err := a.col(a.tables.Tenants).DeleteOne(ctx, bson.M{"id": tenantID})
	return err
}

func (a *Adapter) ListTenants(ctx context.Context, limit, offset int) ([]*adapter.Tenant, error) {
	if limit <= 0 {
		limit = 100
	}
	opts := options.Find().SetLimit(int64(limit)).SetSkip(int64(offset)).SetSort(bson.D{{Key: "created_at", Value: -1}})
	cursor, err := a.col(a.tables.Tenants).Find(ctx, bson.M{}, opts)
	if err != nil {
		return nil, err
	}
	defer cursor.Close(ctx)

	var tenants []*adapter.Tenant
	for cursor.Next(ctx) {
		var doc bson.M
		if err := cursor.Decode(&doc); err != nil {
			return nil, err
		}
		tenants = append(tenants, docToTenant(doc))
	}
	return tenants, cursor.Err()
}

func (a *Adapter) findOneTenant(ctx context.Context, filter bson.M) (*adapter.Tenant, error) {
	result := a.col(a.tables.Tenants).FindOne(ctx, filter)
	if err := result.Err(); err != nil {
		return nil, err
	}
	var doc bson.M
	if err := result.Decode(&doc); err != nil {
		return nil, err
	}
	return docToTenant(doc), nil
}

func tenantToDoc(t *adapter.Tenant) bson.M {
	return bson.M{
		"id":   t.ID,
		"name": t.Name,
		"slug": t.Slug,
		"settings": bson.M{
			"mfa_required":              t.Settings.MFARequired,
			"allowed_mfa_methods":       t.Settings.AllowedMFAMethods,
			"session_max_age_seconds":   t.Settings.SessionMaxAge,
			"allow_signup":              t.Settings.AllowSignup,
			"login_rate_limit":          t.Settings.LoginRateLimit,
			"register_rate_limit":       t.Settings.RegisterRateLimit,
			"password_reset_rate_limit": t.Settings.PasswordResetRateLimit,
		},
		"metadata":   t.Metadata,
		"created_at": t.CreatedAt,
		"updated_at": t.UpdatedAt,
	}
}

func docToTenant(d bson.M) *adapter.Tenant {
	t := &adapter.Tenant{
		ID:        str(d, "id"),
		Name:      str(d, "name"),
		Slug:      str(d, "slug"),
		CreatedAt: ts(d, "created_at"),
		UpdatedAt: ts(d, "updated_at"),
	}
	if s, ok := d["settings"].(bson.M); ok {
		t.Settings = adapter.TenantSettings{
			MFARequired:            boolean(s, "mfa_required"),
			SessionMaxAge:          integer(s, "session_max_age_seconds"),
			AllowSignup:            boolean(s, "allow_signup"),
			LoginRateLimit:         integer(s, "login_rate_limit"),
			RegisterRateLimit:      integer(s, "register_rate_limit"),
			PasswordResetRateLimit: integer(s, "password_reset_rate_limit"),
		}
		if methods, ok := s["allowed_mfa_methods"]; ok {
			if arr, ok := methods.(bson.A); ok {
				for _, v := range arr {
					if sv, ok := v.(string); ok {
						t.Settings.AllowedMFAMethods = append(t.Settings.AllowedMFAMethods, sv)
					}
				}
			}
		}
	}
	if m, ok := d["metadata"].(bson.M); ok {
		t.Metadata = make(map[string]string, len(m))
		for k, v := range m {
			t.Metadata[k] = fmt.Sprint(v)
		}
	}
	return t
}

// --- Sessions ---

func (a *Adapter) CreateSession(ctx context.Context, s *adapter.Session) error {
	_, err := a.col(a.tables.Sessions).InsertOne(ctx, bson.M{
		"id":         s.ID,
		"user_id":    s.UserID,
		"tenant_id":  s.TenantID,
		"token":      s.Token,
		"ip_address": s.IPAddress,
		"user_agent": s.UserAgent,
		"expires_at": s.ExpiresAt,
		"created_at": s.CreatedAt,
	})
	return err
}

func (a *Adapter) GetSessionByID(ctx context.Context, sessionID string) (*adapter.Session, error) {
	result := a.col(a.tables.Sessions).FindOne(ctx, bson.M{"id": sessionID})
	if err := result.Err(); err != nil {
		return nil, err
	}
	var doc bson.M
	if err := result.Decode(&doc); err != nil {
		return nil, err
	}
	return &adapter.Session{
		ID:        str(doc, "id"),
		UserID:    str(doc, "user_id"),
		TenantID:  str(doc, "tenant_id"),
		Token:     str(doc, "token"),
		IPAddress: str(doc, "ip_address"),
		UserAgent: str(doc, "user_agent"),
		ExpiresAt: ts(doc, "expires_at"),
		CreatedAt: ts(doc, "created_at"),
	}, nil
}

func (a *Adapter) DeleteSession(ctx context.Context, sessionID string) error {
	_, err := a.col(a.tables.Sessions).DeleteOne(ctx, bson.M{"id": sessionID})
	return err
}

func (a *Adapter) DeleteUserSessions(ctx context.Context, tenantID, userID string) error {
	_, err := a.col(a.tables.Sessions).DeleteMany(ctx, bson.M{"tenant_id": tenantID, "user_id": userID})
	return err
}

// --- Roles & Permissions ---

func (a *Adapter) CreateRole(ctx context.Context, r *adapter.Role) error {
	_, err := a.col(a.tables.Roles).InsertOne(ctx, bson.M{
		"id":          r.ID,
		"tenant_id":   r.TenantID,
		"name":        r.Name,
		"description": r.Description,
		"created_at":  r.CreatedAt,
	})
	return err
}

func (a *Adapter) GetRoleByID(ctx context.Context, tenantID, roleID string) (*adapter.Role, error) {
	return a.findOneRole(ctx, bson.M{"tenant_id": tenantID, "id": roleID})
}

func (a *Adapter) GetRoleByName(ctx context.Context, tenantID, name string) (*adapter.Role, error) {
	return a.findOneRole(ctx, bson.M{"tenant_id": tenantID, "name": name})
}

func (a *Adapter) ListRoles(ctx context.Context, tenantID string) ([]*adapter.Role, error) {
	cursor, err := a.col(a.tables.Roles).Find(ctx, bson.M{"tenant_id": tenantID}, options.Find().SetSort(bson.D{{Key: "name", Value: 1}}))
	if err != nil {
		return nil, err
	}
	defer cursor.Close(ctx)

	var roles []*adapter.Role
	for cursor.Next(ctx) {
		var doc bson.M
		if err := cursor.Decode(&doc); err != nil {
			return nil, err
		}
		roles = append(roles, docToRole(doc))
	}
	return roles, cursor.Err()
}

func (a *Adapter) DeleteRole(ctx context.Context, tenantID, roleID string) error {
	_, err := a.col(a.tables.Roles).DeleteOne(ctx, bson.M{"tenant_id": tenantID, "id": roleID})
	return err
}

func (a *Adapter) AssignRoleToUser(ctx context.Context, tenantID, userID, roleID string) error {
	filter := bson.M{"tenant_id": tenantID, "user_id": userID, "role_id": roleID}
	update := bson.M{"$setOnInsert": filter}
	_, err := a.col(a.tables.UserRoles).UpdateOne(ctx, filter, update, options.UpdateOne().SetUpsert(true))
	return err
}

func (a *Adapter) RemoveRoleFromUser(ctx context.Context, tenantID, userID, roleID string) error {
	_, err := a.col(a.tables.UserRoles).DeleteOne(ctx, bson.M{"tenant_id": tenantID, "user_id": userID, "role_id": roleID})
	return err
}

func (a *Adapter) CreatePermission(ctx context.Context, p *adapter.Permission) error {
	_, err := a.col(a.tables.Permissions).InsertOne(ctx, bson.M{
		"id":        p.ID,
		"tenant_id": p.TenantID,
		"name":      p.Name,
		"resource":  p.Resource,
		"action":    p.Action,
	})
	return err
}

func (a *Adapter) ListPermissions(ctx context.Context, tenantID string) ([]*adapter.Permission, error) {
	cursor, err := a.col(a.tables.Permissions).Find(ctx, bson.M{"tenant_id": tenantID}, options.Find().SetSort(bson.D{{Key: "name", Value: 1}}))
	if err != nil {
		return nil, err
	}
	defer cursor.Close(ctx)

	var perms []*adapter.Permission
	for cursor.Next(ctx) {
		var doc bson.M
		if err := cursor.Decode(&doc); err != nil {
			return nil, err
		}
		perms = append(perms, &adapter.Permission{
			ID:       str(doc, "id"),
			TenantID: str(doc, "tenant_id"),
			Name:     str(doc, "name"),
			Resource: str(doc, "resource"),
			Action:   str(doc, "action"),
		})
	}
	return perms, cursor.Err()
}

func (a *Adapter) AssignPermissionToRole(ctx context.Context, tenantID, roleID, permID string) error {
	filter := bson.M{"tenant_id": tenantID, "role_id": roleID, "permission_id": permID}
	update := bson.M{"$setOnInsert": filter}
	_, err := a.col(a.tables.RolePermissions).UpdateOne(ctx, filter, update, options.UpdateOne().SetUpsert(true))
	return err
}

func (a *Adapter) RemovePermissionFromRole(ctx context.Context, tenantID, roleID, permID string) error {
	_, err := a.col(a.tables.RolePermissions).DeleteOne(ctx, bson.M{"tenant_id": tenantID, "role_id": roleID, "permission_id": permID})
	return err
}

func (a *Adapter) findOneRole(ctx context.Context, filter bson.M) (*adapter.Role, error) {
	result := a.col(a.tables.Roles).FindOne(ctx, filter)
	if err := result.Err(); err != nil {
		return nil, err
	}
	var doc bson.M
	if err := result.Decode(&doc); err != nil {
		return nil, err
	}
	return docToRole(doc), nil
}

func docToRole(d bson.M) *adapter.Role {
	return &adapter.Role{
		ID:          str(d, "id"),
		TenantID:    str(d, "tenant_id"),
		Name:        str(d, "name"),
		Description: str(d, "description"),
		CreatedAt:   ts(d, "created_at"),
	}
}

// --- OAuth ---

func (a *Adapter) CreateOAuthConnection(ctx context.Context, c *adapter.OAuthConnection) error {
	_, err := a.col(a.tables.OAuthConnections).InsertOne(ctx, bson.M{
		"id":            c.ID,
		"tenant_id":     c.TenantID,
		"user_id":       c.UserID,
		"provider":      c.Provider,
		"provider_uid":  c.ProviderUID,
		"access_token":  c.AccessToken,
		"refresh_token": c.RefreshToken,
		"expires_at":    c.ExpiresAt,
		"created_at":    c.CreatedAt,
	})
	return err
}

func (a *Adapter) GetOAuthConnection(ctx context.Context, tenantID, provider, providerUID string) (*adapter.OAuthConnection, error) {
	result := a.col(a.tables.OAuthConnections).FindOne(ctx, bson.M{
		"tenant_id":    tenantID,
		"provider":     provider,
		"provider_uid": providerUID,
	})
	if err := result.Err(); err != nil {
		return nil, err
	}
	var doc bson.M
	if err := result.Decode(&doc); err != nil {
		return nil, err
	}
	return docToOAuth(doc), nil
}

func (a *Adapter) GetOAuthConnectionsByUser(ctx context.Context, tenantID, userID string) ([]*adapter.OAuthConnection, error) {
	cursor, err := a.col(a.tables.OAuthConnections).Find(ctx, bson.M{"tenant_id": tenantID, "user_id": userID})
	if err != nil {
		return nil, err
	}
	defer cursor.Close(ctx)

	var conns []*adapter.OAuthConnection
	for cursor.Next(ctx) {
		var doc bson.M
		if err := cursor.Decode(&doc); err != nil {
			return nil, err
		}
		conns = append(conns, docToOAuth(doc))
	}
	return conns, cursor.Err()
}

func (a *Adapter) DeleteOAuthConnection(ctx context.Context, tenantID, connectionID string) error {
	_, err := a.col(a.tables.OAuthConnections).DeleteOne(ctx, bson.M{"tenant_id": tenantID, "id": connectionID})
	return err
}

func docToOAuth(d bson.M) *adapter.OAuthConnection {
	return &adapter.OAuthConnection{
		ID:           str(d, "id"),
		TenantID:     str(d, "tenant_id"),
		UserID:       str(d, "user_id"),
		Provider:     str(d, "provider"),
		ProviderUID:  str(d, "provider_uid"),
		AccessToken:  str(d, "access_token"),
		RefreshToken: str(d, "refresh_token"),
		ExpiresAt:    ts(d, "expires_at"),
		CreatedAt:    ts(d, "created_at"),
	}
}

// --- Verification Tokens ---

func (a *Adapter) CreateVerificationToken(ctx context.Context, t *adapter.VerificationToken) error {
	_, err := a.col(a.tables.VerificationTokens).InsertOne(ctx, bson.M{
		"id":         t.ID,
		"tenant_id":  t.TenantID,
		"user_id":    t.UserID,
		"kind":       t.Kind,
		"token":      t.Token,
		"expires_at": t.ExpiresAt,
		"created_at": t.CreatedAt,
	})
	return err
}

func (a *Adapter) GetVerificationToken(ctx context.Context, token string) (*adapter.VerificationToken, error) {
	result := a.col(a.tables.VerificationTokens).FindOne(ctx, bson.M{"token": token})
	if err := result.Err(); err != nil {
		return nil, err
	}
	var doc bson.M
	if err := result.Decode(&doc); err != nil {
		return nil, err
	}
	return &adapter.VerificationToken{
		ID:        str(doc, "id"),
		TenantID:  str(doc, "tenant_id"),
		UserID:    str(doc, "user_id"),
		Kind:      str(doc, "kind"),
		Token:     str(doc, "token"),
		ExpiresAt: ts(doc, "expires_at"),
		CreatedAt: ts(doc, "created_at"),
	}, nil
}

func (a *Adapter) DeleteVerificationToken(ctx context.Context, tokenID string) error {
	_, err := a.col(a.tables.VerificationTokens).DeleteOne(ctx, bson.M{"id": tokenID})
	return err
}

func (a *Adapter) DeleteVerificationTokensByUser(ctx context.Context, tenantID, userID, kind string) error {
	_, err := a.col(a.tables.VerificationTokens).DeleteMany(ctx, bson.M{"tenant_id": tenantID, "user_id": userID, "kind": kind})
	return err
}

// --- WebAuthn ---

func (a *Adapter) CreateWebAuthnCredential(ctx context.Context, c *adapter.WebAuthnCredential) error {
	_, err := a.col(a.tables.WebAuthnCredentials).InsertOne(ctx, bson.M{
		"id":               c.ID,
		"tenant_id":        c.TenantID,
		"user_id":          c.UserID,
		"credential_id":    c.CredentialID,
		"public_key":       c.PublicKey,
		"attestation_type": c.AttestationType,
		"sign_count":       c.SignCount,
		"name":             c.Name,
		"created_at":       c.CreatedAt,
	})
	return err
}

func (a *Adapter) GetWebAuthnCredentialsByUser(ctx context.Context, tenantID, userID string) ([]*adapter.WebAuthnCredential, error) {
	cursor, err := a.col(a.tables.WebAuthnCredentials).Find(ctx, bson.M{"tenant_id": tenantID, "user_id": userID})
	if err != nil {
		return nil, err
	}
	defer cursor.Close(ctx)

	var creds []*adapter.WebAuthnCredential
	for cursor.Next(ctx) {
		var doc bson.M
		if err := cursor.Decode(&doc); err != nil {
			return nil, err
		}
		creds = append(creds, docToWebAuthn(doc))
	}
	return creds, cursor.Err()
}

func (a *Adapter) DeleteWebAuthnCredential(ctx context.Context, tenantID, credID string) error {
	_, err := a.col(a.tables.WebAuthnCredentials).DeleteOne(ctx, bson.M{"tenant_id": tenantID, "id": credID})
	return err
}

func (a *Adapter) UpdateWebAuthnCredentialSignCount(ctx context.Context, tenantID, credID string, signCount uint32) error {
	_, err := a.col(a.tables.WebAuthnCredentials).UpdateOne(
		ctx,
		bson.M{"tenant_id": tenantID, "id": credID},
		bson.M{"$set": bson.M{"sign_count": signCount}},
	)
	return err
}

func docToWebAuthn(d bson.M) *adapter.WebAuthnCredential {
	c := &adapter.WebAuthnCredential{
		ID:              str(d, "id"),
		TenantID:        str(d, "tenant_id"),
		UserID:          str(d, "user_id"),
		AttestationType: str(d, "attestation_type"),
		SignCount:       uint32(integer(d, "sign_count")),
		Name:            str(d, "name"),
		CreatedAt:       ts(d, "created_at"),
	}
	if v, ok := d["credential_id"]; ok {
		c.CredentialID = toBytes(v)
	}
	if v, ok := d["public_key"]; ok {
		c.PublicKey = toBytes(v)
	}
	return c
}

// --- Audit ---

func (a *Adapter) LogAudit(ctx context.Context, e *adapter.AuditEntry) error {
	_, err := a.col(a.tables.AuditLog).InsertOne(ctx, bson.M{
		"id":         e.ID,
		"tenant_id":  e.TenantID,
		"user_id":    e.UserID,
		"action":     e.Action,
		"resource":   e.Resource,
		"detail":     e.Detail,
		"ip_address": e.IPAddress,
		"created_at": e.CreatedAt,
	})
	return err
}

func (a *Adapter) ListAuditEntries(ctx context.Context, tenantID string, limit, offset int) ([]*adapter.AuditEntry, error) {
	if limit <= 0 {
		limit = 100
	}
	opts := options.Find().SetLimit(int64(limit)).SetSkip(int64(offset)).SetSort(bson.D{{Key: "created_at", Value: -1}})
	cursor, err := a.col(a.tables.AuditLog).Find(ctx, bson.M{"tenant_id": tenantID}, opts)
	if err != nil {
		return nil, err
	}
	defer cursor.Close(ctx)

	var entries []*adapter.AuditEntry
	for cursor.Next(ctx) {
		var doc bson.M
		if err := cursor.Decode(&doc); err != nil {
			return nil, err
		}
		entries = append(entries, &adapter.AuditEntry{
			ID:        str(doc, "id"),
			TenantID:  str(doc, "tenant_id"),
			UserID:    str(doc, "user_id"),
			Action:    str(doc, "action"),
			Resource:  str(doc, "resource"),
			Detail:    str(doc, "detail"),
			IPAddress: str(doc, "ip_address"),
			CreatedAt: ts(doc, "created_at"),
		})
	}
	return entries, cursor.Err()
}

// --- BSON helpers ---

func str(d bson.M, key string) string {
	if v, ok := d[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func boolean(d bson.M, key string) bool {
	if v, ok := d[key]; ok {
		switch b := v.(type) {
		case bool:
			return b
		}
	}
	return false
}

func integer(d bson.M, key string) int {
	if v, ok := d[key]; ok {
		switch n := v.(type) {
		case int32:
			return int(n)
		case int64:
			return int(n)
		case int:
			return n
		case float64:
			return int(n)
		}
	}
	return 0
}

func ts(d bson.M, key string) time.Time {
	if v, ok := d[key]; ok {
		if t, ok := v.(time.Time); ok {
			return t
		}
	}
	return time.Time{}
}

func toBytes(v interface{}) []byte {
	switch b := v.(type) {
	case bson.Binary:
		return b.Data
	case []byte:
		return b
	}
	return nil
}
