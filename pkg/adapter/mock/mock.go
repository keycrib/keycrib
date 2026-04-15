package mock

import (
	"context"
	"errors"
	"sync"

	"github.com/brandondkong/keymode/pkg/adapter"
)

var ErrNotFound = errors.New("not found")

type Adapter struct {
	mu              sync.RWMutex
	users           map[string]*adapter.User
	tenants         map[string]*adapter.Tenant
	sessions        map[string]*adapter.Session
	roles           map[string]*adapter.Role
	permissions     map[string]*adapter.Permission
	userRoles       map[string]map[string]bool
	rolePermissions map[string]map[string]bool
	oauthConns      map[string]*adapter.OAuthConnection
	verifyTokens    map[string]*adapter.VerificationToken
	webauthnCreds   map[string]*adapter.WebAuthnCredential
	auditLog        []*adapter.AuditEntry
}

func New() *Adapter {
	return &Adapter{
		users:           make(map[string]*adapter.User),
		tenants:         make(map[string]*adapter.Tenant),
		sessions:        make(map[string]*adapter.Session),
		roles:           make(map[string]*adapter.Role),
		permissions:     make(map[string]*adapter.Permission),
		userRoles:       make(map[string]map[string]bool),
		rolePermissions: make(map[string]map[string]bool),
		oauthConns:      make(map[string]*adapter.OAuthConnection),
		verifyTokens:    make(map[string]*adapter.VerificationToken),
		webauthnCreds:   make(map[string]*adapter.WebAuthnCredential),
	}
}

func (a *Adapter) Migrate(_ context.Context) error { return nil }
func (a *Adapter) Close() error                    { return nil }

func (a *Adapter) CreateUser(_ context.Context, u *adapter.User) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.users[u.TenantID+":"+u.ID] = u
	return nil
}

func (a *Adapter) GetUserByID(_ context.Context, tenantID, userID string) (*adapter.User, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	u, ok := a.users[tenantID+":"+userID]
	if !ok {
		return nil, ErrNotFound
	}
	return u, nil
}

func (a *Adapter) GetUserByEmail(_ context.Context, tenantID, email string) (*adapter.User, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, u := range a.users {
		if u.TenantID == tenantID && u.Email == email {
			return u, nil
		}
	}
	return nil, ErrNotFound
}

func (a *Adapter) UpdateUser(_ context.Context, u *adapter.User) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := u.TenantID + ":" + u.ID
	if _, ok := a.users[key]; !ok {
		return ErrNotFound
	}
	a.users[key] = u
	return nil
}

func (a *Adapter) DeleteUser(_ context.Context, tenantID, userID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.users, tenantID+":"+userID)
	return nil
}

func (a *Adapter) ListUsers(_ context.Context, q adapter.UserQuery) ([]*adapter.User, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var result []*adapter.User
	for _, u := range a.users {
		if u.TenantID == q.TenantID {
			result = append(result, u)
		}
	}
	return result, nil
}

func (a *Adapter) CreateTenant(_ context.Context, t *adapter.Tenant) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, existing := range a.tenants {
		if existing.Slug == t.Slug {
			return errors.New("slug already exists")
		}
	}
	a.tenants[t.ID] = t
	return nil
}

func (a *Adapter) GetTenantByID(_ context.Context, tenantID string) (*adapter.Tenant, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	t, ok := a.tenants[tenantID]
	if !ok {
		return nil, ErrNotFound
	}
	return t, nil
}

func (a *Adapter) GetTenantBySlug(_ context.Context, slug string) (*adapter.Tenant, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, t := range a.tenants {
		if t.Slug == slug {
			return t, nil
		}
	}
	return nil, ErrNotFound
}

func (a *Adapter) UpdateTenant(_ context.Context, t *adapter.Tenant) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.tenants[t.ID]; !ok {
		return ErrNotFound
	}
	a.tenants[t.ID] = t
	return nil
}

func (a *Adapter) DeleteTenant(_ context.Context, tenantID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.tenants, tenantID)
	return nil
}

func (a *Adapter) ListTenants(_ context.Context, limit, offset int) ([]*adapter.Tenant, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var result []*adapter.Tenant
	for _, t := range a.tenants {
		result = append(result, t)
	}
	return result, nil
}

func (a *Adapter) CreateSession(_ context.Context, s *adapter.Session) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sessions[s.ID] = s
	return nil
}

func (a *Adapter) GetSessionByID(_ context.Context, sessionID string) (*adapter.Session, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	s, ok := a.sessions[sessionID]
	if !ok {
		return nil, ErrNotFound
	}
	return s, nil
}

func (a *Adapter) DeleteSession(_ context.Context, sessionID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, sessionID)
	return nil
}

func (a *Adapter) DeleteUserSessions(_ context.Context, tenantID, userID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, s := range a.sessions {
		if s.TenantID == tenantID && s.UserID == userID {
			delete(a.sessions, id)
		}
	}
	return nil
}

func (a *Adapter) CreateRole(_ context.Context, r *adapter.Role) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.roles[r.TenantID+":"+r.ID] = r
	return nil
}

func (a *Adapter) GetRoleByID(_ context.Context, tenantID, roleID string) (*adapter.Role, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	r, ok := a.roles[tenantID+":"+roleID]
	if !ok {
		return nil, ErrNotFound
	}
	return r, nil
}

func (a *Adapter) GetRoleByName(_ context.Context, tenantID, name string) (*adapter.Role, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, r := range a.roles {
		if r.TenantID == tenantID && r.Name == name {
			return r, nil
		}
	}
	return nil, ErrNotFound
}

func (a *Adapter) ListRoles(_ context.Context, tenantID string) ([]*adapter.Role, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var result []*adapter.Role
	for _, r := range a.roles {
		if r.TenantID == tenantID {
			result = append(result, r)
		}
	}
	return result, nil
}

func (a *Adapter) DeleteRole(_ context.Context, tenantID, roleID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.roles, tenantID+":"+roleID)
	return nil
}

func (a *Adapter) AssignRoleToUser(_ context.Context, tenantID, userID, roleID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := tenantID + ":" + userID
	if a.userRoles[key] == nil {
		a.userRoles[key] = make(map[string]bool)
	}
	a.userRoles[key][roleID] = true
	return nil
}

func (a *Adapter) RemoveRoleFromUser(_ context.Context, tenantID, userID, roleID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := tenantID + ":" + userID
	if a.userRoles[key] != nil {
		delete(a.userRoles[key], roleID)
	}
	return nil
}

func (a *Adapter) CreatePermission(_ context.Context, p *adapter.Permission) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.permissions[p.TenantID+":"+p.ID] = p
	return nil
}

func (a *Adapter) ListPermissions(_ context.Context, tenantID string) ([]*adapter.Permission, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var result []*adapter.Permission
	for _, p := range a.permissions {
		if p.TenantID == tenantID {
			result = append(result, p)
		}
	}
	return result, nil
}

func (a *Adapter) AssignPermissionToRole(_ context.Context, tenantID, roleID, permID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := tenantID + ":" + roleID
	if a.rolePermissions[key] == nil {
		a.rolePermissions[key] = make(map[string]bool)
	}
	a.rolePermissions[key][permID] = true
	return nil
}

func (a *Adapter) RemovePermissionFromRole(_ context.Context, tenantID, roleID, permID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := tenantID + ":" + roleID
	if a.rolePermissions[key] != nil {
		delete(a.rolePermissions[key], permID)
	}
	return nil
}

func (a *Adapter) CreateOAuthConnection(_ context.Context, conn *adapter.OAuthConnection) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.oauthConns[conn.ID] = conn
	return nil
}

func (a *Adapter) GetOAuthConnection(_ context.Context, tenantID, provider, providerUID string) (*adapter.OAuthConnection, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, c := range a.oauthConns {
		if c.TenantID == tenantID && c.Provider == provider && c.ProviderUID == providerUID {
			return c, nil
		}
	}
	return nil, ErrNotFound
}

func (a *Adapter) GetOAuthConnectionsByUser(_ context.Context, tenantID, userID string) ([]*adapter.OAuthConnection, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var result []*adapter.OAuthConnection
	for _, c := range a.oauthConns {
		if c.TenantID == tenantID && c.UserID == userID {
			result = append(result, c)
		}
	}
	return result, nil
}

func (a *Adapter) DeleteOAuthConnection(_ context.Context, tenantID, connectionID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.oauthConns, connectionID)
	return nil
}

func (a *Adapter) CreateVerificationToken(_ context.Context, t *adapter.VerificationToken) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.verifyTokens[t.Token] = t
	return nil
}

func (a *Adapter) GetVerificationToken(_ context.Context, token string) (*adapter.VerificationToken, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	t, ok := a.verifyTokens[token]
	if !ok {
		return nil, ErrNotFound
	}
	return t, nil
}

func (a *Adapter) DeleteVerificationToken(_ context.Context, tokenID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, t := range a.verifyTokens {
		if t.ID == tokenID {
			delete(a.verifyTokens, k)
			break
		}
	}
	return nil
}

func (a *Adapter) DeleteVerificationTokensByUser(_ context.Context, tenantID, userID, kind string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, t := range a.verifyTokens {
		if t.TenantID == tenantID && t.UserID == userID && t.Kind == kind {
			delete(a.verifyTokens, k)
		}
	}
	return nil
}

func (a *Adapter) CreateWebAuthnCredential(_ context.Context, cred *adapter.WebAuthnCredential) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.webauthnCreds[cred.ID] = cred
	return nil
}

func (a *Adapter) GetWebAuthnCredentialsByUser(_ context.Context, tenantID, userID string) ([]*adapter.WebAuthnCredential, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var result []*adapter.WebAuthnCredential
	for _, c := range a.webauthnCreds {
		if c.TenantID == tenantID && c.UserID == userID {
			result = append(result, c)
		}
	}
	return result, nil
}

func (a *Adapter) DeleteWebAuthnCredential(_ context.Context, tenantID, credID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.webauthnCreds, credID)
	return nil
}

func (a *Adapter) UpdateWebAuthnCredentialSignCount(_ context.Context, tenantID, credID string, signCount uint32) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, c := range a.webauthnCreds {
		if c.TenantID == tenantID && c.ID == credID {
			c.SignCount = signCount
			return nil
		}
	}
	return ErrNotFound
}

func (a *Adapter) LogAudit(_ context.Context, e *adapter.AuditEntry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.auditLog = append(a.auditLog, e)
	return nil
}

func (a *Adapter) ListAuditEntries(_ context.Context, tenantID string, limit, offset int) ([]*adapter.AuditEntry, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var result []*adapter.AuditEntry
	for _, e := range a.auditLog {
		if e.TenantID == tenantID {
			result = append(result, e)
		}
	}
	return result, nil
}

func (a *Adapter) AuditLog() []*adapter.AuditEntry {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return append([]*adapter.AuditEntry{}, a.auditLog...)
}

func (a *Adapter) SessionCount() int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return len(a.sessions)
}

func (a *Adapter) VerificationTokens() []*adapter.VerificationToken {
	a.mu.RLock()
	defer a.mu.RUnlock()
	tokens := make([]*adapter.VerificationToken, 0, len(a.verifyTokens))
	for _, t := range a.verifyTokens {
		tokens = append(tokens, t)
	}
	return tokens
}
