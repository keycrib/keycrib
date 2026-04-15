package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/keycrib/keycrib/pkg/adapter"
)

func newTestAdapter(t *testing.T) *Adapter {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	a, err := New(dbPath, "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { a.Close() })

	if err := a.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return a
}

func createTestTenant(t *testing.T, a *Adapter, id, slug string) *adapter.Tenant {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	tenant := &adapter.Tenant{
		ID:   id,
		Name: "Tenant " + id,
		Slug: slug,
		Settings: adapter.TenantSettings{
			MFARequired:       true,
			AllowedMFAMethods: []string{"totp", "sms"},
			SessionMaxAge:     3600,
			AllowSignup:       true,
		},
		Metadata:  map[string]string{"plan": "pro"},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := a.CreateTenant(context.Background(), tenant); err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	return tenant
}

func createTestUser(t *testing.T, a *Adapter, tenantID, userID, email string) *adapter.User {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	user := &adapter.User{
		ID:           userID,
		TenantID:     tenantID,
		Email:        email,
		PasswordHash: "$argon2id$hash",
		DisplayName:  "Test User",
		MFAEnabled:   true,
		MFASecret:    "JBSWY3DPEHPK3PXP",
		Verified:     true,
		Disabled:     false,
		Metadata:     map[string]string{"theme": "dark"},
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := a.CreateUser(context.Background(), user); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	return user
}

func TestNew(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	a, err := New(dbPath, "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer a.Close()
}

func TestNew_InvalidPath(t *testing.T) {
	_, err := New("/nonexistent/dir/test.db", "")
	if err == nil {
		t.Fatal("expected error for invalid path")
	}
}

func TestMigrate(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	a, err := New(dbPath, "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer a.Close()

	if err := a.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	var name string
	err = a.db.QueryRow("SELECT name FROM sqlite_master WHERE type='table' AND name='users'").Scan(&name)
	if err != nil {
		t.Fatalf("users table not created: %v", err)
	}
}

func TestCreateUser_GetUserByID(t *testing.T) {
	a := newTestAdapter(t)
	tenant := createTestTenant(t, a, "t1", "acme")
	user := createTestUser(t, a, tenant.ID, "u1", "alice@acme.com")

	got, err := a.GetUserByID(context.Background(), tenant.ID, user.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}

	if got.ID != user.ID {
		t.Errorf("ID = %q, want %q", got.ID, user.ID)
	}
	if got.TenantID != user.TenantID {
		t.Errorf("TenantID = %q, want %q", got.TenantID, user.TenantID)
	}
	if got.Email != user.Email {
		t.Errorf("Email = %q, want %q", got.Email, user.Email)
	}
	if got.PasswordHash != user.PasswordHash {
		t.Errorf("PasswordHash mismatch")
	}
	if got.DisplayName != user.DisplayName {
		t.Errorf("DisplayName = %q, want %q", got.DisplayName, user.DisplayName)
	}
	if got.MFAEnabled != user.MFAEnabled {
		t.Errorf("MFAEnabled = %v, want %v", got.MFAEnabled, user.MFAEnabled)
	}
	if got.MFASecret != user.MFASecret {
		t.Errorf("MFASecret = %q, want %q", got.MFASecret, user.MFASecret)
	}
	if got.Verified != user.Verified {
		t.Errorf("Verified = %v, want %v", got.Verified, user.Verified)
	}
	if got.Disabled != user.Disabled {
		t.Errorf("Disabled = %v, want %v", got.Disabled, user.Disabled)
	}
	if got.Metadata["theme"] != "dark" {
		t.Errorf("Metadata[theme] = %q, want %q", got.Metadata["theme"], "dark")
	}
	if got.CreatedAt.IsZero() {
		t.Error("CreatedAt is zero")
	}
	if got.UpdatedAt.IsZero() {
		t.Error("UpdatedAt is zero")
	}
}

func TestGetUserByEmail(t *testing.T) {
	a := newTestAdapter(t)
	tenant := createTestTenant(t, a, "t1", "acme")
	user := createTestUser(t, a, tenant.ID, "u1", "bob@acme.com")

	got, err := a.GetUserByEmail(context.Background(), tenant.ID, "bob@acme.com")
	if err != nil {
		t.Fatalf("GetUserByEmail: %v", err)
	}
	if got.ID != user.ID {
		t.Errorf("ID = %q, want %q", got.ID, user.ID)
	}
}

func TestUpdateUser(t *testing.T) {
	a := newTestAdapter(t)
	tenant := createTestTenant(t, a, "t1", "acme")
	user := createTestUser(t, a, tenant.ID, "u1", "carol@acme.com")

	user.DisplayName = "Carol Updated"
	user.Verified = false
	user.Metadata = map[string]string{"theme": "light"}
	user.UpdatedAt = time.Now().UTC().Truncate(time.Microsecond)

	if err := a.UpdateUser(context.Background(), user); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}

	got, err := a.GetUserByID(context.Background(), tenant.ID, user.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if got.DisplayName != "Carol Updated" {
		t.Errorf("DisplayName = %q, want %q", got.DisplayName, "Carol Updated")
	}
	if got.Verified != false {
		t.Error("Verified should be false")
	}
	if got.Metadata["theme"] != "light" {
		t.Errorf("Metadata[theme] = %q, want %q", got.Metadata["theme"], "light")
	}
}

func TestDeleteUser(t *testing.T) {
	a := newTestAdapter(t)
	tenant := createTestTenant(t, a, "t1", "acme")
	createTestUser(t, a, tenant.ID, "u1", "dave@acme.com")

	if err := a.DeleteUser(context.Background(), tenant.ID, "u1"); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}

	_, err := a.GetUserByID(context.Background(), tenant.ID, "u1")
	if err != sql.ErrNoRows {
		t.Errorf("expected sql.ErrNoRows, got %v", err)
	}
}

func TestListUsers(t *testing.T) {
	a := newTestAdapter(t)
	t1 := createTestTenant(t, a, "t1", "acme")
	t2 := createTestTenant(t, a, "t2", "globex")
	createTestUser(t, a, t1.ID, "u1", "a@acme.com")
	createTestUser(t, a, t1.ID, "u2", "b@acme.com")
	createTestUser(t, a, t2.ID, "u3", "c@globex.com")

	users, err := a.ListUsers(context.Background(), adapter.UserQuery{TenantID: t1.ID})
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(users) != 2 {
		t.Errorf("len = %d, want 2", len(users))
	}

	users, err = a.ListUsers(context.Background(), adapter.UserQuery{TenantID: t2.ID})
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(users) != 1 {
		t.Errorf("len = %d, want 1", len(users))
	}
}

func TestListUsers_DefaultLimit(t *testing.T) {
	a := newTestAdapter(t)
	t1 := createTestTenant(t, a, "t1", "acme")
	createTestUser(t, a, t1.ID, "u1", "a@acme.com")

	users, err := a.ListUsers(context.Background(), adapter.UserQuery{TenantID: t1.ID, Limit: 0})
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(users) != 1 {
		t.Errorf("len = %d, want 1", len(users))
	}
}

func TestCreateTenant_GetTenantByID(t *testing.T) {
	a := newTestAdapter(t)
	tenant := createTestTenant(t, a, "t1", "acme")

	got, err := a.GetTenantByID(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("GetTenantByID: %v", err)
	}
	if got.ID != tenant.ID {
		t.Errorf("ID = %q, want %q", got.ID, tenant.ID)
	}
	if got.Name != tenant.Name {
		t.Errorf("Name = %q, want %q", got.Name, tenant.Name)
	}
	if got.Slug != tenant.Slug {
		t.Errorf("Slug = %q, want %q", got.Slug, tenant.Slug)
	}
	if got.Settings.MFARequired != true {
		t.Error("Settings.MFARequired should be true")
	}
	if len(got.Settings.AllowedMFAMethods) != 2 {
		t.Errorf("Settings.AllowedMFAMethods len = %d, want 2", len(got.Settings.AllowedMFAMethods))
	}
	if got.Settings.SessionMaxAge != 3600 {
		t.Errorf("Settings.SessionMaxAge = %d, want 3600", got.Settings.SessionMaxAge)
	}
	if got.Metadata["plan"] != "pro" {
		t.Errorf("Metadata[plan] = %q, want %q", got.Metadata["plan"], "pro")
	}
}

func TestGetTenantBySlug(t *testing.T) {
	a := newTestAdapter(t)
	tenant := createTestTenant(t, a, "t1", "acme")

	got, err := a.GetTenantBySlug(context.Background(), "acme")
	if err != nil {
		t.Fatalf("GetTenantBySlug: %v", err)
	}
	if got.ID != tenant.ID {
		t.Errorf("ID = %q, want %q", got.ID, tenant.ID)
	}
}

func TestDuplicateTenantSlug(t *testing.T) {
	a := newTestAdapter(t)
	createTestTenant(t, a, "t1", "acme")

	dup := &adapter.Tenant{
		ID:        "t2",
		Name:      "Another",
		Slug:      "acme",
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	err := a.CreateTenant(context.Background(), dup)
	if err == nil {
		t.Fatal("expected error for duplicate slug")
	}
}

func TestUpdateTenant(t *testing.T) {
	a := newTestAdapter(t)
	tenant := createTestTenant(t, a, "t1", "acme")

	tenant.Name = "Acme Corp Updated"
	tenant.Settings.AllowSignup = false
	tenant.UpdatedAt = time.Now().UTC().Truncate(time.Microsecond)

	if err := a.UpdateTenant(context.Background(), tenant); err != nil {
		t.Fatalf("UpdateTenant: %v", err)
	}

	got, err := a.GetTenantByID(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("GetTenantByID: %v", err)
	}
	if got.Name != "Acme Corp Updated" {
		t.Errorf("Name = %q, want %q", got.Name, "Acme Corp Updated")
	}
	if got.Settings.AllowSignup != false {
		t.Error("Settings.AllowSignup should be false")
	}
}

func TestDeleteTenant(t *testing.T) {
	a := newTestAdapter(t)
	createTestTenant(t, a, "t1", "acme")

	if err := a.DeleteTenant(context.Background(), "t1"); err != nil {
		t.Fatalf("DeleteTenant: %v", err)
	}

	_, err := a.GetTenantByID(context.Background(), "t1")
	if err != sql.ErrNoRows {
		t.Errorf("expected sql.ErrNoRows, got %v", err)
	}
}

func TestListTenants(t *testing.T) {
	a := newTestAdapter(t)
	createTestTenant(t, a, "t1", "acme")
	createTestTenant(t, a, "t2", "globex")

	tenants, err := a.ListTenants(context.Background(), 100, 0)
	if err != nil {
		t.Fatalf("ListTenants: %v", err)
	}
	if len(tenants) != 2 {
		t.Errorf("len = %d, want 2", len(tenants))
	}
}

func TestListTenants_DefaultLimit(t *testing.T) {
	a := newTestAdapter(t)
	createTestTenant(t, a, "t1", "acme")

	tenants, err := a.ListTenants(context.Background(), 0, 0)
	if err != nil {
		t.Fatalf("ListTenants: %v", err)
	}
	if len(tenants) != 1 {
		t.Errorf("len = %d, want 1", len(tenants))
	}
}

func TestCreateSession_GetSessionByID(t *testing.T) {
	a := newTestAdapter(t)
	createTestTenant(t, a, "t1", "acme")
	createTestUser(t, a, "t1", "u1", "eve@acme.com")

	now := time.Now().UTC().Truncate(time.Microsecond)
	sess := &adapter.Session{
		ID:        "s1",
		UserID:    "u1",
		TenantID:  "t1",
		Token:     "jwt-token-abc",
		IPAddress: "192.168.1.1",
		UserAgent: "Mozilla/5.0",
		ExpiresAt: now.Add(time.Hour),
		CreatedAt: now,
	}
	if err := a.CreateSession(context.Background(), sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	got, err := a.GetSessionByID(context.Background(), "s1")
	if err != nil {
		t.Fatalf("GetSessionByID: %v", err)
	}
	if got.ID != sess.ID {
		t.Errorf("ID = %q, want %q", got.ID, sess.ID)
	}
	if got.UserID != sess.UserID {
		t.Errorf("UserID = %q, want %q", got.UserID, sess.UserID)
	}
	if got.TenantID != sess.TenantID {
		t.Errorf("TenantID = %q, want %q", got.TenantID, sess.TenantID)
	}
	if got.Token != sess.Token {
		t.Errorf("Token = %q, want %q", got.Token, sess.Token)
	}
	if got.IPAddress != sess.IPAddress {
		t.Errorf("IPAddress = %q, want %q", got.IPAddress, sess.IPAddress)
	}
	if got.UserAgent != sess.UserAgent {
		t.Errorf("UserAgent = %q, want %q", got.UserAgent, sess.UserAgent)
	}
	if got.ExpiresAt.IsZero() {
		t.Error("ExpiresAt is zero")
	}
	if got.CreatedAt.IsZero() {
		t.Error("CreatedAt is zero")
	}
}

func TestDeleteSession(t *testing.T) {
	a := newTestAdapter(t)
	createTestTenant(t, a, "t1", "acme")
	createTestUser(t, a, "t1", "u1", "frank@acme.com")

	sess := &adapter.Session{
		ID: "s1", UserID: "u1", TenantID: "t1", Token: "tok",
		ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now(),
	}
	if err := a.CreateSession(context.Background(), sess); err != nil {
		t.Fatal(err)
	}

	if err := a.DeleteSession(context.Background(), "s1"); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}

	_, err := a.GetSessionByID(context.Background(), "s1")
	if err != sql.ErrNoRows {
		t.Errorf("expected sql.ErrNoRows, got %v", err)
	}
}

func TestDeleteUserSessions(t *testing.T) {
	a := newTestAdapter(t)
	createTestTenant(t, a, "t1", "acme")
	createTestUser(t, a, "t1", "u1", "grace@acme.com")

	now := time.Now()
	for i, id := range []string{"s1", "s2", "s3"} {
		sess := &adapter.Session{
			ID: id, UserID: "u1", TenantID: "t1", Token: "tok" + id,
			ExpiresAt: now.Add(time.Duration(i) * time.Hour), CreatedAt: now,
		}
		if err := a.CreateSession(context.Background(), sess); err != nil {
			t.Fatal(err)
		}
	}

	if err := a.DeleteUserSessions(context.Background(), "t1", "u1"); err != nil {
		t.Fatalf("DeleteUserSessions: %v", err)
	}

	for _, id := range []string{"s1", "s2", "s3"} {
		_, err := a.GetSessionByID(context.Background(), id)
		if err != sql.ErrNoRows {
			t.Errorf("session %s: expected sql.ErrNoRows, got %v", id, err)
		}
	}
}

func TestGetRoleByName_NotFound(t *testing.T) {
	a := newTestAdapter(t)
	createTestTenant(t, a, "t1", "acme")

	_, err := a.GetRoleByName(context.Background(), "t1", "nonexistent")
	if err != sql.ErrNoRows {
		t.Errorf("expected sql.ErrNoRows, got %v", err)
	}
}

func TestCreateRole_GetRoleByID_GetRoleByName(t *testing.T) {
	a := newTestAdapter(t)
	createTestTenant(t, a, "t1", "acme")

	now := time.Now().UTC().Truncate(time.Microsecond)
	role := &adapter.Role{
		ID:          "r1",
		TenantID:    "t1",
		Name:        "admin",
		Description: "Full access",
		CreatedAt:   now,
	}
	if err := a.CreateRole(context.Background(), role); err != nil {
		t.Fatalf("CreateRole: %v", err)
	}

	got, err := a.GetRoleByID(context.Background(), "t1", "r1")
	if err != nil {
		t.Fatalf("GetRoleByID: %v", err)
	}
	if got.Name != "admin" {
		t.Errorf("Name = %q, want %q", got.Name, "admin")
	}
	if got.Description != "Full access" {
		t.Errorf("Description = %q, want %q", got.Description, "Full access")
	}

	got, err = a.GetRoleByName(context.Background(), "t1", "admin")
	if err != nil {
		t.Fatalf("GetRoleByName: %v", err)
	}
	if got.ID != "r1" {
		t.Errorf("ID = %q, want %q", got.ID, "r1")
	}
}

func TestListRoles(t *testing.T) {
	a := newTestAdapter(t)
	createTestTenant(t, a, "t1", "acme")
	createTestTenant(t, a, "t2", "globex")

	now := time.Now().UTC()
	for _, r := range []*adapter.Role{
		{ID: "r1", TenantID: "t1", Name: "admin", CreatedAt: now},
		{ID: "r2", TenantID: "t1", Name: "viewer", CreatedAt: now},
		{ID: "r3", TenantID: "t2", Name: "editor", CreatedAt: now},
	} {
		if err := a.CreateRole(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}

	roles, err := a.ListRoles(context.Background(), "t1")
	if err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	if len(roles) != 2 {
		t.Errorf("len = %d, want 2", len(roles))
	}
}

func TestDeleteRole(t *testing.T) {
	a := newTestAdapter(t)
	createTestTenant(t, a, "t1", "acme")

	role := &adapter.Role{ID: "r1", TenantID: "t1", Name: "admin", CreatedAt: time.Now().UTC()}
	if err := a.CreateRole(context.Background(), role); err != nil {
		t.Fatal(err)
	}

	if err := a.DeleteRole(context.Background(), "t1", "r1"); err != nil {
		t.Fatalf("DeleteRole: %v", err)
	}

	_, err := a.GetRoleByID(context.Background(), "t1", "r1")
	if err != sql.ErrNoRows {
		t.Errorf("expected sql.ErrNoRows, got %v", err)
	}
}

func TestAssignRoleToUser_Idempotent(t *testing.T) {
	a := newTestAdapter(t)
	createTestTenant(t, a, "t1", "acme")
	createTestUser(t, a, "t1", "u1", "hank@acme.com")
	role := &adapter.Role{ID: "r1", TenantID: "t1", Name: "admin", CreatedAt: time.Now().UTC()}
	if err := a.CreateRole(context.Background(), role); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	if err := a.AssignRoleToUser(ctx, "t1", "u1", "r1"); err != nil {
		t.Fatalf("first AssignRoleToUser: %v", err)
	}
	// INSERT OR IGNORE means re-assigning should not error
	if err := a.AssignRoleToUser(ctx, "t1", "u1", "r1"); err != nil {
		t.Fatalf("second AssignRoleToUser: %v", err)
	}
}

func TestRemoveRoleFromUser(t *testing.T) {
	a := newTestAdapter(t)
	createTestTenant(t, a, "t1", "acme")
	createTestUser(t, a, "t1", "u1", "iris@acme.com")
	role := &adapter.Role{ID: "r1", TenantID: "t1", Name: "admin", CreatedAt: time.Now().UTC()}
	if err := a.CreateRole(context.Background(), role); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	if err := a.AssignRoleToUser(ctx, "t1", "u1", "r1"); err != nil {
		t.Fatal(err)
	}

	if err := a.RemoveRoleFromUser(ctx, "t1", "u1", "r1"); err != nil {
		t.Fatalf("RemoveRoleFromUser: %v", err)
	}
}

func TestCreatePermission_ListPermissions(t *testing.T) {
	a := newTestAdapter(t)
	createTestTenant(t, a, "t1", "acme")

	ctx := context.Background()
	perms := []*adapter.Permission{
		{ID: "p1", TenantID: "t1", Name: "read:users", Resource: "users", Action: "read"},
		{ID: "p2", TenantID: "t1", Name: "write:users", Resource: "users", Action: "write"},
	}
	for _, p := range perms {
		if err := a.CreatePermission(ctx, p); err != nil {
			t.Fatalf("CreatePermission: %v", err)
		}
	}

	got, err := a.ListPermissions(ctx, "t1")
	if err != nil {
		t.Fatalf("ListPermissions: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("len = %d, want 2", len(got))
	}
}

func TestAssignPermissionToRole_RemovePermissionFromRole(t *testing.T) {
	a := newTestAdapter(t)
	createTestTenant(t, a, "t1", "acme")

	ctx := context.Background()
	role := &adapter.Role{ID: "r1", TenantID: "t1", Name: "admin", CreatedAt: time.Now().UTC()}
	if err := a.CreateRole(ctx, role); err != nil {
		t.Fatal(err)
	}
	perm := &adapter.Permission{ID: "p1", TenantID: "t1", Name: "read:users", Resource: "users", Action: "read"}
	if err := a.CreatePermission(ctx, perm); err != nil {
		t.Fatal(err)
	}

	if err := a.AssignPermissionToRole(ctx, "t1", "r1", "p1"); err != nil {
		t.Fatalf("AssignPermissionToRole: %v", err)
	}

	if err := a.RemovePermissionFromRole(ctx, "t1", "r1", "p1"); err != nil {
		t.Fatalf("RemovePermissionFromRole: %v", err)
	}
}

func TestCreateTenant_EmptyMetadata(t *testing.T) {
	a := newTestAdapter(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	tenant := &adapter.Tenant{
		ID:        "t1",
		Name:      "Bare Tenant",
		Slug:      "bare",
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := a.CreateTenant(context.Background(), tenant); err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}

	got, err := a.GetTenantByID(context.Background(), "t1")
	if err != nil {
		t.Fatalf("GetTenantByID: %v", err)
	}
	if got.Name != "Bare Tenant" {
		t.Errorf("Name = %q, want %q", got.Name, "Bare Tenant")
	}
}

func TestLogAudit_ListAuditEntries(t *testing.T) {
	a := newTestAdapter(t)
	createTestTenant(t, a, "t1", "acme")

	ctx := context.Background()
	baseTime := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	entries := []*adapter.AuditEntry{
		{ID: "a1", TenantID: "t1", UserID: "u1", Action: "login", Resource: "session", Detail: "success", IPAddress: "10.0.0.1", CreatedAt: baseTime},
		{ID: "a2", TenantID: "t1", UserID: "u1", Action: "update", Resource: "user", Detail: "changed email", IPAddress: "10.0.0.1", CreatedAt: baseTime.Add(time.Minute)},
		{ID: "a3", TenantID: "t1", UserID: "u2", Action: "delete", Resource: "user", Detail: "removed", IPAddress: "10.0.0.2", CreatedAt: baseTime.Add(2 * time.Minute)},
	}
	for _, e := range entries {
		if err := a.LogAudit(ctx, e); err != nil {
			t.Fatalf("LogAudit: %v", err)
		}
	}

	got, err := a.ListAuditEntries(ctx, "t1", 100, 0)
	if err != nil {
		t.Fatalf("ListAuditEntries: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3", len(got))
	}

	// Verify DESC ordering by created_at
	if got[0].ID != "a3" {
		t.Errorf("first entry ID = %q, want %q (most recent)", got[0].ID, "a3")
	}
	if got[2].ID != "a1" {
		t.Errorf("last entry ID = %q, want %q (oldest)", got[2].ID, "a1")
	}
}
