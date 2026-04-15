package adapter

type TableNames struct {
	Tenants            string
	Users              string
	Sessions           string
	Roles              string
	Permissions        string
	UserRoles          string
	RolePermissions    string
	OAuthConnections   string
	VerificationTokens string
	WebAuthnCredentials string
	AuditLog           string
}

func NewTableNames(prefix string) TableNames {
	return TableNames{
		Tenants:            prefix + "tenants",
		Users:              prefix + "users",
		Sessions:           prefix + "sessions",
		Roles:              prefix + "roles",
		Permissions:        prefix + "permissions",
		UserRoles:          prefix + "user_roles",
		RolePermissions:    prefix + "role_permissions",
		OAuthConnections:   prefix + "oauth_connections",
		VerificationTokens: prefix + "verification_tokens",
		WebAuthnCredentials: prefix + "webauthn_credentials",
		AuditLog:           prefix + "audit_log",
	}
}
