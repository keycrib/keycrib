package dynamodb

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/keycrib/keycrib/pkg/adapter"
)

type item map[string]types.AttributeValue

type Adapter struct {
	client    *dynamodb.Client
	tableName string
}

func New(cfg aws.Config, tablePrefix string) *Adapter {
	return &Adapter{
		client:    dynamodb.NewFromConfig(cfg),
		tableName: tablePrefix + "_data",
	}
}

func (a *Adapter) Close() error {
	return nil
}

func (a *Adapter) Migrate(ctx context.Context) error {
	_, err := a.client.CreateTable(ctx, &dynamodb.CreateTableInput{
		TableName: &a.tableName,
		KeySchema: []types.KeySchemaElement{
			{AttributeName: aws.String("PK"), KeyType: types.KeyTypeHash},
			{AttributeName: aws.String("SK"), KeyType: types.KeyTypeRange},
		},
		AttributeDefinitions: []types.AttributeDefinition{
			{AttributeName: aws.String("PK"), AttributeType: types.ScalarAttributeTypeS},
			{AttributeName: aws.String("SK"), AttributeType: types.ScalarAttributeTypeS},
			{AttributeName: aws.String("GSI1PK"), AttributeType: types.ScalarAttributeTypeS},
			{AttributeName: aws.String("GSI1SK"), AttributeType: types.ScalarAttributeTypeS},
		},
		GlobalSecondaryIndexes: []types.GlobalSecondaryIndex{
			{
				IndexName: aws.String("GSI1"),
				KeySchema: []types.KeySchemaElement{
					{AttributeName: aws.String("GSI1PK"), KeyType: types.KeyTypeHash},
					{AttributeName: aws.String("GSI1SK"), KeyType: types.KeyTypeRange},
				},
				Projection: &types.Projection{ProjectionType: types.ProjectionTypeAll},
				ProvisionedThroughput: &types.ProvisionedThroughput{
					ReadCapacityUnits:  aws.Int64(5),
					WriteCapacityUnits: aws.Int64(5),
				},
			},
		},
		ProvisionedThroughput: &types.ProvisionedThroughput{
			ReadCapacityUnits:  aws.Int64(5),
			WriteCapacityUnits: aws.Int64(5),
		},
	})
	if err != nil {
		var riue *types.ResourceInUseException
		if errors.As(err, &riue) {
			return nil
		}
		return fmt.Errorf("dynamodb: create table: %w", err)
	}
	return nil
}

// --- helpers ---

func ss(s string) *types.AttributeValueMemberS {
	return &types.AttributeValueMemberS{Value: s}
}

func ts(t time.Time) *types.AttributeValueMemberS {
	return &types.AttributeValueMemberS{Value: t.Format(time.RFC3339Nano)}
}

func parseTime(m item, key string) time.Time {
	if v, ok := m[key].(*types.AttributeValueMemberS); ok {
		t, _ := time.Parse(time.RFC3339Nano, v.Value)
		return t
	}
	return time.Time{}
}

func getString(m item, key string) string {
	if v, ok := m[key].(*types.AttributeValueMemberS); ok {
		return v.Value
	}
	return ""
}

func getBool(m item, key string) bool {
	if v, ok := m[key].(*types.AttributeValueMemberBOOL); ok {
		return v.Value
	}
	return false
}

func getUint32(m item, key string) uint32 {
	if v, ok := m[key].(*types.AttributeValueMemberN); ok {
		var n uint32
		fmt.Sscanf(v.Value, "%d", &n)
		return n
	}
	return 0
}

func getBytes(m item, key string) []byte {
	if v, ok := m[key].(*types.AttributeValueMemberS); ok && v.Value != "" {
		b, _ := base64.StdEncoding.DecodeString(v.Value)
		return b
	}
	return nil
}

func getStringSlice(m item, key string) []string {
	if v, ok := m[key].(*types.AttributeValueMemberL); ok {
		var out []string
		for _, elem := range v.Value {
			if s, ok := elem.(*types.AttributeValueMemberS); ok {
				out = append(out, s.Value)
			}
		}
		return out
	}
	return nil
}

func getStringMap(m item, key string) map[string]string {
	if v, ok := m[key].(*types.AttributeValueMemberS); ok && v.Value != "" {
		var out map[string]string
		json.Unmarshal([]byte(v.Value), &out)
		return out
	}
	return nil
}

func stringSliceAV(ss []string) types.AttributeValue {
	if len(ss) == 0 {
		return &types.AttributeValueMemberL{Value: []types.AttributeValue{}}
	}
	vals := make([]types.AttributeValue, len(ss))
	for i, s := range ss {
		vals[i] = &types.AttributeValueMemberS{Value: s}
	}
	return &types.AttributeValueMemberL{Value: vals}
}

func (a *Adapter) putItem(ctx context.Context, m item) error {
	_, err := a.client.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: &a.tableName,
		Item:      m,
	})
	return err
}

func (a *Adapter) getItem(ctx context.Context, pk, sk string) (item, error) {
	out, err := a.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName: &a.tableName,
		Key:       item{"PK": ss(pk), "SK": ss(sk)},
	})
	if err != nil {
		return nil, err
	}
	if out.Item == nil {
		return nil, fmt.Errorf("dynamodb: item not found")
	}
	return out.Item, nil
}

func (a *Adapter) deleteItem(ctx context.Context, pk, sk string) error {
	_, err := a.client.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName: &a.tableName,
		Key:       item{"PK": ss(pk), "SK": ss(sk)},
	})
	return err
}

func (a *Adapter) queryItems(ctx context.Context, pk, skPrefix string, forward bool, limit int) ([]item, error) {
	expr := "PK = :pk AND begins_with(SK, :sk)"
	vals := item{
		":pk": ss(pk),
		":sk": ss(skPrefix),
	}
	input := &dynamodb.QueryInput{
		TableName:                 &a.tableName,
		KeyConditionExpression:    &expr,
		ExpressionAttributeValues: vals,
		ScanIndexForward:          &forward,
	}
	if limit > 0 {
		input.Limit = aws.Int32(int32(limit))
	}
	out, err := a.client.Query(ctx, input)
	if err != nil {
		return nil, err
	}
	return toItems(out.Items), nil
}

func (a *Adapter) queryGSI1(ctx context.Context, gsi1pk, gsi1skPrefix string) ([]item, error) {
	expr := "GSI1PK = :pk AND begins_with(GSI1SK, :sk)"
	vals := item{
		":pk": ss(gsi1pk),
		":sk": ss(gsi1skPrefix),
	}
	indexName := "GSI1"
	input := &dynamodb.QueryInput{
		TableName:                 &a.tableName,
		IndexName:                 &indexName,
		KeyConditionExpression:    &expr,
		ExpressionAttributeValues: vals,
	}
	out, err := a.client.Query(ctx, input)
	if err != nil {
		return nil, err
	}
	return toItems(out.Items), nil
}

func (a *Adapter) queryExactSK(ctx context.Context, pk, sk string) ([]item, error) {
	expr := "PK = :pk AND SK = :sk"
	vals := item{
		":pk": ss(pk),
		":sk": ss(sk),
	}
	out, err := a.client.Query(ctx, &dynamodb.QueryInput{
		TableName:                 &a.tableName,
		KeyConditionExpression:    &expr,
		ExpressionAttributeValues: vals,
	})
	if err != nil {
		return nil, err
	}
	return toItems(out.Items), nil
}

func toItems(raw []map[string]types.AttributeValue) []item {
	result := make([]item, len(raw))
	for i, r := range raw {
		result[i] = item(r)
	}
	return result
}

// --- Users ---

func userItem(u *adapter.User) item {
	meta, _ := json.Marshal(u.Metadata)
	return item{
		"PK":           ss(fmt.Sprintf("TENANT#%s", u.TenantID)),
		"SK":           ss(fmt.Sprintf("USER#%s", u.ID)),
		"EntityType":   ss("User"),
		"ID":           ss(u.ID),
		"TenantID":     ss(u.TenantID),
		"Email":        ss(u.Email),
		"PasswordHash": ss(u.PasswordHash),
		"DisplayName":  ss(u.DisplayName),
		"MFAEnabled":   &types.AttributeValueMemberBOOL{Value: u.MFAEnabled},
		"MFASecret":    ss(u.MFASecret),
		"Roles":        stringSliceAV(u.Roles),
		"Metadata":     ss(string(meta)),
		"Verified":     &types.AttributeValueMemberBOOL{Value: u.Verified},
		"Disabled":     &types.AttributeValueMemberBOOL{Value: u.Disabled},
		"CreatedAt":    ts(u.CreatedAt),
		"UpdatedAt":    ts(u.UpdatedAt),
	}
}

func userEmailItem(u *adapter.User) item {
	return item{
		"PK":         ss(fmt.Sprintf("TENANT#%s#EMAIL#%s", u.TenantID, u.Email)),
		"SK":         ss("USER"),
		"EntityType": ss("UserEmailLookup"),
		"UserID":     ss(u.ID),
		"TenantID":   ss(u.TenantID),
	}
}

func parseUser(m item) *adapter.User {
	return &adapter.User{
		ID:           getString(m, "ID"),
		TenantID:     getString(m, "TenantID"),
		Email:        getString(m, "Email"),
		PasswordHash: getString(m, "PasswordHash"),
		DisplayName:  getString(m, "DisplayName"),
		MFAEnabled:   getBool(m, "MFAEnabled"),
		MFASecret:    getString(m, "MFASecret"),
		Roles:        getStringSlice(m, "Roles"),
		Metadata:     getStringMap(m, "Metadata"),
		Verified:     getBool(m, "Verified"),
		Disabled:     getBool(m, "Disabled"),
		CreatedAt:    parseTime(m, "CreatedAt"),
		UpdatedAt:    parseTime(m, "UpdatedAt"),
	}
}

func (a *Adapter) CreateUser(ctx context.Context, u *adapter.User) error {
	if err := a.putItem(ctx, userItem(u)); err != nil {
		return err
	}
	return a.putItem(ctx, userEmailItem(u))
}

func (a *Adapter) GetUserByID(ctx context.Context, tenantID, userID string) (*adapter.User, error) {
	m, err := a.getItem(ctx, fmt.Sprintf("TENANT#%s", tenantID), fmt.Sprintf("USER#%s", userID))
	if err != nil {
		return nil, err
	}
	return parseUser(m), nil
}

func (a *Adapter) GetUserByEmail(ctx context.Context, tenantID, email string) (*adapter.User, error) {
	m, err := a.getItem(ctx, fmt.Sprintf("TENANT#%s#EMAIL#%s", tenantID, email), "USER")
	if err != nil {
		return nil, err
	}
	userID := getString(m, "UserID")
	return a.GetUserByID(ctx, tenantID, userID)
}

func (a *Adapter) UpdateUser(ctx context.Context, u *adapter.User) error {
	old, err := a.GetUserByID(ctx, u.TenantID, u.ID)
	if err != nil {
		return err
	}
	if old.Email != u.Email {
		_ = a.deleteItem(ctx, fmt.Sprintf("TENANT#%s#EMAIL#%s", u.TenantID, old.Email), "USER")
		if err := a.putItem(ctx, userEmailItem(u)); err != nil {
			return err
		}
	}
	return a.putItem(ctx, userItem(u))
}

func (a *Adapter) DeleteUser(ctx context.Context, tenantID, userID string) error {
	u, err := a.GetUserByID(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	_ = a.deleteItem(ctx, fmt.Sprintf("TENANT#%s#EMAIL#%s", tenantID, u.Email), "USER")
	return a.deleteItem(ctx, fmt.Sprintf("TENANT#%s", tenantID), fmt.Sprintf("USER#%s", userID))
}

func (a *Adapter) ListUsers(ctx context.Context, q adapter.UserQuery) ([]*adapter.User, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 100
	}
	items, err := a.queryItems(ctx, fmt.Sprintf("TENANT#%s", q.TenantID), "USER#", true, limit+q.Offset)
	if err != nil {
		return nil, err
	}
	var users []*adapter.User
	for i, m := range items {
		if i < q.Offset {
			continue
		}
		if len(users) >= limit {
			break
		}
		users = append(users, parseUser(m))
	}
	return users, nil
}

// --- Tenants ---

func tenantItem(t *adapter.Tenant) item {
	settings, _ := json.Marshal(t.Settings)
	meta, _ := json.Marshal(t.Metadata)
	return item{
		"PK":         ss(fmt.Sprintf("TENANT#%s", t.ID)),
		"SK":         ss("TENANT"),
		"EntityType": ss("Tenant"),
		"ID":         ss(t.ID),
		"Name":       ss(t.Name),
		"Slug":       ss(t.Slug),
		"Settings":   ss(string(settings)),
		"Metadata":   ss(string(meta)),
		"CreatedAt":  ts(t.CreatedAt),
		"UpdatedAt":  ts(t.UpdatedAt),
	}
}

func tenantSlugItem(t *adapter.Tenant) item {
	return item{
		"PK":         ss(fmt.Sprintf("TENANT_SLUG#%s", t.Slug)),
		"SK":         ss("TENANT"),
		"EntityType": ss("TenantSlugLookup"),
		"TenantID":   ss(t.ID),
	}
}

func parseTenant(m item) *adapter.Tenant {
	t := &adapter.Tenant{
		ID:        getString(m, "ID"),
		Name:      getString(m, "Name"),
		Slug:      getString(m, "Slug"),
		CreatedAt: parseTime(m, "CreatedAt"),
		UpdatedAt: parseTime(m, "UpdatedAt"),
	}
	if s := getString(m, "Settings"); s != "" {
		json.Unmarshal([]byte(s), &t.Settings)
	}
	t.Metadata = getStringMap(m, "Metadata")
	return t
}

func (a *Adapter) CreateTenant(ctx context.Context, t *adapter.Tenant) error {
	if err := a.putItem(ctx, tenantItem(t)); err != nil {
		return err
	}
	return a.putItem(ctx, tenantSlugItem(t))
}

func (a *Adapter) GetTenantByID(ctx context.Context, tenantID string) (*adapter.Tenant, error) {
	m, err := a.getItem(ctx, fmt.Sprintf("TENANT#%s", tenantID), "TENANT")
	if err != nil {
		return nil, err
	}
	return parseTenant(m), nil
}

func (a *Adapter) GetTenantBySlug(ctx context.Context, slug string) (*adapter.Tenant, error) {
	m, err := a.getItem(ctx, fmt.Sprintf("TENANT_SLUG#%s", slug), "TENANT")
	if err != nil {
		return nil, err
	}
	return a.GetTenantByID(ctx, getString(m, "TenantID"))
}

func (a *Adapter) UpdateTenant(ctx context.Context, t *adapter.Tenant) error {
	old, err := a.GetTenantByID(ctx, t.ID)
	if err != nil {
		return err
	}
	if old.Slug != t.Slug {
		_ = a.deleteItem(ctx, fmt.Sprintf("TENANT_SLUG#%s", old.Slug), "TENANT")
		if err := a.putItem(ctx, tenantSlugItem(t)); err != nil {
			return err
		}
	}
	return a.putItem(ctx, tenantItem(t))
}

func (a *Adapter) DeleteTenant(ctx context.Context, tenantID string) error {
	t, err := a.GetTenantByID(ctx, tenantID)
	if err != nil {
		return err
	}
	_ = a.deleteItem(ctx, fmt.Sprintf("TENANT_SLUG#%s", t.Slug), "TENANT")
	return a.deleteItem(ctx, fmt.Sprintf("TENANT#%s", tenantID), "TENANT")
}

func (a *Adapter) ListTenants(ctx context.Context, limit, offset int) ([]*adapter.Tenant, error) {
	if limit <= 0 {
		limit = 100
	}
	// Scan for all tenant entities since they have different PKs
	expr := "EntityType = :et"
	out, err := a.client.Scan(ctx, &dynamodb.ScanInput{
		TableName:                 &a.tableName,
		FilterExpression:          &expr,
		ExpressionAttributeValues: item{":et": ss("Tenant")},
	})
	if err != nil {
		return nil, err
	}
	var tenants []*adapter.Tenant
	for i, m := range out.Items {
		if i < offset {
			continue
		}
		if len(tenants) >= limit {
			break
		}
		tenants = append(tenants, parseTenant(m))
	}
	return tenants, nil
}

// --- Sessions ---

func sessionItem(s *adapter.Session) item {
	return item{
		"PK":         ss(fmt.Sprintf("SESSION#%s", s.ID)),
		"SK":         ss("SESSION"),
		"EntityType": ss("Session"),
		"GSI1PK":     ss(fmt.Sprintf("TENANT#%s#USER#%s", s.TenantID, s.UserID)),
		"GSI1SK":     ss(fmt.Sprintf("SESSION#%s", s.ID)),
		"ID":         ss(s.ID),
		"UserID":     ss(s.UserID),
		"TenantID":   ss(s.TenantID),
		"Token":      ss(s.Token),
		"IPAddress":  ss(s.IPAddress),
		"UserAgent":  ss(s.UserAgent),
		"ExpiresAt":  ts(s.ExpiresAt),
		"CreatedAt":  ts(s.CreatedAt),
	}
}

func parseSession(m item) *adapter.Session {
	return &adapter.Session{
		ID:        getString(m, "ID"),
		UserID:    getString(m, "UserID"),
		TenantID:  getString(m, "TenantID"),
		Token:     getString(m, "Token"),
		IPAddress: getString(m, "IPAddress"),
		UserAgent: getString(m, "UserAgent"),
		ExpiresAt: parseTime(m, "ExpiresAt"),
		CreatedAt: parseTime(m, "CreatedAt"),
	}
}

func (a *Adapter) CreateSession(ctx context.Context, s *adapter.Session) error {
	return a.putItem(ctx, sessionItem(s))
}

func (a *Adapter) GetSessionByID(ctx context.Context, sessionID string) (*adapter.Session, error) {
	m, err := a.getItem(ctx, fmt.Sprintf("SESSION#%s", sessionID), "SESSION")
	if err != nil {
		return nil, err
	}
	return parseSession(m), nil
}

func (a *Adapter) DeleteSession(ctx context.Context, sessionID string) error {
	return a.deleteItem(ctx, fmt.Sprintf("SESSION#%s", sessionID), "SESSION")
}

func (a *Adapter) DeleteUserSessions(ctx context.Context, tenantID, userID string) error {
	items, err := a.queryGSI1(ctx, fmt.Sprintf("TENANT#%s#USER#%s", tenantID, userID), "SESSION#")
	if err != nil {
		return err
	}
	for _, m := range items {
		pk := getString(m, "PK")
		sk := getString(m, "SK")
		if err := a.deleteItem(ctx, pk, sk); err != nil {
			return err
		}
	}
	return nil
}

// --- Roles ---

func roleItem(r *adapter.Role) item {
	return item{
		"PK":          ss(fmt.Sprintf("TENANT#%s", r.TenantID)),
		"SK":          ss(fmt.Sprintf("ROLE#%s", r.ID)),
		"EntityType":  ss("Role"),
		"ID":          ss(r.ID),
		"TenantID":    ss(r.TenantID),
		"Name":        ss(r.Name),
		"Description": ss(r.Description),
		"Permissions": stringSliceAV(r.Permissions),
		"CreatedAt":   ts(r.CreatedAt),
	}
}

func parseRole(m item) *adapter.Role {
	return &adapter.Role{
		ID:          getString(m, "ID"),
		TenantID:    getString(m, "TenantID"),
		Name:        getString(m, "Name"),
		Description: getString(m, "Description"),
		Permissions: getStringSlice(m, "Permissions"),
		CreatedAt:   parseTime(m, "CreatedAt"),
	}
}

func (a *Adapter) CreateRole(ctx context.Context, r *adapter.Role) error {
	return a.putItem(ctx, roleItem(r))
}

func (a *Adapter) GetRoleByID(ctx context.Context, tenantID, roleID string) (*adapter.Role, error) {
	m, err := a.getItem(ctx, fmt.Sprintf("TENANT#%s", tenantID), fmt.Sprintf("ROLE#%s", roleID))
	if err != nil {
		return nil, err
	}
	return parseRole(m), nil
}

func (a *Adapter) GetRoleByName(ctx context.Context, tenantID, name string) (*adapter.Role, error) {
	items, err := a.queryItems(ctx, fmt.Sprintf("TENANT#%s", tenantID), "ROLE#", true, 0)
	if err != nil {
		return nil, err
	}
	for _, m := range items {
		if getString(m, "Name") == name {
			return parseRole(m), nil
		}
	}
	return nil, fmt.Errorf("dynamodb: role not found")
}

func (a *Adapter) ListRoles(ctx context.Context, tenantID string) ([]*adapter.Role, error) {
	items, err := a.queryItems(ctx, fmt.Sprintf("TENANT#%s", tenantID), "ROLE#", true, 0)
	if err != nil {
		return nil, err
	}
	roles := make([]*adapter.Role, 0, len(items))
	for _, m := range items {
		roles = append(roles, parseRole(m))
	}
	return roles, nil
}

func (a *Adapter) DeleteRole(ctx context.Context, tenantID, roleID string) error {
	return a.deleteItem(ctx, fmt.Sprintf("TENANT#%s", tenantID), fmt.Sprintf("ROLE#%s", roleID))
}

func (a *Adapter) AssignRoleToUser(ctx context.Context, tenantID, userID, roleID string) error {
	return a.putItem(ctx, item{
		"PK":         ss(fmt.Sprintf("TENANT#%s#USER#%s", tenantID, userID)),
		"SK":         ss(fmt.Sprintf("ROLE#%s", roleID)),
		"EntityType": ss("UserRole"),
		"TenantID":   ss(tenantID),
		"UserID":     ss(userID),
		"RoleID":     ss(roleID),
	})
}

func (a *Adapter) RemoveRoleFromUser(ctx context.Context, tenantID, userID, roleID string) error {
	return a.deleteItem(ctx, fmt.Sprintf("TENANT#%s#USER#%s", tenantID, userID), fmt.Sprintf("ROLE#%s", roleID))
}

// --- Permissions ---

func permissionItem(p *adapter.Permission) item {
	return item{
		"PK":         ss(fmt.Sprintf("TENANT#%s", p.TenantID)),
		"SK":         ss(fmt.Sprintf("PERM#%s", p.ID)),
		"EntityType": ss("Permission"),
		"ID":         ss(p.ID),
		"TenantID":   ss(p.TenantID),
		"Name":       ss(p.Name),
		"Resource":   ss(p.Resource),
		"Action":     ss(p.Action),
	}
}

func parsePermission(m item) *adapter.Permission {
	return &adapter.Permission{
		ID:       getString(m, "ID"),
		TenantID: getString(m, "TenantID"),
		Name:     getString(m, "Name"),
		Resource: getString(m, "Resource"),
		Action:   getString(m, "Action"),
	}
}

func (a *Adapter) CreatePermission(ctx context.Context, p *adapter.Permission) error {
	return a.putItem(ctx, permissionItem(p))
}

func (a *Adapter) ListPermissions(ctx context.Context, tenantID string) ([]*adapter.Permission, error) {
	items, err := a.queryItems(ctx, fmt.Sprintf("TENANT#%s", tenantID), "PERM#", true, 0)
	if err != nil {
		return nil, err
	}
	perms := make([]*adapter.Permission, 0, len(items))
	for _, m := range items {
		perms = append(perms, parsePermission(m))
	}
	return perms, nil
}

func (a *Adapter) AssignPermissionToRole(ctx context.Context, tenantID, roleID, permID string) error {
	return a.putItem(ctx, item{
		"PK":           ss(fmt.Sprintf("TENANT#%s#ROLE#%s", tenantID, roleID)),
		"SK":           ss(fmt.Sprintf("PERM#%s", permID)),
		"EntityType":   ss("RolePermission"),
		"TenantID":     ss(tenantID),
		"RoleID":       ss(roleID),
		"PermissionID": ss(permID),
	})
}

func (a *Adapter) RemovePermissionFromRole(ctx context.Context, tenantID, roleID, permID string) error {
	return a.deleteItem(ctx, fmt.Sprintf("TENANT#%s#ROLE#%s", tenantID, roleID), fmt.Sprintf("PERM#%s", permID))
}

// --- OAuth ---

func oauthItem(c *adapter.OAuthConnection) item {
	return item{
		"PK":           ss(fmt.Sprintf("TENANT#%s#OAUTH#%s#%s", c.TenantID, c.Provider, c.ProviderUID)),
		"SK":           ss("OAUTH"),
		"EntityType":   ss("OAuthConnection"),
		"GSI1PK":       ss(fmt.Sprintf("TENANT#%s#USER#%s", c.TenantID, c.UserID)),
		"GSI1SK":       ss(fmt.Sprintf("OAUTH#%s", c.Provider)),
		"ID":           ss(c.ID),
		"TenantID":     ss(c.TenantID),
		"UserID":       ss(c.UserID),
		"Provider":     ss(c.Provider),
		"ProviderUID":  ss(c.ProviderUID),
		"AccessToken":  ss(c.AccessToken),
		"RefreshToken": ss(c.RefreshToken),
		"ExpiresAt":    ts(c.ExpiresAt),
		"CreatedAt":    ts(c.CreatedAt),
	}
}

func parseOAuth(m item) *adapter.OAuthConnection {
	return &adapter.OAuthConnection{
		ID:           getString(m, "ID"),
		TenantID:     getString(m, "TenantID"),
		UserID:       getString(m, "UserID"),
		Provider:     getString(m, "Provider"),
		ProviderUID:  getString(m, "ProviderUID"),
		AccessToken:  getString(m, "AccessToken"),
		RefreshToken: getString(m, "RefreshToken"),
		ExpiresAt:    parseTime(m, "ExpiresAt"),
		CreatedAt:    parseTime(m, "CreatedAt"),
	}
}

func (a *Adapter) CreateOAuthConnection(ctx context.Context, c *adapter.OAuthConnection) error {
	return a.putItem(ctx, oauthItem(c))
}

func (a *Adapter) GetOAuthConnection(ctx context.Context, tenantID, provider, providerUID string) (*adapter.OAuthConnection, error) {
	m, err := a.getItem(ctx, fmt.Sprintf("TENANT#%s#OAUTH#%s#%s", tenantID, provider, providerUID), "OAUTH")
	if err != nil {
		return nil, err
	}
	return parseOAuth(m), nil
}

func (a *Adapter) GetOAuthConnectionsByUser(ctx context.Context, tenantID, userID string) ([]*adapter.OAuthConnection, error) {
	items, err := a.queryGSI1(ctx, fmt.Sprintf("TENANT#%s#USER#%s", tenantID, userID), "OAUTH#")
	if err != nil {
		return nil, err
	}
	conns := make([]*adapter.OAuthConnection, 0, len(items))
	for _, m := range items {
		conns = append(conns, parseOAuth(m))
	}
	return conns, nil
}

func (a *Adapter) DeleteOAuthConnection(ctx context.Context, tenantID, connectionID string) error {
	// Need to find the connection first to get the full PK
	expr := "EntityType = :et AND ID = :id AND TenantID = :tid"
	out, err := a.client.Scan(ctx, &dynamodb.ScanInput{
		TableName:                 &a.tableName,
		FilterExpression:          &expr,
		ExpressionAttributeValues: item{":et": ss("OAuthConnection"), ":id": ss(connectionID), ":tid": ss(tenantID)},
	})
	if err != nil {
		return err
	}
	for _, m := range out.Items {
		pk := getString(m, "PK")
		sk := getString(m, "SK")
		return a.deleteItem(ctx, pk, sk)
	}
	return fmt.Errorf("dynamodb: oauth connection not found")
}

// --- Verification Tokens ---

func verificationTokenItem(t *adapter.VerificationToken) item {
	return item{
		"PK":         ss(fmt.Sprintf("VTOKEN#%s", t.Token)),
		"SK":         ss("VTOKEN"),
		"EntityType": ss("VerificationToken"),
		"GSI1PK":     ss(fmt.Sprintf("TENANT#%s#USER#%s#VTOKEN#%s", t.TenantID, t.UserID, t.Kind)),
		"GSI1SK":     ss(fmt.Sprintf("VTOKEN#%s", t.ID)),
		"ID":         ss(t.ID),
		"TenantID":   ss(t.TenantID),
		"UserID":     ss(t.UserID),
		"Kind":       ss(t.Kind),
		"Token":      ss(t.Token),
		"ExpiresAt":  ts(t.ExpiresAt),
		"CreatedAt":  ts(t.CreatedAt),
	}
}

func parseVerificationToken(m item) *adapter.VerificationToken {
	return &adapter.VerificationToken{
		ID:        getString(m, "ID"),
		TenantID:  getString(m, "TenantID"),
		UserID:    getString(m, "UserID"),
		Kind:      getString(m, "Kind"),
		Token:     getString(m, "Token"),
		ExpiresAt: parseTime(m, "ExpiresAt"),
		CreatedAt: parseTime(m, "CreatedAt"),
	}
}

func (a *Adapter) CreateVerificationToken(ctx context.Context, t *adapter.VerificationToken) error {
	return a.putItem(ctx, verificationTokenItem(t))
}

func (a *Adapter) GetVerificationToken(ctx context.Context, token string) (*adapter.VerificationToken, error) {
	m, err := a.getItem(ctx, fmt.Sprintf("VTOKEN#%s", token), "VTOKEN")
	if err != nil {
		return nil, err
	}
	return parseVerificationToken(m), nil
}

func (a *Adapter) DeleteVerificationToken(ctx context.Context, tokenID string) error {
	// Need to find token by ID since PK uses the token value, not the ID
	expr := "EntityType = :et AND ID = :id"
	out, err := a.client.Scan(ctx, &dynamodb.ScanInput{
		TableName:                 &a.tableName,
		FilterExpression:          &expr,
		ExpressionAttributeValues: item{":et": ss("VerificationToken"), ":id": ss(tokenID)},
	})
	if err != nil {
		return err
	}
	for _, m := range out.Items {
		return a.deleteItem(ctx, getString(m, "PK"), getString(m, "SK"))
	}
	return fmt.Errorf("dynamodb: verification token not found")
}

func (a *Adapter) DeleteVerificationTokensByUser(ctx context.Context, tenantID, userID, kind string) error {
	items, err := a.queryGSI1(ctx, fmt.Sprintf("TENANT#%s#USER#%s#VTOKEN#%s", tenantID, userID, kind), "VTOKEN#")
	if err != nil {
		return err
	}
	for _, m := range items {
		if err := a.deleteItem(ctx, getString(m, "PK"), getString(m, "SK")); err != nil {
			return err
		}
	}
	return nil
}

// --- WebAuthn ---

func webAuthnItem(c *adapter.WebAuthnCredential) item {
	return item{
		"PK":              ss(fmt.Sprintf("TENANT#%s#USER#%s", c.TenantID, c.UserID)),
		"SK":              ss(fmt.Sprintf("WEBAUTHN#%s", c.ID)),
		"EntityType":      ss("WebAuthnCredential"),
		"ID":              ss(c.ID),
		"TenantID":        ss(c.TenantID),
		"UserID":          ss(c.UserID),
		"CredentialID":    ss(base64.StdEncoding.EncodeToString(c.CredentialID)),
		"PublicKey":       ss(base64.StdEncoding.EncodeToString(c.PublicKey)),
		"AttestationType": ss(c.AttestationType),
		"SignCount":       &types.AttributeValueMemberN{Value: fmt.Sprintf("%d", c.SignCount)},
		"Name":            ss(c.Name),
		"CreatedAt":       ts(c.CreatedAt),
	}
}

func parseWebAuthn(m item) *adapter.WebAuthnCredential {
	return &adapter.WebAuthnCredential{
		ID:              getString(m, "ID"),
		TenantID:        getString(m, "TenantID"),
		UserID:          getString(m, "UserID"),
		CredentialID:    getBytes(m, "CredentialID"),
		PublicKey:       getBytes(m, "PublicKey"),
		AttestationType: getString(m, "AttestationType"),
		SignCount:       getUint32(m, "SignCount"),
		Name:            getString(m, "Name"),
		CreatedAt:       parseTime(m, "CreatedAt"),
	}
}

func (a *Adapter) CreateWebAuthnCredential(ctx context.Context, c *adapter.WebAuthnCredential) error {
	return a.putItem(ctx, webAuthnItem(c))
}

func (a *Adapter) GetWebAuthnCredentialsByUser(ctx context.Context, tenantID, userID string) ([]*adapter.WebAuthnCredential, error) {
	items, err := a.queryItems(ctx, fmt.Sprintf("TENANT#%s#USER#%s", tenantID, userID), "WEBAUTHN#", true, 0)
	if err != nil {
		return nil, err
	}
	creds := make([]*adapter.WebAuthnCredential, 0, len(items))
	for _, m := range items {
		creds = append(creds, parseWebAuthn(m))
	}
	return creds, nil
}

func (a *Adapter) DeleteWebAuthnCredential(ctx context.Context, tenantID, credID string) error {
	// Need to find credential to get full PK (includes userID)
	expr := "EntityType = :et AND ID = :id AND TenantID = :tid"
	out, err := a.client.Scan(ctx, &dynamodb.ScanInput{
		TableName:                 &a.tableName,
		FilterExpression:          &expr,
		ExpressionAttributeValues: item{":et": ss("WebAuthnCredential"), ":id": ss(credID), ":tid": ss(tenantID)},
	})
	if err != nil {
		return err
	}
	for _, m := range out.Items {
		return a.deleteItem(ctx, getString(m, "PK"), getString(m, "SK"))
	}
	return fmt.Errorf("dynamodb: webauthn credential not found")
}

func (a *Adapter) UpdateWebAuthnCredentialSignCount(ctx context.Context, tenantID, credID string, signCount uint32) error {
	expr := "EntityType = :et AND ID = :id AND TenantID = :tid"
	out, err := a.client.Scan(ctx, &dynamodb.ScanInput{
		TableName:                 &a.tableName,
		FilterExpression:          &expr,
		ExpressionAttributeValues: item{":et": ss("WebAuthnCredential"), ":id": ss(credID), ":tid": ss(tenantID)},
	})
	if err != nil {
		return err
	}
	if len(out.Items) == 0 {
		return fmt.Errorf("dynamodb: webauthn credential not found")
	}
	m := out.Items[0]
	pk := getString(m, "PK")
	sk := getString(m, "SK")

	updateExpr := "SET SignCount = :sc"
	_, err = a.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 &a.tableName,
		Key:                       item{"PK": ss(pk), "SK": ss(sk)},
		UpdateExpression:          &updateExpr,
		ExpressionAttributeValues: item{":sc": &types.AttributeValueMemberN{Value: fmt.Sprintf("%d", signCount)}},
	})
	return err
}

// --- Audit ---

func auditItem(e *adapter.AuditEntry) item {
	return item{
		"PK":         ss(fmt.Sprintf("TENANT#%s#AUDIT", e.TenantID)),
		"SK":         ss(fmt.Sprintf("%s#%s", e.CreatedAt.Format(time.RFC3339Nano), e.ID)),
		"EntityType": ss("AuditEntry"),
		"ID":         ss(e.ID),
		"TenantID":   ss(e.TenantID),
		"UserID":     ss(e.UserID),
		"Action":     ss(e.Action),
		"Resource":   ss(e.Resource),
		"Detail":     ss(e.Detail),
		"IPAddress":  ss(e.IPAddress),
		"CreatedAt":  ts(e.CreatedAt),
	}
}

func parseAudit(m item) *adapter.AuditEntry {
	return &adapter.AuditEntry{
		ID:        getString(m, "ID"),
		TenantID:  getString(m, "TenantID"),
		UserID:    getString(m, "UserID"),
		Action:    getString(m, "Action"),
		Resource:  getString(m, "Resource"),
		Detail:    getString(m, "Detail"),
		IPAddress: getString(m, "IPAddress"),
		CreatedAt: parseTime(m, "CreatedAt"),
	}
}

func (a *Adapter) LogAudit(ctx context.Context, e *adapter.AuditEntry) error {
	return a.putItem(ctx, auditItem(e))
}

func (a *Adapter) ListAuditEntries(ctx context.Context, tenantID string, limit, offset int) ([]*adapter.AuditEntry, error) {
	if limit <= 0 {
		limit = 100
	}
	items, err := a.queryItems(ctx, fmt.Sprintf("TENANT#%s#AUDIT", tenantID), "", false, limit+offset)
	if err != nil {
		return nil, err
	}
	var entries []*adapter.AuditEntry
	for i, m := range items {
		if i < offset {
			continue
		}
		if len(entries) >= limit {
			break
		}
		entries = append(entries, parseAudit(m))
	}
	return entries, nil
}

// Compile-time interface check
var _ adapter.StorageAdapter = (*Adapter)(nil)

