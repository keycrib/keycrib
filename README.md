# Keycrib

Open-source auth infrastructure that works with your database, not instead of it.

Keycrib is a self-hostable authentication and authorization server written in Go. It supports multiple databases out of the box, ships as a single binary, and can be embedded as a Go library.

## Features

- **Database-agnostic** - PostgreSQL, MySQL, SQLite, MongoDB, DynamoDB
- **Multi-tenant** - tenant isolation, per-tenant settings, configurable rate limits
- **MFA** - TOTP (authenticator apps) and WebAuthn (passkeys)
- **OAuth2** - Google and GitHub, extensible provider interface
- **Email verification & password reset** - pluggable email sender (SMTP built-in)
- **RBAC** - roles, permissions, and user-role assignments per tenant
- **Audit logging** - every auth event is recorded
- **Rate limiting** - per-tenant, per-IP sliding window
- **Single binary** - no runtime dependencies, ~15MB Docker image
- **Embeddable** - import `pkg/auth` directly into your Go service

## Quick Start

### Install

```bash
# From source
go install github.com/keycrib/keycrib/cmd/keycrib@latest

# Or build from repo
git clone https://github.com/keycrib/keycrib.git
cd keycrib
make build
```

### Run

```bash
# Create a .env file
cat > .env << 'EOF'
KEYCRIB_DATABASE_ADAPTER=sqlite
KEYCRIB_DATABASE_URL=keycrib.db
KEYCRIB_JWT_SECRET=change-me-to-something-secure
EOF

# Set up the database and create an admin user
./bin/keycrib migrate
./bin/keycrib seed

# Start the server
./bin/keycrib serve
```

### Try it

```bash
# Register a user
curl -X POST http://localhost:8080/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{"tenant_id":"YOUR_TENANT_ID","email":"user@example.com","password":"secret","display_name":"User"}'

# Login
curl -X POST http://localhost:8080/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"tenant_id":"YOUR_TENANT_ID","email":"user@example.com","password":"secret"}'

# Use the token
curl http://localhost:8080/v1/auth/me \
  -H "Authorization: Bearer YOUR_TOKEN"
```

## Database Adapters

Set `KEYCRIB_DATABASE_ADAPTER` and `KEYCRIB_DATABASE_URL`:

| Adapter | Value | URL Format |
|---------|-------|------------|
| PostgreSQL | `postgres` | `postgres://user:pass@host/db?sslmode=disable` |
| MySQL | `mysql` | `user:pass@tcp(host:3306)/db?parseTime=true` |
| SQLite | `sqlite` | `keycrib.db` |
| MongoDB | `mongodb` | `mongodb://host:27017` (also set `KEYCRIB_MONGODB_DATABASE`) |
| DynamoDB | `dynamodb` | Uses AWS credentials from environment (also set `KEYCRIB_DYNAMODB_TABLE_PREFIX`) |

All adapters support table prefixing via `KEYCRIB_TABLE_PREFIX` to avoid name collisions with existing tables.

## API Endpoints

### Public

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/health` | Health check |
| `POST` | `/v1/auth/register` | Register a new user |
| `POST` | `/v1/auth/login` | Login with email/password |
| `POST` | `/v1/auth/mfa/verify` | Complete MFA challenge |
| `POST` | `/v1/auth/verify/confirm` | Confirm email verification |
| `POST` | `/v1/auth/password/reset` | Request password reset |
| `POST` | `/v1/auth/password/confirm` | Confirm password reset |
| `GET` | `/v1/auth/oauth/{provider}` | Start OAuth flow |
| `GET` | `/v1/auth/oauth/{provider}/callback` | OAuth callback |

### Authenticated (Bearer token required)

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/v1/auth/logout` | Logout (invalidate session) |
| `GET` | `/v1/auth/me` | Get current user |
| `POST` | `/v1/auth/mfa/enroll` | Start TOTP enrollment |
| `POST` | `/v1/auth/mfa/confirm` | Confirm TOTP setup |
| `POST` | `/v1/auth/verify/send` | Send verification email |
| `GET` | `/v1/tenants` | List tenants |
| `POST` | `/v1/tenants` | Create tenant |
| `GET` | `/v1/tenants/{id}` | Get tenant |
| `PUT` | `/v1/tenants/{id}` | Update tenant |
| `DELETE` | `/v1/tenants/{id}` | Delete tenant |
| `GET` | `/v1/users` | List users |
| `GET` | `/v1/users/{id}` | Get user |
| `PUT` | `/v1/users/{id}` | Update user |
| `DELETE` | `/v1/users/{id}` | Delete user |
| `GET` | `/v1/roles` | List roles |
| `POST` | `/v1/roles` | Create role |
| `DELETE` | `/v1/roles/{id}` | Delete role |
| `POST` | `/v1/roles/{id}/assign/{userID}` | Assign role to user |
| `DELETE` | `/v1/roles/{id}/assign/{userID}` | Remove role from user |
| `GET` | `/v1/audit` | List audit log entries |

## Configuration

All configuration is via environment variables. Keycrib automatically reads from a `.env` file if present.

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `KEYCRIB_DATABASE_ADAPTER` | | `postgres` | Database backend |
| `KEYCRIB_DATABASE_URL` | Yes | | Database connection string |
| `KEYCRIB_TABLE_PREFIX` | | _(none)_ | Prefix for all table names |
| `KEYCRIB_JWT_SECRET` | Yes | | Secret key for signing JWTs |
| `KEYCRIB_PORT` | | `8080` | HTTP server port |
| `KEYCRIB_TOKEN_EXPIRY_MINUTES` | | `60` | JWT token lifetime |
| `KEYCRIB_LOG_LEVEL` | | `info` | Log level |
| `KEYCRIB_SMTP_HOST` | | | SMTP server for sending emails |
| `KEYCRIB_SMTP_PORT` | | `587` | SMTP port |
| `KEYCRIB_SMTP_USERNAME` | | | SMTP username |
| `KEYCRIB_SMTP_PASSWORD` | | | SMTP password |
| `KEYCRIB_SMTP_FROM` | | `noreply@keycrib.dev` | From address for emails |
| `KEYCRIB_OAUTH_GOOGLE_CLIENT_ID` | | | Google OAuth client ID |
| `KEYCRIB_OAUTH_GOOGLE_CLIENT_SECRET` | | | Google OAuth client secret |
| `KEYCRIB_OAUTH_GITHUB_CLIENT_ID` | | | GitHub OAuth client ID |
| `KEYCRIB_OAUTH_GITHUB_CLIENT_SECRET` | | | GitHub OAuth client secret |
| `KEYCRIB_OAUTH_CALLBACK_BASE_URL` | | `http://localhost:8080` | Base URL for OAuth callbacks |

## Embed as a Go Library

```go
package main

import (
    "time"

    "github.com/keycrib/keycrib/adapters/sqlite"
    "github.com/keycrib/keycrib/pkg/auth"
)

func main() {
    store, _ := sqlite.New("keycrib.db", "")
    defer store.Close()
    store.Migrate(nil)

    svc := auth.NewService(store, "your-jwt-secret", time.Hour)

    // Register, login, validate tokens — no HTTP server needed
    user, _ := svc.Register(nil, "tenant-1", "user@example.com", "password", "User")
    result, _ := svc.Login(nil, "tenant-1", "user@example.com", "password", "", "")
    claims, _ := svc.ValidateToken(result.Token)
}
```

## Docker

```bash
docker run -e KEYCRIB_DATABASE_ADAPTER=sqlite \
           -e KEYCRIB_DATABASE_URL=/data/keycrib.db \
           -e KEYCRIB_JWT_SECRET=your-secret \
           -v keycrib-data:/data \
           -p 8080:8080 \
           ghcr.io/keycrib/keycrib:latest
```

## Project Structure

```
cmd/keycrib/          CLI entrypoint (serve, migrate, seed)
pkg/
  adapter/            StorageAdapter interface and types
  auth/               Core auth service (register, login, MFA, verification)
  email/              EmailSender interface and SMTP implementation
  mfa/                TOTP and WebAuthn
  oauth/              OAuth2 provider framework (Google, GitHub)
  ratelimit/          Per-tenant sliding window rate limiter
internal/
  server/             HTTP server and route handlers
  middleware/         JWT auth middleware
  config/             Environment-based configuration
adapters/
  postgres/           PostgreSQL adapter (pgx)
  sqlite/             SQLite adapter (modernc.org/sqlite)
  mysql/              MySQL adapter (go-sql-driver/mysql)
  mongodb/            MongoDB adapter (mongo-driver/v2)
  dynamodb/           DynamoDB adapter (aws-sdk-go-v2)
```

## License

MIT - see [LICENSE](LICENSE).
