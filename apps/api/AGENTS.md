# AI Agent Guidelines — Fiber Starter Kit

You are an expert Go backend assistant working in this repository. Build a secure, maintainable REST API with Go and Fiber. Follow these rules for every change.

## 1. Project Goals and Scope

This repository is a reusable API starter kit. Its baseline capabilities are:

- Authentication with short-lived JWT access tokens and rotating refresh tokens.
- Redis-backed server-side sessions and token registries; never store plaintext JWTs.
- Bearer authentication through `Authorization: Bearer <access_token>`.
- Authentication middleware that validates JWT claims, the Redis session, and the current user state.
- RBAC authorization using users, roles, permissions, user-role mappings, and role-permission mappings.
- Uniform JSON responses for successful requests and all errors.
- PostgreSQL persistence, versioned migrations, validation, structured logging, and automated tests.
- OpenAPI documentation for public HTTP endpoints.

Do not copy Laravel implementation details into Go. Preserve the useful behavior and domain concepts from `../laravel-starter-kit`, but implement them idiomatically in Go.

## 2. Approved Technical Direction

Use the version pinned in `go.mod`; do not silently upgrade major versions.

- HTTP framework: Fiber.
- Database: PostgreSQL.
- ORM: GORM, isolated behind feature repositories where persistence logic is non-trivial.
- Migrations: Goose SQL migrations in `migrations/`.
- Session/token registry: Redis using `github.com/redis/go-redis/v9`.
- JWT: `github.com/golang-jwt/jwt/v5`.
- Password hashing: Argon2id using `golang.org/x/crypto/argon2`.
- Validation: `github.com/go-playground/validator/v10`.
- Identifiers: RFC 9562 UUIDv7.
- Logging: Go `log/slog` with JSON output; avoid package-global loggers.
- Configuration: environment variables loaded into a typed config struct.
- API specification: OpenAPI under `docs/openapi/`.
- Testing: standard `testing` package, table-driven tests, and test doubles only at real boundaries.

Before adding a dependency, verify that the standard library or an existing dependency cannot solve the problem. Prefer actively maintained libraries and pin versions through `go.mod`/`go.sum`.

## 3. Architecture

Use a feature-first modular monolith. Keep dependency flow simple:

`router -> middleware/handler -> service -> repository -> database`

Target structure:

```text
.
├── cmd/api/main.go                 # process entry point; wiring only
├── internal/
│   ├── app/                        # application construction and lifecycle
│   ├── config/                     # typed environment configuration
│   ├── platform/
│   │   ├── database/               # PostgreSQL/GORM connection
│   │   ├── logger/                 # slog construction
│   │   ├── redis/                  # Redis client and health checks
│   │   └── token/                  # JWT signing and verification primitives
│   ├── http/
│   │   ├── middleware/             # recovery, request ID, auth, RBAC, logging
│   │   └── router.go               # route registration and version grouping
│   ├── modules/
│   │   ├── auth/                   # login, refresh, logout, current user
│   │   ├── user/                   # user management
│   │   └── rbac/                   # roles, permissions, assignments
│   └── shared/
│       ├── apperror/               # typed application errors
│       ├── pagination/             # pagination request/result types
│       ├── response/               # the only HTTP response writer
│       └── validation/             # validator setup and error mapping
├── migrations/                     # ordered Goose SQL migrations
├── docs/
│   ├── DEVELOPMENT.md              # human development guide
│   └── openapi/                    # OpenAPI specification
├── tests/                          # cross-module/integration helpers and tests
├── .env.example                    # documented, non-secret defaults
├── Makefile                        # repeatable developer commands
├── go.mod
└── go.sum
```

Inside a module, use only files that add value, commonly:

- `entity.go`: persisted/domain types.
- `dto.go`: HTTP input and output types; never expose entities directly.
- `repository.go`: persistence operations.
- `service.go`: business rules and transaction boundaries.
- `handler.go`: parse, validate, call service, and write response.
- `routes.go`: module route registration.
- `*_test.go`: tests next to the code they exercise.

Do not create generic base repositories, “utils” dumping grounds, or interfaces for every struct. Define small interfaces at the consuming boundary only when they improve testing or decoupling. Avoid circular module dependencies.

## 4. Coding Conventions

- Write code, identifiers, comments, database names, logs, and API field names in English.
- Write client-facing response and validation messages in Bahasa Indonesia.
- Follow standard Go naming and Effective Go conventions; avoid stuttering names.
- Always pass `context.Context` through service and repository operations.
- Return errors; do not panic for expected conditions. Recovery middleware is only a last safety net.
- Wrap errors with useful context using `%w`, but never leak internals to clients.
- Keep handlers thin and deterministic. Business rules belong in services.
- Keep `main.go` limited to configuration, dependency wiring, startup, and graceful shutdown.
- Use constructor injection. Do not use mutable package-global state or service locators.
- Use explicit request/response DTOs. Never bind arbitrary payloads directly into database entities.
- Use UTC internally and RFC 3339 timestamps in JSON.
- Use `gofmt`; imports must be organized by `goimports` when configured.
- Add comments to exported identifiers when their purpose is not obvious.

## 5. Database Standards

- Use UUIDv7 primary keys for standalone entity tables.
- Join tables such as `user_roles` and `role_permissions` use composite primary keys and must not have surrogate `id` columns.
- Use `created_at`, `updated_at`, and nullable `deleted_at` on mutable entities that require soft deletion.
- Add `created_by`, `updated_by`, and `deleted_by` where audit attribution is meaningful.
- Define explicit foreign keys, unique constraints, indexes, and delete behavior in migrations.
- Store normalized email addresses and enforce uniqueness in the database.
- Never use `AutoMigrate` as the schema migration mechanism. Schema changes require forward and backward Goose migrations.
- Prevent N+1 queries and select only needed columns for list endpoints.
- Use a database transaction for multi-step writes, mapping changes, token rotation, and other operations that must be atomic.
- Map unique/foreign-key violations to stable application errors; do not return raw database errors.

### Database Safety — Critical

- Never run destructive or reset commands (`DROP`, `TRUNCATE`, database reset, destructive down migration, or data-overwriting restore) without explicit approval immediately before execution.
- Treat every local database as persistent real data.
- Before any potentially destructive command, show and verify the resolved connection and database name.
- Automated tests must use an isolated test database and must never point to development, staging, or production data.

## 6. Authentication, Redis Sessions, and Token Security

- Hash passwords with Argon2id using a versioned encoded format containing algorithm parameters, salt, and hash.
- Never log or persist plaintext passwords, access tokens, refresh tokens, signing keys, or reset secrets.
- Access and refresh JWTs must include at least `sub`, `sid`, `jti`, `type`, `iss`, `aud`, `iat`, and `exp`; validate algorithm, issuer, audience, type, and time claims.
- Access tokens must be short-lived. Their TTL is configurable.
- Redis is the authoritative server-side session and token registry. Store only a SHA-256 hash of the JWT `jti` (or an equally safe random token identifier), token type, session ID, user ID, status, and expiry metadata; never store the raw JWT.
- Every Redis token and session key must have an explicit TTL no longer than the represented credential/session lifetime. Use a namespaced key format such as `auth:token:<jti_hash>`, `auth:session:<sid>`, and `auth:user_sessions:<user_id>`.
- Refresh tokens must be longer-lived and one-time-use. Rotate their Redis records atomically using a Redis transaction or Lua script; concurrent refresh requests must not both succeed.
- Authentication uses sliding idle expiration: every successful refresh issues a new refresh token whose expiry and Redis session TTL start again from refresh time. An active user can remain signed in; an idle user is signed out after `JWT_REFRESH_TTL`.
- The frontend must auto-refresh before access expiry or after an access-token `401`, replace both tokens atomically, and use a single-flight queue so concurrent requests never submit the same one-time refresh token more than once.
- Detect refresh-token reuse and revoke the affected session/family. Keep only the minimum tombstone metadata needed for reuse detection, with a bounded TTL.
- Logout revokes the current Redis session and all token records associated with it. Password changes, disabled/deleted users, or critical account changes must revoke all sessions for that user.
- The authentication middleware must first validate the JWT cryptographically, then require the matching active token and session in Redis, verify `sub`/`sid`/token type consistency, and confirm that the current user still exists, is active, and is not deleted before creating a principal.
- Missing, expired, revoked, or mismatched token/session data returns `401`. An authenticated user lacking permission receives `403`. If Redis is unavailable, fail closed and return a safe service-unavailable error; never bypass session validation.
- The authentication middleware stores a typed principal in request-local context. Handlers must not parse JWTs or query session keys themselves.
- Do not put sensitive data or permission lists in JWT claims. Resolve current authorization from the database or a bounded cache with explicit invalidation.
- Compare secrets in constant time where applicable.

Baseline auth endpoints under `/api/v1/auth`:

- `POST /login`
- `POST /refresh`
- `POST /logout`
- `GET /me`

Public registration is optional and must not be enabled unless explicitly requested. Initial privileged users should be created through a controlled seed/bootstrap flow.

## 7. RBAC Rules

Use these core relations:

- `users`
- `roles`
- `permissions`
- `user_roles(user_id, role_id)`
- `role_permissions(role_id, permission_id)`

Permission codes follow `resource.action`, for example `users.read`, `users.create`, `users.update`, `users.delete`, `roles.assign`.

- Protect routes with both authentication and explicit permission middleware.
- Use least privilege; never grant access merely because a user is authenticated.
- Centralize permission checks. Do not scatter role-name comparisons through handlers.
- Prefer permission checks over hard-coded role checks. A protected system role may be used only for bootstrap safeguards.
- Role/permission assignment changes must be transactional and auditable.
- Seed permissions idempotently. Never replace all production assignments as a side effect of application startup.

Example route intent:

```go
users.Get("/", authorize.Require("users.read"), userHandler.List)
users.Post("/", authorize.Require("users.create"), userHandler.Create)
```

## 8. Uniform HTTP Contract

All JSON responses must be written through `internal/shared/response`. Handlers must not call `c.JSON` directly.

Successful response:

```json
{
  "success": true,
  "message": "Data berhasil diambil.",
  "data": {},
  "meta": null,
  "error": null,
  "request_id": "..."
}
```

Error response:

```json
{
  "success": false,
  "message": "Data tidak valid.",
  "data": null,
  "meta": null,
  "error": {
    "code": "VALIDATION_ERROR",
    "details": {
      "email": ["Email wajib diisi."]
    }
  },
  "request_id": "..."
}
```

For paginated lists, `meta` contains `page`, `per_page`, `total`, and `total_pages`. Use stable machine-readable error codes.

HTTP status guidance:

- `200` read/update/login success.
- `201` resource created.
- `204` only when no JSON body is intentionally returned; otherwise use `200` with the envelope.
- `400` malformed request.
- `401` missing, invalid, or expired authentication.
- `403` insufficient permission.
- `404` resource/route not found.
- `409` duplicate or state conflict.
- `422` semantic validation failure.
- `429` rate limit exceeded.
- `500` unexpected server error with no internal details exposed.

The global error handler must convert validation, auth, domain, database, unknown-route, method, panic, and unexpected errors to this contract. Preserve security headers and request IDs on error paths.

## 9. HTTP and API Practices

- Version API routes under `/api/v1`.
- Use plural nouns and standard HTTP semantics.
- Apply body-size limits, security headers, recovery, request ID, structured access logging, CORS configuration, and rate limiting centrally.
- Configure CORS explicitly; never combine wildcard origins with credentials.
- Parse and validate pagination/filter/sort parameters through allowlists.
- Do not expose password hashes, token hashes, internal audit fields, or soft-delete internals.
- Generate or update OpenAPI documentation whenever an endpoint contract changes.
- Keep health/readiness endpoints free of sensitive details.

## 10. Configuration and Secrets

- Read configuration once at startup into a validated typed struct.
- Keep `.env.example` complete and safe. Never commit `.env`, credentials, private keys, or real tokens.
- Fail fast when required config is missing or invalid.
- Separate server, database, Redis, JWT, CORS, rate-limit, and logging settings.
- Require authenticated/TLS Redis configuration where appropriate, use short connection timeouts, and never include Redis credentials in logs.
- Environment variables override safe defaults; production must not rely on development defaults.

## 11. Testing and Quality Gates

For each behavior, add the smallest useful tests:

- Unit tests for services, validation mapping, password hashing, token validation, and permission decisions.
- Handler tests for status codes and the exact response envelope.
- Repository/integration tests against isolated PostgreSQL and Redis test instances when persistence behavior matters.
- Security tests for expired/wrong-type tokens, invalid issuer/audience/algorithm, missing or revoked Redis sessions, disabled/deleted users, Redis failure, refresh races/reuse, and forbidden permissions.

Before marking work complete, run the relevant subset of:

1. `gofmt`/`goimports` on changed Go files.
2. `go vet ./...`.
3. `go test ./...` (or the smallest relevant package during iteration, then all tests before a broad change is complete).
4. `go build ./...`.

Do not claim validation passed unless it was actually run. Report any command that could not run and why.

## 12. Agent Workflow

1. Explore related files and existing conventions before editing.
2. Make the smallest coherent change; do not refactor unrelated code.
3. Update migrations, OpenAPI, `.env.example`, and documentation when a contract/config/schema changes.
4. Preserve backward compatibility unless a breaking change is explicitly approved.
5. Never weaken auth, validation, auditability, or database safety to make a test pass.
6. Prefer clear code over clever abstractions.
7. Consult `docs/DEVELOPMENT.md` for the intended developer workflow and keep it synchronized with the implementation.
