# Fiber Starter Kit

Starter kit REST API berbasis Go dan Fiber dengan PostgreSQL, Redis-backed authentication, JWT Bearer, RBAC, serta format respons JSON seragam.

## Status Implementasi

Fondasi aplikasi dan authentication sudah tersedia:

- Typed environment configuration dan validation.
- Structured JSON logging menggunakan `log/slog`.
- Fiber application dan graceful shutdown.
- PostgreSQL/GORM dan Redis clients tanpa `AutoMigrate`.
- Request ID, recovery, security headers, CORS, access log, dan body limit.
- Redis-backed rate limiting atomik untuk seluruh endpoint `/api/v1`.
- Global uniform JSON error handler.
- Liveness dan readiness endpoints.
- Argon2id password verification dan JWT HS256 tervalidasi.
- Redis-backed multi-session registry dengan refresh rotation atomik dan reuse detection.
- Endpoint login, refresh, logout sesi saat ini, dan current user.
- Middleware authentication yang memeriksa JWT, Redis, dan status user PostgreSQL.
- Schema Goose untuk users, roles, permissions, dan mapping RBAC.
- Permission middleware yang membaca assignment terkini dari PostgreSQL.
- Endpoint management user, role, katalog permission, dan assignment RBAC.
- Bootstrap administrator eksplisit dan idempoten, tanpa akun atau password default.
- Safeguard role sistem dan admin sistem aktif terakhir.
- Integration test opt-in untuk PostgreSQL repository dan Redis session rotation/reuse.

Pekerjaan berikutnya mencakup perluasan integration test lintas endpoint dan deployment hardening.

## Persyaratan

- Go sesuai versi pada `go.mod`.
- PostgreSQL.
- Redis.
- Docker Compose opsional untuk service development lokal.

## Setup Lokal

1. Buat konfigurasi lokal:

   `cp .env.example .env`

2. Ganti `JWT_SIGNING_KEY` dengan secret acak minimal 32 karakter. Jangan commit `.env`.

3. Siapkan PostgreSQL yang sudah dimigrasi dan isi konfigurasi `DB_*`. Jalankan Redis lokal atau gunakan `make compose-up` dari `apps/api/` untuk menjalankan Redis saja. Untuk menjalankan API dan web di Docker, ikuti [quickstart monorepo](../../README.md#quickstart--docker-desktop--wsl-2).

4. Unduh dependency:

   `go mod download`

5. Jalankan API:

   `make run`

Server default berjalan pada `http://localhost:8080`.

## Endpoints

Health:

- `GET /health/live`: memastikan proses HTTP hidup.
- `GET /health/ready`: memastikan PostgreSQL dan Redis dapat diakses.

Authentication:

- `POST /api/v1/auth/login`: login dengan field `login` (email atau username) dan `password`.
- `POST /api/v1/auth/refresh`: rotasi one-time refresh token dan perpanjang idle session.
- `POST /api/v1/auth/logout`: cabut sesi Bearer access token saat ini.
- `GET /api/v1/auth/me`: ambil user aktif dari request terautentikasi.

Session menggunakan sliding idle expiration. Dengan default saat ini, access token berlaku 15 menit dan refresh token berlaku tujuh hari sejak login atau refresh terakhir. Frontend harus melakukan auto-refresh dengan mekanisme single-flight, mengganti kedua token dari respons terbaru, lalu retry request tertahan. Jika user idle melewati refresh TTL atau refresh ditolak, user harus login kembali.

Seluruh endpoint `/api/v1` dibatasi per alamat IP menggunakan counter fixed-window atomik di Redis. Default-nya 120 request per menit melalui `RATE_LIMIT_REQUESTS` dan `RATE_LIMIT_WINDOW`; health endpoint tidak dihitung. Respons menyertakan header `X-RateLimit-*`, dan limit terlampaui menghasilkan `429` dengan `Retry-After`. Jika Redis tidak tersedia, middleware fail closed dengan `503`.

Management (Bearer token dan permission terkait wajib):

- `GET|POST /api/v1/users`, `GET|PATCH|DELETE /api/v1/users/:id`.
- `GET /api/v1/users/:id/roles` dan `PUT /api/v1/users/:id/roles`.
- `GET|POST /api/v1/roles`, `PATCH|DELETE /api/v1/roles/:id`.
- `GET /api/v1/roles/:id/permissions` dan `PUT /api/v1/roles/:id/permissions`.
- `GET /api/v1/permissions`.

### Bootstrap administrator

Tidak ada public registration atau credential default. Setelah migration `Up` dijalankan ke database yang sudah diverifikasi, isi `BOOTSTRAP_ADMIN_USERNAME`, `BOOTSTRAP_ADMIN_EMAIL`, `BOOTSTRAP_ADMIN_PASSWORD`, dan `BOOTSTRAP_ADMIN_NAME` secara lokal, lalu jalankan `make bootstrap-admin` secara eksplisit. Command ini idempoten: katalog permission disinkronkan, role `system-admin` dipastikan tersedia, dan user tersebut diberi seluruh permission. Menjalankan ulang command akan mengganti password akun bootstrap sesuai environment saat itu.

Semua endpoint JSON menggunakan response envelope yang sama. Detail kontrak terdapat di `docs/openapi/openapi.yaml`.

## Quality Commands

- `make fmt`: format seluruh source Go.
- `make test`: jalankan seluruh test; integration test ter-compile tetapi skip sebelum koneksi eksternal.
- `make test-integration`: target test bernama `Integration`; koneksi hanya dilakukan jika `TEST_INTEGRATION=true` dan konfigurasi `TEST_*` aman sudah diekspor.
- `make vet`: jalankan static analysis Go.
- `make build`: kompilasi semua package.
- `make tidy`: rapikan dependency module.

Integration test PostgreSQL menolak nama database yang tidak mengandung `test`, memverifikasi `current_database()`, mengharuskan schema sudah dimigrasikan secara eksplisit, dan membungkus write dalam transaction rollback-only. Integration test Redis mengharuskan DB index non-zero dan hanya menghapus key unik milik test; tidak memakai `FLUSHDB`.

## Dokumentasi

Panduan arsitektur, struktur folder, cara menambah fitur, auth, RBAC, migration, dan testing tersedia di `docs/DEVELOPMENT.md`.

Aturan untuk AI coding agent tersedia di `AGENTS.md`.

## Database Safety

Database lokal dianggap menyimpan data nyata. Jangan menjalankan `DROP`, `TRUNCATE`, reset database, destructive down migration, atau restore yang menimpa data tanpa persetujuan eksplisit tepat sebelum eksekusi.
