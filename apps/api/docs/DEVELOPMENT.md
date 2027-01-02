# Panduan Development Fiber Starter Kit

Dokumen ini adalah panduan utama untuk mengembangkan `kedavra`. Isinya ditujukan untuk developer yang baru mengenal Go, Fiber, REST API, JWT, dan RBAC.

> Status: fondasi HTTP, authentication, management user/RBAC, bootstrap administrator terkontrol, Redis-backed rate limiting, serta integration-test harness PostgreSQL/Redis yang opt-in telah diimplementasikan. Perluasan integration test lintas endpoint masih merupakan pekerjaan berikutnya. Jika implementasi berubah, dokumen ini juga harus diperbarui.

## 1. Tujuan Project

`kedavra` adalah fondasi backend REST API yang menyediakan:

- Login menggunakan email dan password.
- JWT access token melalui header `Authorization: Bearer <token>`.
- Redis sebagai registry token dan sumber kebenaran sesi server-side.
- Middleware yang memvalidasi JWT, sesi Redis, serta status user saat ini.
- Refresh token yang aman dan dirotasi setiap kali digunakan.
- Logout dan pencabutan sesi.
- Role-Based Access Control (RBAC).
- Format respons JSON yang seragam.
- PostgreSQL, migration, validation, logging, dan automated test.
- Dokumentasi endpoint melalui OpenAPI.
- Service upload file lokal untuk form multipart; lihat [panduan upload](FILE_UPLOADS.md) untuk constructor injection, validasi, dan cleanup jika penyimpanan data gagal. Service ini belum mengubah endpoint user atau menambahkan field foto profil.

Referensi bisnis dapat dilihat di `../laravel-starter-kit`, tetapi kode Go harus tetap idiomatis. Struktur Laravel seperti controller tebal, Eloquent model, trait, atau helper global tidak disalin mentah-mentah.

## Background jobs

Queue Redis menggunakan Asynq tersedia melalui `internal/platform/queue.Client.Dispatch`. Worker berjalan terpisah dengan `make worker`; `make dispatch-example` mengirim satu job contoh. Lihat [panduan queue](QUEUE.md) untuk injection, retry, shutdown, dan batasan durability. Tidak ada email/notification yang dikirim otomatis.

## 2. Konsep Dasar

### 2.1 Alur request

Setiap HTTP request melewati alur berikut:

```text
Client
  -> Router
  -> Global middleware
  -> Authentication middleware (untuk route terproteksi)
  -> Permission middleware (jika permission diperlukan)
  -> Handler
  -> Service
  -> Repository
  -> PostgreSQL / Redis
```

Untuk route terproteksi, authentication middleware memverifikasi JWT secara kriptografis, memeriksa token dan sesi aktif di Redis, lalu memastikan user masih ada, aktif, dan tidak terhapus di PostgreSQL. Jika salah satu pemeriksaan gagal, request tidak diteruskan.

Arah dependency harus tetap dari lapisan luar ke lapisan dalam:

- **Router** menentukan URL, HTTP method, dan middleware.
- **Middleware** menangani kebutuhan lintas endpoint, seperti request ID dan autentikasi.
- **Handler** menerjemahkan HTTP request menjadi pemanggilan service.
- **Service** menjalankan aturan bisnis dan menentukan transaction boundary.
- **Repository** menjalankan query database.
- **Database** menyimpan state aplikasi.

Handler tidak boleh berisi query database atau aturan bisnis kompleks. Repository tidak boleh mengetahui detail HTTP seperti status code atau header.

### 2.2 Authentication dan authorization

Keduanya memiliki tujuan berbeda:

- **Authentication** menjawab: “Siapa pengguna ini?”
- **Authorization** menjawab: “Apa yang boleh dilakukan pengguna ini?”

Contoh:

1. Access token membuktikan bahwa request berasal dari user yang sudah login.
2. Middleware RBAC memeriksa apakah user memiliki permission `users.read`.
3. Jika token tidak valid, API mengembalikan `401 Unauthorized`.
4. Jika token valid tetapi permission tidak ada, API mengembalikan `403 Forbidden`.

### 2.3 Dependency injection

Dependency dibuat saat aplikasi dinyalakan dan diberikan melalui constructor:

```text
Database -> UserRepository -> UserService -> UserHandler
```

Jangan menggunakan variable global untuk database, logger, repository, atau service. Constructor injection membuat dependency terlihat jelas dan mudah diganti dengan test double.

## 3. Struktur Folder

Target struktur repository:

```text
apps/api/
├── cmd/
│   └── api/
│       └── main.go
├── internal/
│   ├── app/
│   ├── config/
│   ├── platform/
│   │   ├── database/
│   │   ├── logger/
│   │   ├── redis/
│   │   └── token/
│   ├── http/
│   │   ├── middleware/
│   │   └── router.go
│   ├── modules/
│   │   ├── auth/
│   │   ├── user/
│   │   └── rbac/
│   └── shared/
│       ├── apperror/
│       ├── pagination/
│       ├── response/
│       └── validation/
├── migrations/
├── docs/
│   ├── DEVELOPMENT.md
│   └── openapi/
├── tests/
├── .env.example
├── .gitignore
├── compose.yml
├── Dockerfile
├── Makefile
├── go.mod
└── go.sum
```

### 3.1 `cmd/api/`

Berisi entry point executable API.

`cmd/api/main.go` hanya bertanggung jawab untuk:

1. Memuat konfigurasi.
2. Membuat logger.
3. Membuka koneksi database.
4. Menyusun dependency aplikasi.
5. Menjalankan HTTP server.
6. Menangani graceful shutdown.

Business logic, query, dan definisi endpoint tidak ditempatkan di `main.go`.

### 3.2 `internal/app/`

Menyusun dan mengelola lifecycle aplikasi. Package ini menjadi composition root yang menghubungkan repository, service, handler, middleware, dan router.

Kode di luar module Go ini tidak dapat mengimpor package di bawah `internal/`, sehingga detail implementasi aplikasi tetap terlindungi.

### 3.3 `internal/config/`

Berisi typed configuration yang dibaca dari environment variable satu kali saat startup.

Contoh kelompok konfigurasi:

- Server: host, port, timeout, environment.
- Database: host, port, name, user, password, SSL mode.
- Redis: address, username, password, database number, TLS, dan timeout.
- JWT: issuer, audience, signing key, access TTL, refresh TTL.
- CORS: daftar origin, method, dan header yang diizinkan.
- Rate limit dan logging.

Konfigurasi wajib divalidasi. Aplikasi harus gagal saat startup jika konfigurasi penting hilang atau tidak valid.

### 3.4 `internal/platform/`

Implementasi teknis yang dipakai oleh fitur.

- `database/`: membuka dan menutup koneksi PostgreSQL/GORM serta konfigurasi connection pool.
- `logger/`: membuat logger JSON berbasis `log/slog`.
- `redis/`: membuka koneksi Redis, mengatur timeout, health check, dan lifecycle client.
- `token/`: signing dan verification JWT; package ini tidak menentukan aturan bisnis login.

### 3.5 `internal/http/`

Concern HTTP yang digunakan lintas module.

`router.go` bertanggung jawab untuk:

- Membuat group `/api/v1`.
- Memasang global middleware.
- Mendaftarkan route dari setiap module.
- Menyediakan handler route-not-found dan method-not-allowed yang seragam.

`middleware/` berisi antara lain:

- Recovery.
- Request ID.
- Structured access log.
- Security headers.
- CORS.
- Body limit.
- Rate limit.
- JWT authentication.
- Permission authorization.

Urutan middleware penting. Request ID, security headers, dan CORS dipasang sebelum rate limiter agar tetap tersedia pada error path. Rate limiter menggunakan fixed window atomik di Redis untuk seluruh `/api/v1`, melewati preflight `OPTIONS`, dan tidak membatasi health endpoint. Identitas client berasal dari IP yang di-hash sebelum menjadi key Redis. Saat Redis gagal, limiter fail closed dengan `503`, bukan melewati proteksi.

### 3.6 `internal/modules/`

Kode dikelompokkan berdasarkan fitur, bukan berdasarkan jenis teknis secara global.

Contoh isi module:

```text
internal/modules/user/
├── entity.go
├── dto.go
├── repository.go
├── service.go
├── handler.go
├── routes.go
├── service_test.go
└── handler_test.go
```

Tidak semua module wajib memiliki semua file. Buat file hanya jika ada tanggung jawab yang nyata.

- `entity.go`: bentuk domain atau data persisten.
- `dto.go`: payload request dan response API.
- `repository.go`: query dan persistence.
- `service.go`: aturan bisnis serta transaction boundary.
- `handler.go`: parsing request, validation, pemanggilan service, dan response.
- `routes.go`: registrasi route dan permission yang diperlukan.
- `*_test.go`: test yang dekat dengan kode yang diuji.

#### Module `auth`

Menangani login, refresh token, logout, dan informasi user aktif. Module ini mengorkestrasi password verification, token issuer, registry token/sesi Redis, dan repository user/RBAC yang diperlukan. Detail key Redis tidak boleh diakses langsung oleh handler.

#### Module `user`

Menangani pengelolaan user, misalnya list, detail, create, update, delete, status akun, dan perubahan password sesuai scope yang disepakati.

#### Module `rbac`

Menangani role, permission, penetapan role kepada user, dan penetapan permission kepada role.

### 3.7 `internal/shared/`

Kode kecil yang benar-benar digunakan lintas module:

- `apperror/`: tipe error aplikasi dan stable error code.
- `pagination/`: parsing input dan metadata pagination.
- `response/`: satu-satunya pembentuk respons JSON HTTP.
- `validation/`: konfigurasi validator dan mapping pesan error Bahasa Indonesia.

Hindari folder `utils` generik. Letakkan kode berdasarkan tanggung jawab yang jelas.

### 3.8 `migrations/`

Berisi migration SQL Goose yang berurutan dan versioned. Setiap perubahan schema harus memiliki bagian `Up` dan `Down` yang masuk akal.

Aplikasi tidak menggunakan GORM `AutoMigrate`. Schema database harus reproducible dan dapat direview melalui migration.

### 3.9 `docs/openapi/`

Berisi spesifikasi OpenAPI. Setiap perubahan endpoint, payload, status code, auth requirement, atau response harus diikuti pembaruan spesifikasi.

### 3.10 `tests/`

Digunakan untuk helper dan test lintas module atau integration test. Unit test yang hanya menguji satu package tetap diletakkan di dekat package tersebut.

## 4. Struktur Database Inti

Minimal terdapat tabel PostgreSQL berikut:

```text
users
roles
permissions
user_roles
role_permissions
```

Token dan sesi aktif tidak disimpan sebagai tabel PostgreSQL; registry tersebut berada di Redis dengan TTL. PostgreSQL tetap menjadi sumber kebenaran data user dan RBAC.

Relasi RBAC:

```text
users --< user_roles >-- roles --< role_permissions >-- permissions
```

Aturan utama:

- `users`, `roles`, dan `permissions` menggunakan UUIDv7.
- `user_roles` memakai composite primary key `(user_id, role_id)` tanpa kolom `id`.
- `role_permissions` memakai composite primary key `(role_id, permission_id)` tanpa kolom `id`.
- Email disimpan dalam bentuk normalized dan diberi unique constraint.
- Foreign key, index, delete behavior, dan constraint didefinisikan eksplisit.
- Data sensitif seperti password hash dan refresh-token hash tidak pernah dikirim ke client.

Contoh permission code:

```text
users.read
users.create
users.update
users.delete
roles.read
roles.create
roles.update
roles.delete
roles.assign
permissions.read
permissions.assign
```

Gunakan permission untuk keputusan akses. Jangan menyebarkan pengecekan nama role seperti `if role == "admin"` di handler.

## 5. Alur Authentication

### 5.1 Login

```text
POST /api/v1/auth/login
  -> validasi email dan password
  -> cari user berdasarkan normalized email
  -> pastikan user aktif dan tidak terhapus
  -> verifikasi hash Argon2id
  -> buat session ID (`sid`) dan JWT access/refresh
  -> simpan registry token dan sesi di Redis dengan TTL
  -> simpan hanya hash `jti`/identifier; jangan simpan JWT mentah
  -> kirim JWT ke client melalui response seragam
```

JWT tetap dikirim dan disimpan oleh client karena digunakan sebagai credential Bearer. Redis tidak menyimpan plaintext JWT; Redis menyimpan hash `jti` atau identifier acak yang aman beserta metadata sesi. Access token berumur pendek, sedangkan refresh token berumur lebih panjang dan hanya digunakan pada endpoint refresh.

### 5.2 Request terautentikasi

Client mengirim header:

```text
Authorization: Bearer <access_token>
```

Middleware menjalankan pemeriksaan secara berurutan:

1. Memastikan format header Bearer benar.
2. Memvalidasi signing algorithm dan signature JWT.
3. Memvalidasi issuer, audience, token type, `iat`, dan `exp`.
4. Mengambil `sub`, session ID (`sid`), dan token ID (`jti`).
5. Menghitung hash `jti`, lalu mencari registry token aktif di Redis.
6. Memastikan Redis token dan session aktif, belum dicabut, belum kedaluwarsa, serta memiliki `sub`, `sid`, dan type yang konsisten dengan JWT.
7. Mengambil user terkini dari PostgreSQL dan memastikan user masih ada, aktif, serta tidak soft-deleted.
8. Menyimpan typed principal pada request-local context.

Handler mengambil principal tersebut dan tidak mem-parsing JWT atau membaca key Redis sendiri. Token/session hilang, kedaluwarsa, dicabut, atau tidak cocok menghasilkan `401`. Jika Redis tidak tersedia, middleware **fail closed** dan mengembalikan error layanan yang aman; autentikasi tidak boleh dilewati.

### 5.3 Refresh token dan sliding session

Refresh token bersifat one-time-use dan menjadi batas waktu idle session:

1. Client mengirim refresh JWT yang aktif.
2. Server memverifikasi JWT, registry token, sesi Redis, dan status user.
3. Server menerbitkan access token serta refresh token baru. `exp` refresh token baru dihitung dari waktu refresh, bukan dari waktu login awal.
4. Redis Lua script secara atomik menandai refresh token lama sebagai terpakai, mengganti registry pasangan token, dan memperpanjang TTL session sampai `JWT_REFRESH_TTL` dari aktivitas refresh terakhir.
5. Dua refresh request konkuren tidak boleh sama-sama berhasil.
6. Pemakaian ulang token lama dianggap sebagai kemungkinan pencurian token.
7. Session family terkait dicabut, sementara tombstone minimum disimpan dengan TTL terbatas untuk mendeteksi reuse.

Dengan default `JWT_ACCESS_TTL=15m` dan `JWT_REFRESH_TTL=168h`, user aktif dapat terus login karena session bergeser tujuh hari setiap refresh. User yang tidak aktif selama tujuh hari tidak lagi dapat refresh dan harus login ulang. Logout manual, akun nonaktif, atau reuse detection juga tetap mengakhiri session.

Backend tidak dapat memulai refresh tanpa request dari client. Frontend wajib menerapkan auto-refresh berikut:

1. Simpan `access_expires_at` dan `refresh_expires_at` dari respons terbaru.
2. Lakukan refresh beberapa saat sebelum access token kedaluwarsa, atau setelah protected request pertama menerima `401`.
3. Gunakan satu proses refresh bersama (**single-flight**). Request lain harus menunggu; jangan mengirim refresh token one-time-use yang sama secara paralel.
4. Setelah refresh sukses, ganti access dan refresh token secara atomik lalu retry request yang tertahan satu kali.
5. Jika refresh mendapat `401`, hapus credential lokal dan arahkan user ke login. Jangan mencoba refresh berulang tanpa batas.
6. Jangan menjalankan auto-refresh untuk kegagalan endpoint `/auth/login` atau `/auth/refresh` sendiri.

Untuk browser, penyimpanan refresh token pada cookie `HttpOnly`, `Secure`, dan `SameSite` lebih aman daripada storage yang dapat dibaca JavaScript. Kontrak saat ini mengembalikan token lewat JSON agar dapat dipakai oleh berbagai jenis client; frontend wajib melindungi penyimpanannya.

### 5.4 Logout

Logout mencabut session Redis saat ini serta seluruh registry token yang terkait. Karena access middleware selalu memeriksa Redis, access JWT dari sesi tersebut langsung tidak dapat digunakan lagi meskipun claim `exp` belum tercapai. Sesi user di perangkat lain tidak ikut dicabut.

Perubahan password, user dinonaktifkan/dihapus, atau perubahan akun kritis harus mencabut seluruh sesi milik user.

Endpoint authentication yang tersedia:

| Method | Path | Authentication |
|---|---|---|
| `POST` | `/api/v1/auth/login` | Public |
| `POST` | `/api/v1/auth/refresh` | Refresh token pada JSON body |
| `POST` | `/api/v1/auth/logout` | Bearer access token |
| `GET` | `/api/v1/auth/me` | Bearer access token |

Tidak ada public registration atau akun default. User awal dibuat melalui command eksplisit `make bootstrap-admin` setelah migration dijalankan ke database yang sudah diverifikasi. Command membaca `BOOTSTRAP_ADMIN_USERNAME`, `BOOTSTRAP_ADMIN_EMAIL`, `BOOTSTRAP_ADMIN_PASSWORD`, dan `BOOTSTRAP_ADMIN_NAME`; password di-hash dengan Argon2id dan tidak boleh dicatat ke log. Bootstrap idempoten menyinkronkan katalog permission, memastikan role sistem, dan menetapkan role tersebut kepada akun bootstrap. Menjalankan ulang command juga mengganti password akun sesuai input terbaru.

### 5.5 Struktur key Redis

Gunakan namespace yang konsisten. Bentuk final dapat disesuaikan saat implementasi, tetapi intent-nya harus seperti berikut:

```text
auth:token:<sha256-jti>        -> metadata token, status, user_id, sid, type
auth:session:<sid>             -> metadata session, user_id, status, expiry
auth:user_sessions:<user_id>   -> index session milik user
auth:used_refresh:<sha256-jti> -> tombstone bounded untuk deteksi reuse
```

Setiap key wajib memiliki TTL eksplisit yang tidak melebihi lifetime credential atau sesi yang diwakili. Jangan simpan raw JWT, password, signing key, atau secret lain di Redis maupun log. Operasi revoke harus membersihkan/index key terkait secara konsisten.

## 6. Alur RBAC

Untuk route terproteksi:

```text
Request
  -> authentication middleware
  -> principal tersedia
  -> permission middleware meminta "users.read"
  -> repository mengecek permission efektif user
  -> lanjut jika tersedia
  -> 403 jika tidak tersedia
```

Contoh intent registrasi route:

```go
users.Get("/", authorize.Require("users.read"), userHandler.List)
users.Post("/", authorize.Require("users.create"), userHandler.Create)
```

Permission harus diambil dari database atau cache dengan TTL terbatas dan mekanisme invalidation. Jangan mengandalkan daftar permission di access token untuk waktu yang panjang karena assignment dapat berubah kapan saja.

## 7. Kontrak Respons JSON

Seluruh handler harus menggunakan package `internal/shared/response`. Jangan memanggil `c.JSON` langsung dari module.

### 7.1 Respons sukses

```json
{
  "success": true,
  "message": "Data berhasil diambil.",
  "data": {},
  "meta": null,
  "error": null,
  "request_id": "0199..."
}
```

### 7.2 Respons list dengan pagination

```json
{
  "success": true,
  "message": "Data berhasil diambil.",
  "data": [],
  "meta": {
    "page": 1,
    "per_page": 20,
    "total": 42,
    "total_pages": 3
  },
  "error": null,
  "request_id": "0199..."
}
```

### 7.3 Respons error

```json
{
  "success": false,
  "message": "Data tidak valid.",
  "data": null,
  "meta": null,
  "error": {
    "code": "VALIDATION_ERROR",
    "details": {
      "email": [
        "Email wajib diisi."
      ]
    }
  },
  "request_id": "0199..."
}
```

`error.code` harus stabil dan bisa dipakai frontend, sedangkan `message` ditujukan untuk manusia. Detail internal, SQL, stack trace, dan secret tidak boleh bocor ke client.

Status code utama:

| Status | Kegunaan |
|---|---|
| `200` | Read, update, login, refresh, atau operasi sukses dengan body |
| `201` | Resource berhasil dibuat |
| `204` | Sukses tanpa body, jika memang disengaja |
| `400` | JSON atau request malformed |
| `401` | Authentication hilang/tidak valid/kedaluwarsa |
| `403` | User terautentikasi tetapi tidak memiliki permission |
| `404` | Resource atau route tidak ditemukan |
| `409` | Duplicate data atau konflik state |
| `422` | Validasi semantik gagal |
| `429` | Rate limit terlampaui |
| `500` | Error tak terduga tanpa membocorkan detail internal |

## 8. Cara Menambahkan Fitur Baru

Misalnya ingin menambahkan module `product`.

### Langkah 1 — Tentukan kontrak

Sebelum menulis kode, tentukan:

- Endpoint dan HTTP method.
- Request dan response DTO.
- Permission code.
- Validation rule.
- Error code dan status code.
- Perubahan schema yang dibutuhkan.

### Langkah 2 — Buat migration

Buat migration baru di `migrations/`. Jangan mengedit migration yang sudah pernah dijalankan di environment bersama; tambahkan migration lanjutan.

Migration harus mendefinisikan primary key, foreign key, unique constraint, index, timestamp, audit field, dan delete behavior yang diperlukan.

### Langkah 3 — Buat entity dan DTO

Entity merepresentasikan data internal/persisten. DTO merepresentasikan kontrak HTTP. Jangan menggunakan entity sebagai request body atau response langsung.

DTO response hanya mengandung field yang aman untuk client.

### Langkah 4 — Buat repository

Repository menangani query. Method menerima `context.Context`, mengembalikan domain data/error, dan tidak mengetahui status HTTP.

Pilih kolom yang diperlukan, hindari N+1 query, dan gunakan pagination untuk list besar.

### Langkah 5 — Buat service

Service:

- Menjalankan aturan bisnis.
- Memanggil repository.
- Menentukan transaction boundary.
- Menghasilkan typed application error.

Operation multi-step harus atomik dalam transaction.

### Langkah 6 — Buat handler

Handler hanya:

1. Membaca path/query/body.
2. Memvalidasi input.
3. Mengambil principal bila diperlukan.
4. Memanggil service.
5. Mengirim respons melalui shared response writer.

### Langkah 7 — Daftarkan route

Daftarkan route pada `routes.go`, lalu hubungkan module ke router utama. Pasang authentication dan permission middleware secara eksplisit.

### Langkah 8 — Tambahkan test

Minimal tambahkan test pada aturan bisnis, validation/error mapping, status code, response envelope, dan authorization penting.

### Langkah 9 — Perbarui OpenAPI

Dokumentasikan schema request/response, Bearer auth, permission behavior, dan seluruh status code yang mungkin dikembalikan.

## 9. Error Handling

Gunakan typed application error agar service tidak bergantung pada Fiber.

Kategori umum:

- Validation error.
- Unauthenticated.
- Forbidden.
- Not found.
- Conflict.
- Rate limited.
- Internal error.

Global error handler memetakan error tersebut ke status HTTP dan response envelope. Unknown error dicatat secara internal dengan request ID, tetapi client hanya menerima pesan aman.

Gunakan wrapping `%w` saat menambahkan konteks error. Jangan membandingkan error berdasarkan teks jika sentinel/type error lebih tepat.

## 10. Context dan Timeout

Operasi service dan repository menerima `context.Context`. Context dipakai untuk cancellation dan timeout saat request client berhenti atau batas waktu terlampaui.

Jangan menyimpan context di struct jangka panjang. Berikan context sebagai argumen pertama:

```go
func (s *Service) FindByID(ctx context.Context, id uuid.UUID) (User, error)
```

HTTP handler harus meneruskan context request yang sesuai dengan versi Fiber yang digunakan ke service.

## 11. Configuration dan Environment

`.env.example` mendokumentasikan seluruh environment variable dengan nilai aman/non-rahasia. `.env` lokal tidak boleh masuk Git.

Kelompok variable yang direncanakan:

```text
APP_ENV
APP_HOST
APP_PORT
APP_READ_TIMEOUT
APP_WRITE_TIMEOUT
APP_SHUTDOWN_TIMEOUT

DB_HOST
DB_PORT
DB_NAME
DB_USER
DB_PASSWORD
DB_SSL_MODE
DB_MAX_OPEN_CONNS
DB_MAX_IDLE_CONNS
DB_CONN_MAX_LIFETIME

REDIS_ADDR
REDIS_USERNAME
REDIS_PASSWORD
REDIS_DB
REDIS_USE_TLS
REDIS_DIAL_TIMEOUT
REDIS_READ_TIMEOUT
REDIS_WRITE_TIMEOUT

JWT_ISSUER
JWT_AUDIENCE
JWT_SIGNING_KEY
JWT_ACCESS_TTL
JWT_REFRESH_TTL

CORS_ALLOWED_ORIGINS
CORS_ALLOW_CREDENTIALS
RATE_LIMIT_REQUESTS
RATE_LIMIT_WINDOW
LOG_LEVEL
```

`RATE_LIMIT_REQUESTS` menentukan jumlah request per alamat IP dalam satu fixed window, sedangkan `RATE_LIMIT_WINDOW` memakai format durasi Go seperti `1m` atau `30s`. Keduanya harus lebih besar dari nol. Default development adalah 120 request per menit.

Variable bootstrap berikut hanya dibaca oleh command eksplisit, bukan proses API:

```text
BOOTSTRAP_ADMIN_USERNAME
BOOTSTRAP_ADMIN_EMAIL
BOOTSTRAP_ADMIN_PASSWORD
BOOTSTRAP_ADMIN_NAME
```

Nilai production tidak boleh mengandalkan default development. Secret production harus disediakan melalui secret manager/platform deployment, bukan disimpan di repository.

## 12. Menjalankan Project

`Makefile` adalah interface utama untuk perintah yang sudah tersedia:

| Perintah | Tujuan |
|---|---|
| `make setup` | Menyiapkan dependency dan file development awal tanpa merusak data |
| `make run` | Menjalankan API secara lokal |
| `make bootstrap-admin` | Menjalankan bootstrap administrator secara eksplisit |
| `make build` | Mengompilasi seluruh package |
| `make fmt` | Memformat source Go |
| `make vet` | Menjalankan static checks bawaan Go |
| `make test` | Menjalankan seluruh test; integration test skip sebelum koneksi tanpa opt-in |
| `make test-unit` | Menjalankan test di bawah `internal/` dengan aturan opt-in yang sama |
| `make test-integration` | Menargetkan test bernama `Integration`; service eksternal tetap membutuhkan opt-in eksplisit |
| `make tidy` | Merapikan dependency module |
| `make compose-up` | Menjalankan Redis untuk API native; PostgreSQL disiapkan terpisah |
| `make compose-down` | Menghentikan Redis tanpa menghapus volume |

Target di atas dijalankan dari `apps/api/`. Untuk menyalakan API, web, dan Redis bersama di Docker, jalankan `docker compose up -d --build` dari root monorepo. Database eksternal harus sudah tersedia dan dimigrasi; stack tidak membuat atau memigrasikan database otomatis.

Migration tooling dan validasi OpenAPI belum memiliki target Make. Jangan mengasumsikan target tersedia hanya karena direncanakan.

### 12.1 Integration test terisolasi

Integration test dikenali melalui nama test yang memuat `Integration` dan tetap skip sebelum membuka koneksi kecuali `TEST_INTEGRATION=true` diekspor. PostgreSQL dan Redis test harus disiapkan secara eksplisit; target Make tidak membuat database, menjalankan migration, menghapus schema, atau membersihkan seluruh Redis.

PostgreSQL memerlukan `TEST_DB_NAME` yang mengandung kata `test`. Test juga memverifikasi nilai `current_database()` dan keberadaan schema sebelum write. Seluruh write repository saat ini berjalan dalam transaction rollback-only. Terapkan Goose migration ke database test yang sudah diverifikasi secara manual sebelum menjalankan test.

Redis memerlukan `TEST_REDIS_ADDR` dan `TEST_REDIS_DB` dengan index lebih besar dari nol. Setiap test menggunakan UUID untuk key miliknya dan cleanup hanya key tersebut. `FLUSHDB` dan `FLUSHALL` dilarang.

Variable opsional lain mengikuti `.env.example`: `TEST_DB_HOST`, `TEST_DB_PORT`, `TEST_DB_USER`, `TEST_DB_PASSWORD`, `TEST_DB_SSL_MODE`, `TEST_REDIS_USERNAME`, dan `TEST_REDIS_PASSWORD`. Karena `go test` tidak memuat `.env` aplikasi, export variable tersebut di shell/CI test yang terisolasi sebelum menjalankan `make test-integration`.

## 13. Migration dan Keamanan Database

Database lokal dianggap menyimpan data nyata, bukan disposable.

Aturan wajib:

- Jangan menjalankan `DROP`, `TRUNCATE`, reset database, destructive down migration, atau restore yang menimpa data tanpa persetujuan eksplisit tepat sebelum eksekusi.
- Verifikasi connection string dan nama database sebelum operasi yang berpotensi destruktif.
- Jangan menjalankan automated test menggunakan database development.
- Integration test harus memakai database test yang terisolasi dan namanya jelas.
- Backup data penting sebelum migration berisiko.

Migration `Down` juga dapat destruktif. Jangan menjalankannya secara otomatis tanpa memahami data yang akan hilang.

## 14. Testing Strategy

### Unit test

Cepat dan tidak membutuhkan database eksternal. Cocok untuk:

- Service business rules.
- Password hashing dan verification.
- JWT signing/validation.
- Validation mapping.
- Permission decision.
- Pagination parsing.

Gunakan table-driven test ketika beberapa input mengikuti behavior yang sama.

### Handler test

Menguji aplikasi pada boundary HTTP:

- Status code.
- Header.
- Response envelope.
- Parsing request.
- Validation failure.
- Authentication dan authorization outcome.

### Integration test

Memakai PostgreSQL dan Redis test terisolasi ketika perilaku persistence penting:

- Unique dan foreign-key constraint.
- Transaction dan rollback.
- Soft delete/filter.
- Pagination/query behavior.
- TTL token dan sesi Redis.
- Session revocation dan indeks sesi user.
- Atomic refresh-token rotation dan concurrent refresh race.

### Security test minimum

- Password salah.
- Token kedaluwarsa.
- Signature/algorithm salah.
- Issuer atau audience salah.
- Registry token atau session Redis hilang/dicabut/tidak cocok.
- Redis tidak tersedia dan autentikasi tetap fail closed.
- User dinonaktifkan atau dihapus setelah token diterbitkan.
- Refresh token dipakai ulang atau dipakai secara konkuren.
- Token bertipe refresh digunakan sebagai access token.
- User tanpa permission menerima `403`.
- Data sensitif tidak muncul pada response, Redis, atau log.

## 15. Quality Checklist

Sebelum sebuah perubahan dianggap selesai:

1. Kode sudah diformat dengan `gofmt`/`goimports`.
2. Test relevan sudah ditambahkan atau diperbarui.
3. `go vet ./...` berhasil.
4. `go test ./...` berhasil untuk perubahan luas.
5. `go build ./...` berhasil.
6. Migration dan query sudah direview untuk constraint, index, dan transaction.
7. Response tetap memakai format seragam.
8. Endpoint terproteksi memiliki auth dan permission middleware.
9. Tidak ada secret atau data sensitif di source, response, dan log.
10. OpenAPI, `.env.example`, dan dokumentasi diperbarui bila kontrak berubah.

Jangan menyatakan validasi berhasil jika perintahnya belum benar-benar dijalankan.

## 16. Aturan Maintainability

- Utamakan kode jelas daripada abstraksi pintar.
- Hindari interface untuk setiap struct. Buat interface kecil di sisi consumer jika dibutuhkan untuk test atau decoupling.
- Hindari generic base repository yang menyembunyikan query penting.
- Hindari circular dependency antar-module.
- Jangan menaruh business logic di middleware, handler, atau GORM hook.
- Jangan membuat package `common`/`utils` sebagai tempat campur aduk.
- Jangan refactor area yang tidak berkaitan tanpa kebutuhan nyata.
- Tambahkan dependency baru hanya jika standard library/dependency yang ada tidak cukup.
- Pertahankan backward compatibility kecuali breaking change sudah disetujui.

## 17. Urutan Implementasi yang Direkomendasikan

Agar fondasi dibuat secara aman dan mudah dipahami:

1. Inisialisasi module Go dan dependency dasar.
2. Typed configuration dan structured logger.
3. Fiber app, global middleware, health endpoint, dan graceful shutdown.
4. Uniform response, application error, validation, dan global error handler.
5. PostgreSQL, Redis, health checks, dan Goose migration tooling.
6. Migration users dan RBAC.
7. Password hashing Argon2id, JWT primitives, serta Redis token/session registry.
8. Login, refresh, logout, dan `/auth/me`.
9. Authentication middleware dengan validasi Redis/user serta permission middleware.
10. User dan RBAC management endpoints.
11. OpenAPI dan bootstrap administrator eksplisit.
12. Redis-backed rate limiting.
13. Integration-test harness terisolasi.
14. Perluasan integration test lintas endpoint dan deployment files.

Setiap langkah harus dapat dikompilasi dan memiliki test relevan sebelum melanjutkan ke fondasi berikutnya.

## 18. Glosarium Singkat

- **Access token**: JWT berumur pendek untuk mengakses endpoint terproteksi.
- **Refresh token**: credential berumur lebih panjang untuk memperoleh pasangan token baru.
- **JWT claim**: data terstruktur di dalam JWT, misalnya `sub`, `sid`, `jti`, dan `exp`.
- **Session registry**: metadata server-side di Redis yang menentukan apakah JWT masih boleh digunakan.
- **Token registry**: record Redis berdasarkan hash identifier token; bukan penyimpanan raw JWT.
- **RBAC**: model akses berdasarkan role dan permission.
- **DTO**: tipe data khusus untuk input/output boundary, terutama HTTP.
- **Entity**: representasi data domain atau persisten.
- **Middleware**: fungsi yang berjalan sebelum/sesudah handler.
- **Migration**: perubahan schema database yang versioned.
- **Repository**: boundary untuk operasi persistence/query.
- **Service**: tempat aturan bisnis dan orchestration.
- **Transaction**: sekumpulan operasi database yang sukses atau gagal sebagai satu kesatuan.
- **UUIDv7**: identifier unik berbasis waktu sesuai RFC 9562.
