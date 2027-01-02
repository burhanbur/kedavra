# Kedavra

Platform keamanan aplikasi web dan deteksi dini **anti-judol / defacement** yang dirancang ramah untuk pengguna awam, developer, maupun tim IT internal. Dilengkapi opsi integrasi **AI lokal via Ollama (Qwen4 35B)** agar data hasil scan tetap 100% privat di infrastruktur sendiri.

> **Penting:** Kedavra hanya digunakan untuk menguji dan memantau website/aplikasi yang **dimiliki sendiri atau memiliki izin tertulis**. Semua scan aktif dibatasi dengan verifikasi kepemilikan domain, proteksi SSRF, dan pembatasan laju (rate limit).

## Koordinat Proyek

- **GitHub**: `https://github.com/burhanbur/kedavra.git`
- **PRIMA**: Workspace `SPRIGAN` → Project `Kedavra` (`KEDAVR`)
- **ERD (`dbdiagram.io`)**: `docs/schema.dbml`

## Struktur Monorepo

```text
kedavra/
├── apps/
│   ├── api/                 # Backend Go Fiber v2 + PostgreSQL (GORM/Goose) + Redis/Asynq worker
│   └── web/                 # Frontend React + TypeScript + Vite + Tailwind v4 + shadcn/ui
├── docs/
│   ├── PRD.md               # Product Requirements Document
│   ├── OWASP_MAPPING.md     # Matriks cakupan OWASP Top 10:2025 & Anti-Judol
│   ├── schema.dbml          # ERD kanonis kompatibel dbdiagram.io (DBML PostgreSQL)
│   ├── ERD.md               # Panduan ERD & daftar constraint PostgreSQL tambahan
│   ├── ROADMAP.md           # Roadmap bertahap & rencana tiket PRIMA
│   ├── SECURITY_ARCHITECTURE.md # Threat model & guardrail keamanan (SSRF, redaction, AI)
│   ├── CHANGELOG.md         # Log perubahan ide & keputusan proyek (Single Source of Truth)
│   ├── adr/                 # Architecture Decision Records
│   └── openapi/             # Kontrak API OpenAPI
├── lab/                     # Dummy vulnerable web target lokal untuk testing aman (Phase 2)
├── compose.yml              # API, web & Redis; PostgreSQL eksternal
├── Makefile                 # Perintah terpadu monorepo
└── AGENTS.md                # Pedoman kerja AI & reviewer
```

## Quickstart — Docker Desktop + WSL 2

Aktifkan integrasi distro WSL di Docker Desktop. Jalankan perintah dari root repo di WSL:

```bash
docker compose up -d --build
```

Perintah ini menjalankan API, web, dan Redis. PostgreSQL **tidak** dibuat oleh Compose. Sebelum run pertama, siapkan `apps/api/.env` dari `.env.example` jika belum ada, isi `JWT_SIGNING_KEY` acak minimal 32 karakter, dan sesuaikan `DB_PORT`, `DB_NAME`, `DB_USER`, serta `DB_PASSWORD` dengan database eksternal yang sudah dimigrasi. Secara default container menghubungi database via `host.docker.internal`; untuk host lain, atur `KEDAVRA_DB_HOST` di `.env` root.

Buka [http://localhost:5173](http://localhost:5173) dari Windows. Readiness API: [http://localhost:8080/health/ready](http://localhost:8080/health/ready). Untuk cek container gunakan `docker compose ps`; untuk menghentikan stack tanpa menghapus volume, gunakan `docker compose down`.

Jika belum punya akun admin, isi `BOOTSTRAP_ADMIN_*` di `apps/api/.env`, lalu jalankan `docker compose run --rm api bootstrap-admin` sekali. Jangan jalankan ulang kecuali ingin memperbarui password akun bootstrap.

### Development tanpa container aplikasi

Dengan Go `1.26.7` dan Node `22` atau lebih baru, jalankan `make setup` dan `docker compose up -d redis`, lalu `make api-run`, `make api-worker`, dan `make web-dev` di terminal terpisah. Jangan jalankan API/web native dan versi Docker sekaligus pada port yang sama. Worker terpisah diperlukan untuk job background dan tidak termasuk quickstart Compose.

## Alur SDLC

1. **Brainstorming & Dokumentasi SOT** — catat setiap ide/keputusan/perubahan di `docs/`.
2. **Tiket di PRIMA** — kelola phase, modul, dan checklist DoD di workspace `SPRIGAN`, project `Kedavra`.
3. **Implementasi & Testing** — vertical slice kecil, lolos `go build/vet/test` dan `lint/typecheck/vitest/playwright`.
4. **Cross-Review** — review `git diff` + checklist keamanan di `AGENTS.md` sebelum status `Completed`.
