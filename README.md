# Kedavra

Platform keamanan aplikasi web dan deteksi dini **anti-judol / defacement** yang dirancang ramah untuk pengguna awam, developer, maupun tim IT internal.

> **Penting:** Kedavra hanya digunakan untuk menguji dan memantau website/aplikasi yang **dimiliki sendiri atau memiliki izin tertulis**. Semua scan aktif dibatasi dengan verifikasi kepemilikan domain, proteksi SSRF, dan pembatasan laju (rate limit).

## Struktur Monorepo

```text
kedavra/
├── apps/
│   ├── api/                 # Backend Go Fiber v2 + PostgreSQL (GORM/Goose) + Redis/Asynq worker
│   └── web/                 # Frontend React + TypeScript + Vite + Tailwind v4 + shadcn/ui
├── docs/
│   ├── PRD.md               # Product Requirements Document
│   ├── ERD.md               # Entity Relationship Diagram & spesifikasi tabel
│   ├── ROADMAP.md           # Roadmap bertahap & daftar tiket siap sinkron ke PRIMA
│   ├── SECURITY_ARCHITECTURE.md # Threat model & guardrail keamanan Kedavra sendiri
│   ├── adr/                 # Architecture Decision Records
│   └── openapi/             # Kontrak API OpenAPI
├── lab/                     # Dummy vulnerable web target lokal untuk testing aman (Phase 2)
├── compose.yml              # PostgreSQL 17 & Redis 8 untuk development
├── Makefile                 # Perintah terpadu monorepo
└── AGENTS.md                # Pedoman kerja AI & reviewer
```

## Quickstart

Pastikan Go `1.26.7`, Node `24.x` (dikelola via `mise`), dan Docker tersedia.

```bash
# 1. Jalankan PostgreSQL & Redis
make compose-up

# 2. Siapkan .env & dependency (sesuaikan apps/api/.env dengan DB_NAME=kedavra)
make setup

# 3. Jalankan migrasi & bootstrap admin di apps/api
# (lihat apps/api/docs/DEVELOPMENT.md untuk detail)

# 4. Jalankan API, Worker, dan Frontend di terminal terpisah
make api-run
make api-worker
make web-dev
```

## Alur SDLC

1. **Brainstorming & Desain** — perbarui dokumen di `docs/`.
2. **Tiket di PRIMA** — kelola backlog/phase/checklist di workspace `SPRIGAN`, project `Kedavra`.
3. **Implementasi & Testing** — vertical slice kecil, lolos `go build/vet/test` dan `lint/typecheck/vitest/playwright`.
4. **Cross-Review** — review `git diff` + checklist keamanan (SSRF, injection, redaction, auth/RBAC) sebelum status `Completed`.
