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

1. **Brainstorming & Dokumentasi SOT** — catat setiap ide/keputusan/perubahan di `docs/`.
2. **Tiket di PRIMA** — kelola phase, modul, dan checklist DoD di workspace `SPRIGAN`, project `Kedavra`.
3. **Implementasi & Testing** — vertical slice kecil, lolos `go build/vet/test` dan `lint/typecheck/vitest/playwright`.
4. **Cross-Review** — review `git diff` + checklist keamanan di `AGENTS.md` sebelum status `Completed`.
