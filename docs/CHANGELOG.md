# Changelog & Decision Log — Kedavra

Dokumen hidup untuk mencatat setiap perubahan arah, ide baru, keputusan arsitektur, dan pembaruan setup agar `docs/` selalu menjadi **Single Source of Truth**.

## 2027-01-02 — Quickstart Docker Compose di WSL
- Compose root menjalankan API, web, dan Redis tanpa membuat PostgreSQL. Docker Desktop mengakses database yang sudah ada lewat `host.docker.internal` secara default; migrasi dan bootstrap admin tetap eksplisit. Port aplikasi dan Redis dipublikasikan hanya ke loopback.

## 2027-01-01 — Setup Awal, DBML ERD, Ollama, OWASP 2025 & White/Grey-Box Suite
- **Prompt Reviewer Otomatis**: Setiap tiket yang pindah ke `Review` wajib disertai prompt review siap copy-paste untuk ChatGPT 6.2-Sol (dicatat di `AGENTS.md`).
- **Protokol Review Two-Agent**: Ditambahkan `docs/AI_REVIEW_PROTOCOL.md` & tautan di `AGENTS.md` (prinsip anti over-engineering/perfeksionisme, klasifikasi `[BLOCKER]`/`[FOLLOW-UP]`/`[NIT]`, batas 3 putaran revisi, pakem per modul backend/frontend, dan template prompt ping-pong siap copas).
- **Konvensi Commit & Review Workflow**: Ditambahkan ke `AGENTS.md` — commit dari tiket wajib format `[KEDAVR-XX] feat/chore/fix: <pesan>`, non-tiket seperti biasa; status PRIMA mengikuti `To Do` → `In Progress` → `Review` → (`Revised` bila ada temuan review) → `Completed`.
- **PRIMA Modules & Tickets Dibuat**: 5 modul (Phase 1, 2, 2.5, 3, 4), 1 Note arsitektur (`note #16`), dan **26 tiket (`KEDAVR-1` s/d `KEDAVR-26`)** lengkap dengan checklist DoD (seluruhnya di-assign ke Burhan Mafazi).
- **Mode Black-Box / Grey-Box / White-Box & Stack Kantor**: Ditambahkan `docs/adr/0006-testing-modes-and-whitebox-suite.md`.
  - Preset stack pada `assets`: **Laravel**, **Go Fiber**, **React**, **WordPress**, **OJS**, **CodeIgniter 3**, **Express.js** + proxy **Nginx**, **Apache2**, **HAProxy**, **Cloudflare**.
  - Kebijakan **Zero Raw Secret**: wajib client-side redaction untuk `.env` & log, tolak `.pem`/`.key`/`.pfx`/`.p12`/`.sql`, auto-purge log mentah & ZIP setelah analisis.
  - **Dual Source Input** Phase 3: koneksi **Git repo read-only** (`asset_repositories`) **dan** **upload `.zip`** (`whitebox_artifacts` + `whitebox_scans`).
  - Phase 2.5 ditambah `[P2-10]` **Grey-Box Auth Profiles** (`greybox_auth_profiles`).
  - **Laravel** ditambahkan secara eksplisit ke playbook & hardening khusus (bersama WordPress, OJS, dan CodeIgniter 3): `APP_DEBUG`, `APP_ENV`, `TrustedProxies`, cookie/Sanctum/CORS, blokir eksekusi PHP di `storage/`/`public/storage`, dan audit Blade `{!! !!}` XSS.
- **Cakupan Penuh OWASP Top 10:2025**: Ditambahkan `docs/OWASP_MAPPING.md` & `docs/adr/0005-owasp-top-10-2025-coverage.md`.
  - Cek otomatis Phase 2 diperluas dengan `mixed_content` & TLS version/cipher (`A04:2025`), `sri_integrity` (`A08:2025`), dan `verbose_errors` / debug leak (`A10:2025`).
  - Phase 2.5 ditambah `[P2-09]` **Guided OWASP Top 10:2025 Checklist** (`checklist_templates`, `assessments`, `assessment_items`) dengan promosi item gagal ke `findings` (`source = 'manual'`).
  - Phase 3 ditambah `[P3-05]` **Supply Chain Lockfile Audit** (`dependency_scans`) berbasis manifest untuk `A03:2025` dan matriks cakupan 10/10 di laporan.
  - `docs/schema.dbml` diperluas (`finding_source`, kategori OWASP 2025 di `finding_category`, 4 tabel baru, 11 ref baru).
- **Monorepo**: Disalin dari `fiber-starter-kit` (`apps/api`) dan `react-starter-kit` (`apps/web`) ke `/home/bmafazi/code/personal/kedavra` dengan histori git bersih; module Go di-rename ke `github.com/bmafazi/kedavra/apps/api` (commit `6e34b2e`).
- **GitHub Remote**: Dihubungkan ke `https://github.com/burhanbur/kedavra.git` (`origin`).
- **PRIMA Project**: Workspace pribadi **`SPRIGAN`** (`id: 7`) dan project **`Kedavra`** (`id: 29`, key `KEDAVR`) terverifikasi. Tiket sengaja **belum dibuat** sampai seluruh setup disetujui.
- **ERD → `dbdiagram.io` (DBML)**: Dibuat `docs/schema.dbml` sebagai Single Source of Truth ERD (kompatibel penuh dengan `dbdiagram.io`), lengkap dengan `Enum`, `TableGroup`, relasi, dan catatan constraint/partial index PostgreSQL. `docs/ERD.md` diselaraskan ke `schema.dbml`.
- **Ide Baru — Local AI Co-Pilot (Ollama / Qwen4 35B)**: Ditambahkan ke `docs/PRD.md`, `docs/SECURITY_ARCHITECTURE.md`, `docs/ROADMAP.md` (Phase 2.5 `[P2-08]`), dan tabel `ai_analyses` di `docs/schema.dbml`, dengan prinsip *deterministic-first*, opt-in (`AI_ENABLED`), async worker, dan pertahanan anti prompt injection.
- **ADR Awal**: Dibuat `docs/adr/0001-monorepo-and-stack.md`, `docs/adr/0002-ssrf-and-authorized-scope.md`, `docs/adr/0003-optional-local-ollama-ai.md`, dan `docs/adr/0004-dbml-erd-single-source-of-truth.md`.
