# Changelog & Decision Log — Kedavra

Dokumen hidup untuk mencatat setiap perubahan arah, ide baru, keputusan arsitektur, dan pembaruan setup agar `docs/` selalu menjadi **Single Source of Truth**.

## 2027-01-01 — Setup Awal, DBML ERD & Integrasi Opsional Ollama
- **Monorepo**: Disalin dari `fiber-starter-kit` (`apps/api`) dan `react-starter-kit` (`apps/web`) ke `/home/bmafazi/code/personal/kedavra` dengan histori git bersih; module Go di-rename ke `github.com/bmafazi/kedavra/apps/api` (commit `6e34b2e`).
- **GitHub Remote**: Dihubungkan ke `https://github.com/burhanbur/kedavra.git` (`origin`).
- **PRIMA Project**: Workspace pribadi **`SPRIGAN`** (`id: 7`) dan project **`Kedavra`** (`id: 29`, key `KEDAVR`) terverifikasi. Tiket sengaja **belum dibuat** sampai seluruh setup disetujui.
- **ERD → `dbdiagram.io` (DBML)**: Dibuat `docs/schema.dbml` sebagai Single Source of Truth ERD (kompatibel penuh dengan `dbdiagram.io`), lengkap dengan `Enum`, `TableGroup`, relasi, dan catatan constraint/partial index PostgreSQL. `docs/ERD.md` diselaraskan ke `schema.dbml`.
- **Ide Baru — Local AI Co-Pilot (Ollama / Qwen4 35B)**: Ditambahkan ke `docs/PRD.md`, `docs/SECURITY_ARCHITECTURE.md`, `docs/ROADMAP.md` (Phase 2.5 `[P2-08]`), dan tabel `ai_analyses` di `docs/schema.dbml`, dengan prinsip *deterministic-first*, opt-in (`AI_ENABLED`), async worker, dan pertahanan anti prompt injection.
- **ADR Awal**: Dibuat `docs/adr/0001-monorepo-and-stack.md`, `docs/adr/0002-ssrf-and-authorized-scope.md`, `docs/adr/0003-optional-local-ollama-ai.md`, dan `docs/adr/0004-dbml-erd-single-source-of-truth.md`.
