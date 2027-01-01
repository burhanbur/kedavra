# AGENTS.md — Kedavra

Panduan utama untuk agent coding dan reviewer (termasuk cross-review dengan model lain) saat mengerjakan monorepo **Kedavra**.

## 1. Tujuan Produk & Koordinat Proyek

Kedavra adalah aplikasi **Web Security Audit, Pentest Assistant, & Anti-Judol / Defacement Monitor** untuk aplikasi milik sendiri atau yang sudah terotorisasi.
- **GitHub**: `https://github.com/burhanbur/kedavra.git`
- **PRIMA**: Workspace `SPRIGAN` (`id: 7`) → Project `Kedavra` (`id: 29`, key `KEDAVR`)

Fokus utama:
- Menemukan celah konfigurasi & kebocoran file sensitif sebelum dieksploitasi.
- Mendeteksi dini sisipan spam judi online (judol), link tersembunyi, redirect asing, dan *User-Agent cloaking* (Googlebot vs browser biasa).
- Menyajikan setiap temuan dalam **bahasa awam** lengkap dengan tingkat bahaya, dampak, dan langkah perbaikan konkret.
- Opsional memperkaya penjelasan & second-opinion anti-judol menggunakan **AI lokal (Ollama / Qwen4 35B)** tanpa mengirim data ke cloud.

## 2. Single Source of Truth (`docs/`)

**Wajib:** setiap perubahan scope, ide baru, keputusan arsitektur, atau perubahan skema DB/API harus dicatat di `docs/` pada commit yang sama:
- `docs/PRD.md` — kebutuhan & lingkup produk
- `docs/OWASP_MAPPING.md` — matriks cakupan OWASP Top 10:2025 (automated vs manual checklist) & Anti-Judol
- `docs/schema.dbml` — ERD kanonis (kompatibel `dbdiagram.io`) + `docs/ERD.md`
- `docs/SECURITY_ARCHITECTURE.md` — threat model & guardrail keamanan
- `docs/ROADMAP.md` — urutan phase & rencana tiket
- `docs/adr/` — Architecture Decision Records
- `docs/AI_REVIEW_PROTOCOL.md` — kesepakatan dua agent (anti over-engineering, pakem modul, & format prompt ping-pong)
- `docs/CHANGELOG.md` — log kronologis keputusan & perubahan
- `apps/api/docs/openapi/` — kontrak HTTP API

## 3. Arsitektur & Konvensi

- `apps/api/` — Go Fiber v2, GORM, Goose migrations, PostgreSQL 17, Redis 8, Asynq background worker, JWT + Redis session + RBAC. Ikuti aturan di `apps/api/AGENTS.md`.
- `apps/web/` — React, TypeScript, Vite, Tailwind v4, shadcn/ui, TanStack Router/Query/Table, React Hook Form + Zod, Axios. Ikuti aturan di `apps/web/AGENTS.md`.
- `lab/` — Target dummy lokal (container terisolasi) untuk integration & E2E test scanner. **Jangan pernah mengarahkan automated test ke domain publik/production.**

## 4. Aturan Keamanan Wajib (Review Gate)

Setiap perubahan pada scanner, HTTP fetcher, DNS, auth, RBAC, upload file, AI lokal, atau eksekusi CLI eksternal wajib mematuhi:
1. **Anti-SSRF mutlak**: validasi skema (`http`/`https`), port allowlist, dan verifikasi IP hasil resolve tepat di `net.Dialer.Control` (anti DNS rebinding). Blokir loopback, RFC1918, link-local (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), ULA/link-local IPv6, dan multicast. Pengecualian *lab* hanya aktif jika `ALLOW_LAB_TARGETS=true` dan host masuk `LAB_ALLOWED_HOSTS`.
2. **Redirect hop validation**: setiap redirect (maks 5 hop) wajib melewati ulang validasi skema & SSRF guard.
3. **Authorization & Scope**: scan tidak boleh berjalan pada asset yang belum terverifikasi kepemilikannya (kecuali target `lab` yang diizinkan di dev/test). Scan `active` hanya untuk non-production atau asset dengan approval tertulis tercatat.
4. **No secret leakage (Evidence Redaction)**: jangan pernah menyimpan isi penuh `.env`, token, cookie sesi, atau password hasil probe ke DB, response API, log, maupun prompt AI. Redact nilainya dan simpan hanya indikator aman.
5. **AI & Prompt Injection Defense (Ollama)**: endpoint Ollama hanya dari env `OLLAMA_BASE_URL`; input dari web dianggap *untrusted*; wajib output JSON terstruktur & tervalidasi; AI **tidak boleh** punya tool-calling atau mengubah status `findings` otomatis; jika Ollama offline, scan tetap berhasil.
6. **No shell injection**: bila memanggil tool eksternal (Phase 3), wajib `exec.CommandContext(ctx, binary, args...)` tanpa `sh -c`, argumen tervalidasi, dan timeout ketat.
7. **No XSS di UI**: dilarang memakai `dangerouslySetInnerHTML` untuk hasil scan maupun output AI.
8. **Bounded resources & safe file parsing**: selalu terapkan timeout, rate limit per target, batas ukuran body HTTP (2 MB), concurrency rendah untuk job AI, strict parser pada lockfile (`A03:2025`), tolak `.pem`/`.key`/`.pfx`/`.p12`/`.sql`/`.env` mentah, wajib client-side redaction untuk `.env` & log, proteksi Zip-Slip/symlink/Zip-Bomb pada `.zip`, dan untuk Git repo wajib `https://` + `ALLOWED_GIT_HOSTS` + `core.hooksPath=/dev/null` + hapus workspace setelah scan.

## 5. Definition of Done (DoD)

Satu tiket baru boleh pindah ke status **Review** jika:
- Semua item checklist Acceptance Criteria di PRIMA terpenuhi dan terverifikasi.
- Tidak ada kebocoran secret / pelanggaran aturan keamanan di bagian 4.
- Backend lulus: `go build ./...`, `go vet ./...`, `go test ./internal/...` (plus integration test bila menyentuh DB/Redis).
- Frontend lulus: `npm run lint`, `npm run typecheck`, `npm run test` (dan Playwright untuk alur kritis).
- Dokumentasi single source of truth di `docs/` (termasuk `schema.dbml` & OpenAPI bila berubah) sudah diperbarui.

## 6. Konvensi Commit & Siklus Review PRIMA

- **Commit dari tiket PRIMA**: wajib diawali kode tiket, format `[KEDAVR-XX] feat/chore/fix: <pesan commit>` (contoh: `[KEDAVR-1] chore: align Kedavra branding, env, and monorepo ports`).
- **Commit tanpa tiket** (mis. pembaruan aturan/catatan kecil): gunakan pesan commit standar biasa (contoh: `docs: ...`).
- **Alur status tiket PRIMA**: `To Do` → `In Progress` → **`Review`** (setelah DoD & verifikasi lulus) → **`Revised`** (bila hasil review menemukan revisi) → `Review` → `Completed`.
- **Wajib Prompt Ping-Pong**: tiap kali tiket masuk **`Review`**, AI Agent 1 wajib menyertakan prompt review siap copas mengikuti `docs/AI_REVIEW_PROTOCOL.md` (jangan over-engineering; pisahkan `[BLOCKER]`, `[FOLLOW-UP]`, dan `[NIT]`).
- **Prompt Reviewer Wajib**: setiap kali tiket dipindahkan ke status **`Review`**, sertakan prompt review siap copy-paste untuk ChatGPT 6.2-Sol (mencakup kode tiket, commit/diff command, scope & checklist DoD, fokus review keamanan yang relevan, dan format output verdict `APPROVE` / `REVISE`).
