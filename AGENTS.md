# AGENTS.md — Kedavra

Panduan utama untuk agent coding dan reviewer (termasuk cross-review dengan model lain) saat mengerjakan monorepo **Kedavra**.

## 1. Tujuan Produk

Kedavra adalah aplikasi **Web Security Audit, Pentest Assistant, & Anti-Judol / Defacement Monitor** untuk aplikasi milik sendiri atau yang sudah terotorisasi. Fokus utama:
- Menemukan celah konfigurasi & kebocoran file sensitif sebelum dieksploitasi.
- Mendeteksi dini sisipan spam judi online (judol), link tersembunyi, redirect asing, dan *User-Agent cloaking* (Googlebot vs browser biasa).
- Menyajikan setiap temuan dalam **bahasa awam** lengkap dengan tingkat bahaya, dampak, dan langkah perbaikan konkret.

## 2. Arsitektur & Konvensi

- `apps/api/` — Go Fiber v2, GORM, Goose migrations, PostgreSQL 17, Redis 8, Asynq background worker, JWT + Redis session + RBAC. Ikuti aturan di `apps/api/AGENTS.md`.
- `apps/web/` — React, TypeScript, Vite, Tailwind v4, shadcn/ui, TanStack Router/Query/Table, React Hook Form + Zod, Axios. Ikuti aturan di `apps/web/AGENTS.md`.
- `docs/` — Single source of truth untuk `PRD.md`, `ERD.md`, `ROADMAP.md`, `SECURITY_ARCHITECTURE.md`, dan `openapi/`.
- `lab/` — Target dummy lokal (container terisolasi) untuk integration & E2E test scanner. **Jangan pernah mengarahkan automated test ke domain publik/production.**

## 3. Aturan Keamanan Wajib (Review Gate)

Setiap perubahan pada scanner, HTTP fetcher, DNS, auth, RBAC, upload file, atau eksekusi CLI eksternal wajib mematuhi:
1. **Anti-SSRF mutlak**: validasi skema (`http`/`https`), port allowlist, dan verifikasi IP hasil resolve tepat di `net.Dialer.Control` (anti DNS rebinding). Blokir loopback, RFC1918, link-local (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), ULA/link-local IPv6, dan multicast. Pengecualian *lab* hanya aktif jika `ALLOW_LAB_TARGETS=true` dan host masuk `LAB_ALLOWED_HOSTS`.
2. **Redirect hop validation**: setiap redirect (maks 5 hop) wajib melewati ulang validasi skema & SSRF guard.
3. **Authorization & Scope**: scan tidak boleh berjalan pada asset yang belum terverifikasi kepemilikannya (kecuali target `lab` yang diizinkan di dev/test). Scan `active` hanya untuk non-production atau asset dengan approval tertulis tercatat.
4. **No secret leakage (Evidence Redaction)**: jangan pernah menyimpan isi penuh `.env`, token, cookie sesi, atau password hasil probe ke DB, response API, atau log. Redact nilainya dan simpan hanya indikator aman (status HTTP, nama key, hash/cuplikan aman).
5. **No shell injection**: bila memanggil tool eksternal (Phase 3), wajib `exec.CommandContext(ctx, binary, args...)` tanpa `sh -c`, argumen tervalidasi, dan timeout ketat.
6. **Bounded resources**: selalu terapkan timeout, rate limit per target, dan batas ukuran body HTTP (mis. 2 MB) agar Kedavra tidak DoS dirinya sendiri maupun target.

## 4. Definition of Done (DoD)

Satu tiket baru boleh pindah ke status **Review** jika:
- Semua item checklist Acceptance Criteria di PRIMA terpenuhi dan terverifikasi.
- Tidak ada kebocoran secret / pelanggaran aturan keamanan di bagian 3.
- Backend lulus: `go build ./...`, `go vet ./...`, `go test ./internal/...` (plus integration test bila menyentuh DB/Redis).
- Frontend lulus: `npm run lint`, `npm run typecheck`, `npm run test` (dan Playwright untuk alur kritis).
- Kontrak OpenAPI dan `docs/` diperbarui jika ada perubahan API/skema DB.
