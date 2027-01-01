# Protokol Kolaborasi Two-Agent (Builder ↔ Reviewer) — Kedavra

Dokumen ini adalah kesepakatan kerja antara:
- **AI Agent 1 (Builder)** — merancang, mengoding, menjalankan test, mengelola Git & PRIMA.
- **AI Agent 2 (Reviewer — ChatGPT 6.2-Sol)** — melakukan code review, security review, dan memberi verdict + prompt balasan siap copas.
- **Human (Owner)** — cukup meneruskan (copy-paste) prompt antara kedua agent dan mengambil keputusan bila ada konflik di luar scope.

## 1. Prinsip Pragmatis (Anti Over-Engineering & Anti Perfeksionisme)

> **Target kita:** aplikasi **jalan, berguna, dan aman** untuk pentest aplikasi kantor — bukan karya akademik yang sempurna tanpa akhir.

1. **Working & Safe > Perfect**: selama fitur memenuhi Acceptance Criteria (AC) tiket, test lulus, dan tidak ada celah keamanan kritis, **WAJIB `APPROVED`**.
2. **Jangan melebar dari scope tiket**: jangan meminta refactor file lain, abstraksi baru, optimasi prematur, atau fitur tambahan yang tidak diminta di AC.
3. **Klasifikasi temuan wajib tegas**:
   - **`[BLOCKER]`** — **Wajib revisi** (tiket → **`Revised`**): bug fungsional yang melanggar AC, celah keamanan kritis (SSRF, injection, kebocoran secret, auth/RBAC bypass, XSS, Zip-Slip/Bomb, Git hook RCE, `.env`/private key mentah), build/test gagal, atau skema DB/API rusak/tidak sinkron.
   - **`[FOLLOW-UP]`** — **Tidak memblokir tiket** (tetap **`APPROVED`**, dicatat untuk tiket terpisah bila perlu): upgrade dependency bawaan berskala besar, optimasi minor, edge case sangat jarang, ide perbaikan UX tambahan.
   - **`[NIT]`** — **Opsional / abaikan secara default**: preferensi penamaan, gaya komentar, atau mikro-refactor di luar linter.
4. **Aturan Anti-Loop**: maksimal **3 putaran revisi (`Revised`)** per tiket. Jika masih ada perbedaan pendapat non-blocker setelah 3 putaran, **Owner memutuskan** dan proyek lanjut ke tiket berikutnya.
5. **Satu prompt ping-pong**:
   - Setiap AI Agent 1 memindah tiket ke **`Review`**, AI Agent 1 **wajib** memberikan 1 blok prompt siap copas untuk AI Agent 2.
   - Setiap AI Agent 2 selesai me-review, AI Agent 2 **wajib** membalas dengan Verdict + Temuan + **1 blok prompt balasan siap copas** untuk AI Agent 1.

## 2. Pakem Standar per Module / Fitur (Keep It Simple & Consistent)

Supaya kedua agent memakai patokan yang sama dan tidak membuat pola baru tiap tiket:

### Backend (`apps/api/`)
- **Struktur modul**: `internal/modules/<nama>/{dto,entity,repository,service,handler,routes}.go` (+ `*_test.go` untuk logic/guard/service penting). Jangan buat layer/interface ekstra tanpa alasan boundary test nyata.
- **Package bersama/platform**: taruh utilitas lintas modul hanya jika benar-benar dipakai lintas fitur (mis. `internal/platform/safefetch`, `internal/platform/crypto`, `internal/platform/ai`).
- **Database**: 1 migrasi Goose SQL berurutan (`-- +goose Up` dan `-- +goose Down`) + sinkron `docs/schema.dbml`. Jangan pakai GORM `AutoMigrate`.
- **API**: pakai uniform response envelope bawaan starter kit, validasi `validator/v10`, RBAC middleware, dan perbarui `apps/api/docs/openapi/openapi.yaml` khusus endpoint baru/berubah.
- **Verifikasi minimal**: `go build ./...`, `go vet ./...`, `go test ./internal/...` (integration test bila menyentuh DB/Redis/lab).

### Frontend (`apps/web/`)
- **Struktur fitur**: `src/features/<nama>/{api,schemas,components,hooks}/` + `index.ts` (extract shared component hanya jika benar-benar dipakai ulang).
- **UI**: komponen `shadcn/ui` + Tailwind v4, server state dengan TanStack Query, form dengan React Hook Form + Zod, teks & label ramah user awam (Bahasa Indonesia).
- **Keamanan**: dilarang memakai `dangerouslySetInnerHTML` untuk hasil scan atau output AI; dilarang menaruh secret di env `VITE_*`.
- **Verifikasi minimal**: `npm run lint`, `npm run typecheck`, `npm run test` (Playwright E2E pada alur kritis Phase 2).

### Dokumentasi & Git
- Commit dari tiket wajib: `[KEDAVR-XX] feat/chore/fix: <pesan>`.
- Commit non-tiket (aturan/catatan): pesan biasa (`docs: ...`).
- Perbarui `docs/` **hanya** file yang benar-benar terdampak (jangan menulis ulang dokumen yang tidak berubah).

## 3. Format Wajib Balasan AI Agent 2 (Reviewer)

Setiap kali AI Agent 2 selesai review, balasan wajib memuat:
1. **VERDICT**: `APPROVED` atau `REVISED` (hanya `REVISED` bila ada minimal satu `[BLOCKER]`).
2. **Temuan**:
   - `[BLOCKER]` — *(kosongkan dengan "Tidak ada" jika `APPROVED`)*
   - `[FOLLOW-UP]` — *(opsional, tidak memblokir)*
   - `[NIT]` — *(opsional, diabaikan secara default)*
3. **Prompt Balasan untuk AI Agent 1** *(dalam satu blok code siap copas)*:
   - Jika `APPROVED`: instruksi ubah status `[KEDAVR-XX]` → `Completed`, catat ringkasan review (dan `[FOLLOW-UP]` penting bila ada), lalu lanjut ke tiket berikutnya.
   - Jika `REVISED`: instruksi ubah status `[KEDAVR-XX]` → `Revised`, perbaiki hanya poin `[BLOCKER]` tanpa over-engineering, verifikasi ulang, commit `[KEDAVR-XX] fix: ...`, push, lalu kembalikan ke `Review` beserta prompt review ulang.
