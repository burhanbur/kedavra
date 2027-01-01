# Roadmap & Rencana Tiket — Kedavra

Setiap phase dipecah menjadi tiket kecil (*vertical slice*) agar mudah dikerjakan, di-test, dan di-review lewat PRIMA (Workspace `SPRIGAN` / Project `Kedavra`) + cross-review model kedua.

> **Status saat ini:** Tahap setup & dokumentasi fondasi selesai (monorepo, GitHub remote, project PRIMA siap, DBML ERD & docs SOT lengkap). **Tiket belum dibuat** sampai seluruh setup dikonfirmasi OK.

## Phase 1 — Foundation, Asset Registry & Ownership Verification
1. **[P1-01] Branding & Alignment Monorepo Kedavra** — Rename sisa identitas `fiber-starter-kit`/`react-starter-kit` ke Kedavra, selaraskan `.env.example`, port/CORS (`api:8080`, `web:5173`), nama queue Asynq, dan verifikasi `make verify`.
2. **[P1-02] Katalog Permission Kedavra & Audit Log** — Migrasi `audit_logs`, tambahkan katalog permission Kedavra ke RBAC bootstrap, middleware/helper pencatat audit log + unit test.
3. **[P1-03] Safe HTTP Client & SSRF Guard** — Paket `internal/platform/safefetch` (DNS pinning di `Dialer.Control`, CIDR blocklist IPv4/IPv6, redirect validator maks 5 hop, response size cap, timeout, mode `ALLOW_LAB_TARGETS` terisolasi) + table-driven unit test lengkap.
4. **[P1-04] Modul Asset Registry (Backend + UI)** — Migrasi `assets`, CRUD API (`/api/v1/assets`), validasi URL/hostname, OpenAPI, dan halaman daftar/tambah/detail website di React dengan TanStack Query/Table + Zod + test.
5. **[P1-05] Verifikasi Kepemilikan Domain (Backend + UI)** — Migrasi `asset_verifications`, generate & verifikasi token via `dns_txt`, `http_well_known`, dan `meta_tag` (menggunakan `safefetch`!), UI wizard verifikasi bahasa awam, serta test.

## Phase 2 — MVP Safe Web Scanner & Anti-Judol Detector
1. **[P2-01] Dummy Vulnerable Lab Container (`lab/`)** — Target web dummy lokal terisolasi (header bolong, cookie tanpa flag, CORS wildcard, `.env` palsu, directory listing, halaman sisipan judol palsu, simulasi Googlebot cloaking) + profile compose `lab`.
2. **[P2-02] Skema DB Scan, Findings, Baselines & Keyword Rules** — Migrasi `scan_runs`, `scan_checks`, `findings`, `finding_occurrences`, `page_baselines`, `keyword_rules` + seed rule judol/slot/togel/SEO spam default + repository layer.
3. **[P2-03] Core Scan Engine & Asynq Worker** — Job queue scan async, status lifecycle (`queued` -> `running` -> `completed`/`failed`/`cancelled`), guard verifikasi domain, kalkulasi Health Score (0–100), deduplikasi findings & auto-resolve saat re-scan.
4. **[P2-04] Safe Web Security Checks** — Implementasi checker TLS/SSL, Security Headers, Cookie Flags, CORS Policy, Exposed Sensitive Paths (dengan **evidence redaction**), dan Directory Listing + integration test terhadap `lab/`.
5. **[P2-05] Anti-Judol, Cloaking, Redirect & Baseline Diff Checks** — Detektor keyword berbobot, hidden link/iframe/CSS, redirect chain mencurigakan, perbandingan browser vs Googlebot (*cloaking*), serta baseline snapshot & diff checker + test terhadap `lab/`.
6. **[P2-06] Remediation Playbook Bahasa Awam & Findings API** — Konten panduan perbaikan bahasa Indonesia untuk setiap rule, API list/detail/update status findings + re-scan + approval baseline + CRUD keyword rules.
7. **[P2-07] Dashboard Kedavra, Scan UI & Detail Temuan Awam (Frontend)** — Ringkasan kesehatan per website, tombol mulai scan + live progress polling, tabel & detail temuan ramah awam (Apa yang salah / Kenapa bahaya / Cara benerin), UI baseline & keyword rules, plus E2E Playwright.

## Phase 2.5 (Opsional) — Local AI Co-Pilot (Ollama / Qwen4 35B)
1. **[P2-08] Integrasi Ollama Client & Tabel `ai_analyses`** — Migrasi `ai_analyses`, client `internal/platform/ai` (config env `OLLAMA_BASE_URL`, `AI_ENABLED`, structured JSON output, prompt-injection delimiter, input sanitizer/redactor), worker Asynq concurrency terbatas (1–2), fitur *second-opinion* anti-judol & *finding explainer* bahasa awam, fallback aman bila offline + unit test mock.

## Phase 3 — Deep Pentest Integration, Collaboration & Reporting
1. **[P3-01] Tech Stack Fingerprinting** — Deteksi server, framework, CMS, versi & simpan di `asset_technologies`.
2. **[P3-02] Integrasi Nuclei Terisolasi** — Worker wrapper tanpa shell string (`exec.CommandContext`) + template terkurasi untuk profil `standard`/`active` (wajib approval).
3. **[P3-03] Komentar & Upload Bukti Temuan** — `finding_comments` & `finding_evidences` dengan validasi MIME/size.
4. **[P3-04] Generator Laporan Keamanan (Markdown/HTML/PDF)** — Export laporan eksekutif & teknis + opsi *executive summary* AI Ollama + simpan artifact.

## Phase 4 — Scheduled Monitoring & Alerting
1. **[P4-01] Scan Scheduler (Cron per Asset)** — `scan_schedules` + dispatcher periodik ke Asynq.
2. **[P4-02] Notification Channels & Delivery Log** — Telegram/Email/Webhook dengan `config_encrypted` (AES-256-GCM) + retry delivery log.
3. **[P4-03] Dashboard Tren & Alerting History** — Grafik tren health score & temuan lintas aplikasi.
