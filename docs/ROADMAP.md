# Roadmap & Rencana Tiket — Kedavra

Setiap phase dipecah menjadi tiket kecil (*vertical slice*) agar mudah dikerjakan, di-test, dan di-review lewat PRIMA (Workspace `SPRIGAN` / Project `Kedavra`) + cross-review model kedua.

> **Status saat ini:** Seluruh **5 modul** dan **26 tiket (`KEDAVR-1` s/d `KEDAVR-26`)** sudah dibuat di PRIMA (Workspace `SPRIGAN` → Project `Kedavra`, seluruhnya di-assign ke Burhan Mafazi). Siap eksekusi mulai `[P1-01]`.

## Phase 1 — Foundation, Asset Registry & Ownership Verification
1. **[P1-01] Branding & Alignment Monorepo Kedavra** — Rename sisa identitas `fiber-starter-kit`/`react-starter-kit` ke Kedavra, selaraskan `.env.example`, port/CORS (`api:8080`, `web:5173`), nama queue Asynq, dan verifikasi `make verify`.
2. **[P1-02] Katalog Permission Kedavra & Audit Log** — Migrasi `audit_logs`, tambahkan katalog permission Kedavra ke RBAC bootstrap, middleware/helper pencatat audit log + unit test.
3. **[P1-03] Safe HTTP Client & SSRF Guard** — Paket `internal/platform/safefetch` (DNS pinning di `Dialer.Control`, CIDR blocklist IPv4/IPv6, redirect validator maks 5 hop, response size cap, timeout, mode `ALLOW_LAB_TARGETS` terisolasi) + table-driven unit test lengkap.
4. **[P1-04] Modul Asset Registry (Backend + UI)** — Migrasi `assets` (termasuk `app_stack`: Laravel/Go Fiber/React/WordPress/OJS/CI3/Express & `proxy_type`: Nginx/Apache2/HAProxy/Cloudflare), CRUD API (`/api/v1/assets`), validasi URL/hostname, OpenAPI, dan halaman daftar/tambah/detail website di React dengan TanStack Query/Table + Zod + test.
5. **[P1-05] Verifikasi Kepemilikan Domain (Backend + UI)** — Migrasi `asset_verifications`, generate & verifikasi token via `dns_txt`, `http_well_known`, dan `meta_tag` (menggunakan `safefetch`!), UI wizard verifikasi bahasa awam, serta test.

## Phase 2 — MVP Safe Web Scanner & Anti-Judol Detector
1. **[P2-01] Dummy Vulnerable Lab Container (`lab/`)** — Target web dummy lokal terisolasi (header bolong, cookie tanpa flag, CORS wildcard, `.env` palsu, directory listing, mixed content, `<script>` tanpa SRI, halaman debug/stack trace `A10`, halaman sisipan judol palsu, simulasi Googlebot cloaking) + profile compose `lab`.
2. **[P2-02] Skema DB Scan, Findings, Baselines & Keyword Rules** — Migrasi `scan_runs`, `scan_checks`, `findings`, `finding_occurrences`, `page_baselines`, `keyword_rules` + seed rule judol/slot/togel/SEO spam default + repository layer.
3. **[P2-03] Core Scan Engine & Asynq Worker** — Job queue scan async, status lifecycle (`queued` -> `running` -> `completed`/`failed`/`cancelled`), guard verifikasi domain, kalkulasi Health Score (0–100), deduplikasi findings & auto-resolve saat re-scan.
4. **[P2-04] Safe Web Security Checks (OWASP A01/A02/A04/A07/A08/A10)** — Implementasi checker TLS/SSL (versi/cipher/expiry), Mixed Content, Security Headers, Cookie Flags, CORS Policy, Exposed Sensitive Paths (dengan **evidence redaction**), Directory Listing, **SRI Integrity Check (`A08`)**, dan **Verbose Error / Debug Leak Check (`A10`)** + integration test terhadap `lab/`.
5. **[P2-05] Anti-Judol, Cloaking, Redirect & Baseline Diff Checks** — Detektor keyword berbobot, hidden link/iframe/CSS, redirect chain mencurigakan, perbandingan browser vs Googlebot (*cloaking*), serta baseline snapshot & diff checker + test terhadap `lab/`.
6. **[P2-06] Remediation Playbook Bahasa Awam & Findings API** — Konten panduan perbaikan bahasa Indonesia untuk setiap rule, API list/detail/update status findings + re-scan + approval baseline + CRUD keyword rules.
7. **[P2-07] Dashboard Kedavra, Scan UI & Detail Temuan Awam (Frontend)** — Ringkasan kesehatan per website, tombol mulai scan + live progress polling, tabel & detail temuan ramah awam (Apa yang salah / Kenapa bahaya / Cara benerin), UI baseline & keyword rules, plus E2E Playwright.

## Phase 2.5 — Grey-Box Auth, Guided OWASP Top 10:2025 Checklist, & Local AI Co-Pilot (Opsional)
1. **[P2-08] Integrasi Ollama Client & Tabel `ai_analyses` (Opsional)** — Migrasi `ai_analyses`, client `internal/platform/ai` (config env `OLLAMA_BASE_URL`, `AI_ENABLED`, structured JSON output, prompt-injection delimiter, input sanitizer/redactor), worker Asynq concurrency terbatas (1–2), fitur *second-opinion* anti-judol & *finding explainer* bahasa awam, fallback aman bila offline + unit test mock.
2. **[P2-09] Guided OWASP Top 10:2025 Checklist (Backend + UI)** — Migrasi `checklist_templates`, `assessments`, `assessment_items` + seed 17 item checklist bahasa awam dari `docs/OWASP_MAPPING.md`, API evaluasi & promosi item gagal ke `findings` (`source = 'manual'`), UI wizard checklist terpandu & indikator cakupan 10/10 OWASP + test.
3. **[P2-10] Mode Grey-Box & Auth Profiles** — Migrasi `greybox_auth_profiles` (AES-256-GCM, `expires_at`, akun test non-admin), pilihan mode `black_box`/`grey_box` pada scan pasif/safe untuk uji area login & `A01` dasar + unit test.

## Phase 3 — White-Box Suite, Deep Pentest Integration, Collaboration & Reporting
1. **[P3-01] Tech Stack Fingerprinting** — Deteksi server, framework, CMS, versi & simpan di `asset_technologies`.
2. **[P3-02] Fondasi Runner Nuclei Terisolasi (Nonaktif)** — Wrapper tanpa shell string (`exec.CommandContext`), env minimal, approval gate `assets.approve_active`, dan katalog JSONL lokal per profil (`KEDAVR-17`). Eksekusi runtime tetap **dinonaktifkan** sampai isolasi jaringan egress fail-closed ditegakkan di tiket lanjutan.
3. **[P3-03] Komentar & Upload Bukti Temuan** — `finding_comments` & `finding_evidences` dengan validasi MIME/size.
4. **[P3-04] Generator Laporan Keamanan (Markdown/HTML/PDF)** — Export laporan eksekutif & teknis, **matriks cakupan OWASP Top 10:2025** (`Automated` / `Manual Verified` / `Not Checked`), + opsi *executive summary* AI Ollama + simpan artifact.
5. **[P3-05] Supply Chain Lockfile Audit (`A03:2025`)** — Migrasi `dependency_scans`, unggah & parse manifest aman (`composer.lock`, `package-lock.json`, `go.sum`, `requirements.txt`), query kerentanan via OSV API tanpa menyimpan source code + UI hasil audit.
6. **[P3-06] White-Box Stack Wizard, Redacted `.env` & Gateway Config Auditor** — Client-side redaction di browser (tolak `.pem`/`.key`/`.pfx`/`.sql`), audit config `.env` (Laravel/CI3/Express/Go Fiber) serta config **Nginx/Apache2/HAProxy** (`X-Forwarded-For`/`Proto`, `TrustedProxies`, `server_tokens`, `autoindex`, blokir `.env`/`.git`), + playbook hardening khusus **Laravel** (`APP_DEBUG`, `TrustedProxies`, `storage/` non-eksekusi, Sanctum/CORS, Blade XSS), **WordPress, OJS, dan CodeIgniter 3**.
7. **[P3-07] White-Box Source Code SAST & Secret Scan (Git Repo + ZIP)** — Migrasi `asset_repositories`, `whitebox_artifacts`, `whitebox_scans`. Dual input: **Git repo read-only** (`https://`, token AES-256-GCM, `ALLOWED_GIT_HOSTS`, `core.hooksPath=/dev/null`) **dan upload `.zip`** (anti Zip-Slip/symlink/Zip-Bomb). Jalankan Semgrep terkurasi + secret scan (file & baris saja, tanpa simpan secret) + auto-cleanup workspace.
8. **[P3-08] White-Box Log Anomaly & Webshell Hunting** — Upload potongan access log (Nginx/Apache2/HAProxy) & app log (Laravel/CI3/Express) yang sudah di-redact client-side; deteksi indikasi webshell (`/uploads/*.php`, `/images/*.php`), pola SQLi/traversal/RCE, brute-force, anomali 404/500, opsional rangkuman Ollama Qwen4 35B, & auto-purge log mentah.

## Phase 4 — Scheduled Monitoring & Alerting
1. **[P4-01] Scan Scheduler (Cron per Asset)** — `scan_schedules` + dispatcher periodik ke Asynq.
2. **[P4-02] Notification Channels & Delivery Log** — Telegram/Email/Webhook dengan `config_encrypted` (AES-256-GCM) + retry delivery log.
3. **[P4-03] Dashboard Tren & Alerting History** — Grafik tren health score & temuan lintas aplikasi.
