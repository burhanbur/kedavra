# PRD — Kedavra

**Versi:** 0.1 (Draft MVP)  
**Nama Produk:** Kedavra  
**Status:** Disetujui untuk perencanaan bertahap (Phase 1–4)

## 1. Latar Belakang & Masalah

Website organisasi/kantor/kampus sering menjadi target peretasan, defacement, dan sisipan konten **judi online (judol) / SEO spam**. Penyebab tersering di lapangan biasanya bukan serangan *zero-day*, melainkan:
- File atau konfigurasi sensitif terekspos (`.env`, `.git`, backup `.sql`/`.zip`, debug mode).
- Konfigurasi keamanan dasar yang lemah (security headers, CORS longgar, cookie tanpa flag aman, TLS usang, directory listing aktif).
- Komponen/CMS/plugin usang atau celah upload tanpa proteksi.
- Sisipan judol sudah masuk, tetapi tidak disadari pengelola karena menggunakan teknik *cloaking* (tampil normal di browser biasa, berubah jadi halaman judol saat diakses Googlebot).

Di sisi lain, mayoritas tool pentest menghasilkan output teknis yang sulit dipahami oleh pengelola website awam.

## 2. Tujuan Produk

Membangun platform keamanan web terpadu yang:
1. **Aman digunakan & terotorisasi** — mewajibkan verifikasi kepemilikan domain sebelum scan, lengkap dengan guardrail anti-SSRF dan profil scan bertingkat.
2. **Relevan dengan ancaman nyata** — menggabungkan audit keamanan web/API (pentest dasar–lanjut) dan deteksi dini judol/defacement dalam satu tempat.
3. **Ramah untuk user awam** — menyajikan skor kesehatan 0–100, penjelasan bahasa Indonesia sederhana (*Apa yang salah? Kenapa bahaya?*), serta panduan perbaikan langkah demi langkah.
4. **Siap dipakai tim IT kantor** — mendukung RBAC, riwayat scan, deduplikasi temuan, re-scan verifikasi, laporan PDF/Markdown, dan monitoring terjadwal.

## 3. Pengguna Utama (Persona)

| Role | Deskripsi | Kebutuhan Utama |
|---|---|---|
| **Super Admin / Security Lead** | Pengelola Kedavra & tim IT | Kelola user/role, aturan keyword judol, approval scan aktif, audit log. |
| **App Owner / Admin Web (Awam)** | Pengelola website tertentu | Skor kesehatan jelas, deteksi judol/perubahan aneh, panduan benerin gampang. |
| **Developer / Pentester** | Tim teknis yang memperbaiki/menguji | Bukti teknis ter-redact, CWE/OWASP mapping, re-scan, export laporan. |
| **Viewer / Pimpinan** | Manajemen / pembaca laporan | Ringkasan kondisi keamanan dan laporan siap baca. |

## 4. Lingkup Fitur per Phase

### Phase 1 — Foundation, Asset Registry & Ownership Verification
- Monorepo `apps/api` (Go Fiber + Postgres + Redis/Asynq) & `apps/web` (React + Vite + Tailwind + shadcn/ui).
- Autentikasi JWT + Redis session & RBAC (bawaan starter kit) + katalog permission Kedavra.
- CRUD Asset (website/aplikasi target) lengkap dengan environment (`production`, `staging`, `development`, `lab`), criticality, dan tag.
- **Verifikasi kepemilikan domain** via DNS TXT record, file `/.well-known/kedavra-verify.txt`, atau HTML meta tag.
- **Audit Log** untuk aksi sensitif (tambah/verifikasi asset, jalankan scan, ubah status temuan).
- Hardening HTTP client dasar (**SSRF guard**, redirect validator, DNS pinning) + unit test lengkap.

### Phase 2 — MVP Safe Web Scanner & Anti-Judol Detector
- Antrean scan asinkron menggunakan **Asynq worker** + polling/progres real-time di UI.
- **Dummy Vulnerable Lab** (`lab/`) di Docker lokal untuk integration & E2E test aman.
- Modul **Safe / Passive Web Audit**:
  - TLS/HTTPS & masa berlaku sertifikat.
  - Security headers (`CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`).
  - Cookie flags (`Secure`, `HttpOnly`, `SameSite`).
  - Konfigurasi CORS (mis. wildcard dengan credentials / reflection origin).
  - Exposed sensitive files & paths (`.env`, `.git/HEAD`, `phpinfo.php`, backup umum, `robots.txt` anomali) dengan **evidence redaction**.
  - Directory listing detection.
- Modul **Anti-Judol & Defacement Detector**:
  - Deteksi keyword judol/slot/SEO spam berbasis kamus berbobot (`keyword_rules`) agar false positive rendah.
  - Deteksi hidden link/iframe/CSS disembunyikan (`display:none`, `opacity:0`, off-screen) yang mengarah ke domain eksternal mencurigakan.
  - Deteksi redirect berantai atau redirect ke domain luar yang tidak dikenal.
  - **Cloaking check**: membandingkan respons HTML menggunakan User-Agent browser biasa vs User-Agent bot pencari (Googlebot) untuk menangkap sisipan judol tersembunyi.
  - **Page Baseline & Diff**: simpan snapshot hash/judul/daftar domain eksternal yang disetujui, lalu tandai perubahan tak wajar.
- **Remediation Playbook Bahasa Awam** + kalkulasi **Health Score (0–100)** + deduplikasi `findings` + fitur **Re-scan Verifikasi**.

### Phase 3 — Deep Pentest Integration, Collaboration & Reporting
- Tech stack fingerprinting (server, framework, CMS, versi terdeteksi) & referensi risiko versi usang.
- Integrasi **Nuclei** terisolasi (tanpa shell string, template terkurasi) untuk mode `standard`/`active` pada target `staging`/`lab` atau dengan approval tertulis.
- Kolaborasi temuan: komentar, upload bukti PoC/screenshot (validasi MIME/ukuran, storage lokal/S3).
- Export laporan keamanan dalam format **Markdown, HTML, dan PDF** (ringkasan eksekutif untuk pimpinan + detail teknis untuk dev).

### Phase 4 — Scheduled Monitoring & Alerting
- Jadwal scan otomatis (cron per asset, mis. cek anti-judol berkala).
- Notifikasi otomatis (Telegram, Email, Webhook) saat ditemukan temuan `critical`/`high` atau indikasi judol/perubahan baseline.
- Dashboard tren keamanan historis lintas aplikasi kantor.

## 5. Non-Functional Requirements

- **Keamanan Aplikasi**: Kepatuhan penuh terhadap `docs/SECURITY_ARCHITECTURE.md`.
- **Reliabilitas**: Scan panjang tidak memblokir API (dijalankan di worker Asynq dengan retry policy terkendali).
- **Performa & Etika Scan**: Timeout per request ketat (default 10s), batas ukuran response (2 MB), rate limit per domain agar tidak membebani web target.
- **UX Bahasa Indonesia**: Pesan error, label severity, penjelasan temuan, dan langkah perbaikan mudah dipahami pengguna non-teknis.
- **Kualitas Kode**: Unit test untuk scanner/guard/service, integration test dengan dummy lab, type-safe frontend, kontrak OpenAPI up-to-date.

## 6. Out of Scope (Eksplisit)

- Eksploitasi destruktif, brute-force password agresif, DDoS/load attack, atau pengambilan data nyata dari target.
- Pemindaian terhadap domain pihak ketiga tanpa verifikasi kepemilikan.
