# Pemetaan Cakupan OWASP Top 10:2025 — Kedavra

Dokumen ini adalah **Single Source of Truth** untuk cakupan keamanan **OWASP Top 10:2025** pada Kedavra (ditambah modul khusus **Anti-Judol & Defacement**).

> **Prinsip Transparansi:** Scanner black-box otomatis **tidak pernah** bisa membuktikan sebuah aplikasi 100% aman. Laporan Kedavra wajib membedakan status setiap kategori secara jujur: **Automated Check**, **Manual Verified** (lewat Guided Checklist), **Needs Fix**, atau **Not Yet Checked**.

## 1. Matriks Cakupan OWASP Top 10:2025

| Kode | Kategori OWASP Top 10:2025 | Tipe Cakupan | Phase | Cek Otomatis (Scanner / Tool) | Checklist Manual Terpandu (Bahasa Awam) |
|---|---|---|---|---|---|
| **A01:2025** | Broken Access Control *(termasuk SSRF)* | **Hybrid** | P2 + P2.5 | `cors_policy`, `exposed_paths`, `directory_listing`, probe path admin umum (safe) | Uji IDOR (ganti ID di URL/API), akses halaman admin dari akun biasa, uji SSRF pada fitur fetch URL/webhook/export PDF target |
| **A02:2025** | Security Misconfiguration | **Automated Utama** | P2 + P3 | `security_headers`, `exposed_paths` (`.env`, `.git`, backup, `phpinfo`), `directory_listing`, default config via `nuclei_curated` (P3) | Review konfigurasi cloud/server internal, firewall, & akun default yang tidak terlihat dari luar |
| **A03:2025** | Software Supply Chain Failures | **Hybrid** | P3 | `tech_fingerprint` (versi usang), `nuclei_curated` (CVE diketahui), `dependency_audit` (upload lockfile `package-lock.json`, `composer.lock`, `go.sum`, `requirements.txt` → cek CVE via OSV) | Review sumber plugin/tema/library pihak ketiga, kebijakan update rutin, & integritas pipeline CI/CD |
| **A04:2025** | Cryptographic Failures | **Automated Utama** | P2 | `tls_cert` (masa berlaku, versi TLS lemah, cipher berisiko), `security_headers` (`HSTS`), `cookie_flags` (`Secure`), `mixed_content` | Pastikan password di-hash kuat (Argon2id/bcrypt) & secret/data sensitif terenkripsi di database/backup |
| **A05:2025** | Injection *(SQLi, XSS, Cmd, dll.)* | **Hybrid** | P3 | `nuclei_curated` & safe non-destructive probe khusus profil `standard`/`active` (`staging`/`lab`/approved) | Uji input form/pencarian/filter terautentikasi, pastikan query parameterized, escaping output, & tidak ada shell string |
| **A06:2025** | Insecure Design | **Manual Guided** | P2.5 | *(Tidak bisa dipastikan black-box otomatis)* | Checklist rate limiting login/OTP/API, alur reset password, validasi upload file (MIME/ekstensi/storage non-eksekusi), batas kuota transaksi/form |
| **A07:2025** | Authentication Failures | **Hybrid** | P2 + P2.5 + P3 | `cookie_flags` (`HttpOnly`, `SameSite`, `Secure`), deteksi form login tanpa HTTPS, default credential/exposure check terkurasi (P3) | Cek kebijakan password, lockout/brute-force protection, MFA untuk akun admin, masa berlaku sesi & logout server-side |
| **A08:2025** | Software or Data Integrity Failures | **Hybrid** | P2 + P2.5 | `sri_integrity` (atribut `integrity` pada `<script>`/`<link>` eksternal), `baseline_diff` (perubahan konten/script tak wajar) | Verifikasi checksum/signature update plugin, proteksi deserialization tidak aman, & kontrol akses deploy |
| **A09:2025** | Security Logging and Alerting Failures | **Internal + Manual** | P1 + P2.5 + P4 | Kedavra sendiri: `audit_logs` (P1) + alerting terjadwal (P4) | Pastikan **web target** mencatat login gagal/perubahan admin/error penting, log tidak memuat password/token, & ada alert ke tim IT |
| **A10:2025** | Mishandling of Exceptional Conditions | **Hybrid** | P2 + P2.5 | `verbose_errors` (deteksi `APP_DEBUG=true`, Laravel Whoops/Ignition, PHP warning/fatal, Python traceback, stack trace SQL/framework pada response 4xx/5xx) | Cek penanganan error *fail-closed* (saat DB/auth gagal tidak otomatis mengizinkan akses), halaman error ramah pengguna, & timeout layanan eksternal |

## 2. Modul Ekstensi Khusus Kedavra (Di Luar Klasik OWASP)

Menjawab masalah utama peretasan website organisasi/kampus di Indonesia:

| Modul | Kode Check | Phase | Deskripsi |
|---|---|---|---|
| **Anti-Judol & SEO Spam** | `judol_content`, `hidden_links` | P2 | Deteksi kamus keyword berbobot (`keyword_rules`), link/iframe tersembunyi (`display:none`, `opacity:0`, off-screen) ke domain mencurigakan |
| **Redirect Spam** | `redirect_check` | P2 | Deteksi redirect berantai/meta-refresh/JS redirect menuju domain eksternal asing |
| **Googlebot Cloaking** | `cloaking_check` | P2 | Perbandingan respons HTML User-Agent browser normal vs Googlebot untuk menangkap sisipan judol tersembunyi |
| **Defacement Monitor** | `baseline_diff` | P2 | Perbandingan hash konten, judul, daftar script eksternal, & outbound domain terhadap snapshot baseline yang disetujui |
| **Local AI Second-Opinion** | `ai_analyses` (`judol_second_opinion`) | P2.5 | Opsional via Ollama lokal (Qwen4 35B) untuk menekan false positive/menangkap obfuscation (`sl0t`, `g4c0r`) |

## 3. Daftar Awal Item *Guided OWASP Top 10:2025 Checklist*

Setiap item disimpan di tabel `checklist_templates` (`framework = 'owasp-2025'`) dalam bahasa awam:
- **`A01-01`**: Apakah user biasa tidak bisa melihat/mengubah data user lain hanya dengan mengganti ID di URL atau API (IDOR)?
- **`A01-02`**: Apakah halaman/endpoint admin menolak akses (403) saat dibuka akun non-admin atau tanpa login?
- **`A01-03`**: Jika aplikasi punya fitur ambil URL / webhook / export PDF dari link, apakah sudah memblokir alamat internal (`localhost`, `10.x`, `169.254.169.254`)?
- **`A02-01`**: Apakah akun bawaan/demo/testing sudah dihapus atau diganti password kuat di server production?
- **`A03-01`**: Apakah seluruh plugin/tema/library berasal dari sumber resmi dan rutin diperbarui?
- **`A03-02`**: Apakah file lock dependency (`composer.lock`, `package-lock.json`, `go.sum`) sudah diaudit dari library rentan?
- **`A04-01`**: Apakah password disimpan menggunakan hash aman (Argon2id/bcrypt) dan backup database tidak disimpan terbuka di web root?
- **`A05-01`**: Apakah semua query database memakai prepared statement/parameterized query (tanpa penggabungan string input user)?
- **`A05-02`**: Apakah input yang ditampilkan kembali ke halaman HTML sudah di-escape untuk mencegah XSS?
- **`A06-01`**: Apakah endpoint login, registrasi, lupa password, dan OTP memiliki pembatasan percobaan (rate limit / CAPTCHA)?
- **`A06-02`**: Apakah fitur upload file memvalidasi tipe/ekstensi/ukuran asli file dan menyimpannya di luar folder yang bisa dieksekusi script?
- **`A07-01`**: Apakah akun admin/penting wajib memakai MFA/2FA dan sesi benar-benar berakhir di server saat logout?
- **`A07-02`**: Apakah ada proteksi penguncian sementara / alert setelah percobaan login gagal berulang kali?
- **`A08-01`**: Apakah proses deploy/update aplikasi dan plugin punya verifikasi integritas serta tidak sembarangan mengeksekusi file dari internet?
- **`A09-01`**: Apakah aplikasi target mencatat aktivitas penting (login gagal, ubah role, hapus data) tanpa menulis password/token ke log?
- **`A09-02`**: Apakah tim IT menerima notifikasi cepat saat terjadi lonjakan error, login mencurigakan, atau perubahan file web?
- **`A10-01`**: Apakah saat terjadi error atau gangguan layanan eksternal, aplikasi tetap *fail-closed* (tidak otomatis meloloskan akses) dan menampilkan pesan ramah tanpa detail stack trace?

## 3.5 Kontribusi Mode White-Box & Grey-Box terhadap OWASP Top 10:2025

- **Grey-Box (Phase 2.5)**: memperkuat **`A01`** (akses kontrol terautentikasi) & **`A07`** (session/auth flow).
- **White-Box Config & Gateway (Phase 3)**: memperkuat **`A02`**, **`A04`**, & **`A10`** (`APP_DEBUG`, `TrustedProxies`, HAProxy/Nginx/Apache2), plus **playbook hardening khusus Laravel** (`storage/` non-eksekusi, cookie/Sanctum/CORS, proteksi `.env`/`.git`, Blade `{!! !!}` XSS), **WordPress**, **OJS**, dan **CodeIgniter 3**.
- **White-Box Source Code SAST & Secret Scan (Phase 3)**: memperkuat **`A01`**, **`A05`** (SQLi/XSS/Cmd injection di Laravel/CI3/WP/OJS/Express/Go Fiber/React), **`A07`**, **`A08`**, & deteksi hardcoded secret (`secret_leak`).
- **White-Box Log Anomaly (Phase 3)**: memperkuat **`A09`** & investigasi pasca-insiden (`log_anomaly`, indikasi webshell/brute-force).

## 4. Aturan Pelaporan

1. Setiap temuan (`findings`) mencantumkan `source` (`automated` atau `manual`), `detection_mode` (`black_box`, `grey_box`, atau `white_box`), serta `owasp_category` (`A01:2025`–`A10:2025` atau `ANTI-JUDOL`).
2. Item checklist yang berstatus `fail` dapat dipromosikan langsung menjadi baris `findings` (`source = 'manual'`) agar masuk ke pelacakan perbaikan & laporan akhir.
3. Laporan akhir (Phase 3) menampilkan tabel ringkasan **10/10 kategori OWASP Top 10:2025** dengan status transparan untuk masing-masing kategori.
