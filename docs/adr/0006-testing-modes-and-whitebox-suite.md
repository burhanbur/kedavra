# ADR-0006: Mode Pengujian (Black/Grey/White-Box), Stack Presets, & Dual Source Input

- **Status:** Accepted
- **Tanggal:** 2027-01-01

## Konteks
Pengujian aplikasi kantor membutuhkan opsi **Black-Box** (tanpa akses), **Grey-Box** (akun test terbatas untuk `A01`/`A07`), dan **White-Box** (config aplikasi/server/gateway, log, dependency, serta source code). Stack kantor beragam: mayoritas **Laravel**, aplikasi baru **React + Go Fiber**, ditambah **WordPress**, **OJS**, **CodeIgniter 3**, dan **Express.js** di belakang **Nginx**, **Apache2**, atau **HAProxy**.

Di sisi lain, menerima `.env` mentah, private key, log sensitif, atau file ZIP/repo Git tanpa perlindungan akan membuat Kedavra menjadi *single point of compromise*.

## Keputusan
1. Tambahkan konsep `assessment_mode` (`black_box`, `grey_box`, `white_box`) pada `scan_runs`, `assessments`, dan `findings.detection_mode`.
2. Tambahkan preset `app_stack` (`laravel`, `go_fiber`, `react`, `wordpress`, `ojs`, `codeigniter3`, `express`, `other`) dan `proxy_type` (`none`, `nginx`, `apache2`, `haproxy`, `cloudflare`, `other`) pada `assets` untuk memandu *Stack Wizard* dan playbook perbaikan/hardening khusus (prioritas **Laravel**, **WordPress**, **OJS**, dan **CodeIgniter 3**, ditambah **Go Fiber**, **React**, dan **Express.js**).
3. **Zero Raw Secret Policy**: `.env` dan log wajib melewati **client-side redaction** di browser sebelum dikirim (plus server-side double-redaction); file `.pem`, `.key`, `.pfx`, `.p12`, `.sql` ditolak keras. File log mentah & ZIP otomatis di-purge setelah analisis selesai.
4. **Dual Source Code Input (Phase 3)**: mendukung koneksi **Git repo read-only** (`asset_repositories`, wajib `https://`, token AES-256-GCM, host internal wajib `ALLOWED_GIT_HOSTS`, `core.hooksPath=/dev/null`) **dan** **upload `.zip`** (`whitebox_artifacts`, proteksi Zip-Slip/symlink/Zip-Bomb).

## Konsekuensi
User dapat memilih kedalaman audit sesuai akses yang dimiliki dengan UX terpandu per stack, tanpa mengorbankan keamanan kredensial aplikasi kantor.
