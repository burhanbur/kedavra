# Kedavra Local Defensive Lab Fixture (`lab/`)

Direktori ini berisi **fixture HTTP statis, lokal, dan tidak dapat dieksploitasi** untuk menguji kontrol defensif serta deteksi positif/negatif scanner Kedavra secara aman tanpa menyentuh website publik atau aplikasi kantor.

## Karakteristik Keamanan
- Hanya melayani respons statis (`return` Nginx) — **tanpa** database, backend dinamis, interpreter, akses filesystem nyata, atau koneksi keluar.
- Menolak seluruh method selain `GET` dan `HEAD` (`405`).
- Tidak memuat rahasia nyata (seluruh nilai `.env` bersifat placeholder sintetis seperti `FAKE_SECRET_DO_NOT_USE`).
- Seluruh URL eksternal/redirect memakai domain non-routable RFC 2606 (`*.example.invalid`).
- Berjalan di container `nginx:alpine` non-root (`101:101`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, di bawah Compose profile `lab`.
- Hanya bind ke **`127.0.0.1:${LAB_PORT:-8090}`** (localhost saja).

## Menyalakan & Mematikan

Dari root monorepo:

```bash
# Menyalakan fixture lab saja
docker compose --profile lab up -d lab-target

# Cek status kesehatan
curl -fsS http://127.0.0.1:8090/health

# Mematikan fixture lab
docker compose --profile lab stop lab-target
docker compose --profile lab rm -f lab-target
```

## Konfigurasi `safefetch` untuk Integration Test Lokal

Hanya pada environment `lab` / `development` / `test` (`APP_ENV` wajib eksplisit):

```env
APP_ENV=lab
ALLOW_LAB_TARGETS=true
LAB_ALLOWED_HOSTS=127.0.0.1:8090,lab-target:8080
```

## Daftar Endpoint Fixture

| Path | Tujuan Uji Defensif |
|---|---|
| `/health` | Healthcheck JSON (`200`) |
| `/` | Baseline bersih (CSP, HSTS, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, cookie `Secure; HttpOnly; SameSite=Lax`, SRI) |
| `/missing-headers` | Deteksi header keamanan tidak lengkap |
| `/weak-cookie` | Deteksi cookie dummy (`lab_demo_pref`) tanpa `Secure`/`HttpOnly`/`SameSite` |
| `/cors-wildcard` | Deteksi header statis `Access-Control-Allow-Origin: *` (tanpa refleksi origin/credentials) |
| `/.env` | Deteksi file env palsu (`FAKE_SECRET_DO_NOT_USE`) |
| `/.git/HEAD` | Deteksi marker `.git/HEAD` sintetis (`lab-fixture-only`) |
| `/dir-listing/` | Deteksi HTML statis bergaya `Index of /dir-listing/` (bukan `autoindex` nyata) |
| `/mixed-content` | Deteksi referensi `http://assets.example.invalid/style.css` |
| `/no-sri` | Deteksi `<script>` tanpa atribut `integrity` (`A08:2025`) |
| `/debug-leak` | Deteksi respons `500` berisi trace sintetis (`A10:2025`) |
| `/judol-keyword` | Deteksi marker kata kunci judol sintetis |
| `/hidden-link` | Deteksi tautan `display:none` ke `spam.example.invalid` |
| `/redirect-spam` | Deteksi redirect `302` ke `redirect-fixture.example.invalid` |
| `/cloaking` | Perbandingan respons User-Agent normal vs `Googlebot` |
