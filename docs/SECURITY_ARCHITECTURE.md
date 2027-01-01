# Arsitektur Keamanan — Kedavra

Kedavra adalah aplikasi scanner keamanan, sehingga Kedavra sendiri merupakan target bernilai tinggi dan berisiko menjadi vektor serangan (SSRF, Command Injection, DoS, atau kebocoran data hasil probe) jika tidak dirancang dengan hati-hati.

## 1. Threat Model & Mitigasi

| Ancaman | Dampak | Mitigasi Wajib |
|---|---|---|
| **SSRF via URL target / redirect** | Scanner mengakses `127.0.0.1`, jaringan internal kantor, atau cloud metadata (`169.254.169.254`). | Custom `http.Transport` dengan `net.Dialer.Control` (validasi IP setelah DNS resolve = anti DNS rebinding). Blokir semua IP non-publik. Re-validate setiap hop redirect (maks 5). Port allowlist (`80`, `443`, atau port khusus lab saat mode lab aktif). |
| **DNS Rebinding** | Domain berubah dari IP publik ke IP privat di antara validasi dan koneksi. | Validasi dilakukan langsung pada IP koneksi aktual di `Dialer.Control`, bukan lookup terpisah sebelum request. |
| **Pemindaian tanpa izin** | Website pihak ketiga ter-scan tanpa hak atau website prod kantor terganggu. | Target wajib lolos verifikasi kepemilikan domain sebelum scan. Mode `active` diblokir untuk `production` kecuali ada flag approval eksplisit + audit log. |
| **Command Injection (Phase 3)** | Eksekusi perintah liar di server worker lewat URL/parameter. | Larangan mutlak `sh -c` / string shell. Wajib `exec.CommandContext(ctx, fixedBinaryPath, validatedArgs...)` di container worker non-root yang terisolasi. |
| **Kebocoran secret hasil probe** | Isi `.env`/credential target tersimpan mentah di database/log Kedavra. | Redaction pipeline sebelum menyimpan `evidence_redacted` dan sebelum logging. Hanya simpan status HTTP, panjang response, dan nama key env yang ter-redact (`KEY=[REDACTED]`). |
| **Resource Exhaustion / Zip-bomb** | Worker hang atau OOM saat memindai halaman besar/lambat. | Timeout koneksi & total request, `io.LimitReader` (default 2 MB), batas concurrency Asynq, dan rate limit per target host. |
| **Stored XSS dari HTML target** | Nama judul halaman atau potongan HTML judol mengeksekusi JS di dashboard Kedavra. | Backend mengembalikan teks tersanitasi/mentah sebagai JSON; frontend **dilarang** memakai `dangerouslySetInnerHTML` untuk data hasil scan. |
| **Kebocoran kredensial notifikasi** | Token bot Telegram / webhook bocor lewat API atau DB dump. | Enkripsi AES-256-GCM sebelum simpan (`config_encrypted`) dan mask di response API. |

## 2. Daftar CIDR Terblokir (Default)

Selalu tolak koneksi ke:
- IPv4: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`
- IPv6: `::/128`, `::1/128`, `::ffff:0:0/96` (evaluasi IPv4 mapped-nya terhadap aturan IPv4), `64:ff9b::/96`, `100::/64`, `2001:db8::/32`, `fc00::/7`, `fe80::/10`, `ff00::/8`

Pengecualian **hanya** untuk automated testing lokal:
- `ALLOW_LAB_TARGETS=true` (default `false`; wajib `false` di production)
- Hostname cocok persis dengan daftar `LAB_ALLOWED_HOSTS` (mis. `lab-target`, `127.0.0.1:8090` pada env dev/test).

## 3. Profil Scan Bertingkat

| Profil | Boleh di Production? | Deskripsi |
|---|---|---|
| `passive` | Ya (wajib verified) | Ambil halaman utama & header saja, cek TLS, headers, cookies, judol/cloaking/baseline. |
| `safe` | Ya (wajib verified) | `passive` + probe ringan non-destruktif (CORS, daftar path sensitif kecil dengan rate limit rendah, directory listing). |
| `standard` | Staging / approved | `safe` + tech fingerprinting & template Nuclei aman (Phase 3). |
| `active` | Hanya `staging`/`lab`/approval tertulis | Pengujian kerentanan aktif terkurasi (Phase 3). |
