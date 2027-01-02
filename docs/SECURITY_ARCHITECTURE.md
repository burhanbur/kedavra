# Arsitektur Keamanan — Kedavra

Kedavra adalah aplikasi scanner keamanan, sehingga Kedavra sendiri merupakan target bernilai tinggi dan berisiko menjadi vektor serangan (SSRF, Command Injection, Prompt Injection, DoS, atau kebocoran data hasil probe) jika tidak dirancang dengan hati-hati.

## 1. Threat Model & Mitigasi

| Ancaman | Dampak | Mitigasi Wajib |
|---|---|---|
| **SSRF via URL target / redirect** | Scanner mengakses `127.0.0.1`, jaringan internal kantor, atau cloud metadata (`169.254.169.254`). | Custom `http.Transport` dengan `net.Dialer.Control` (validasi IP setelah DNS resolve = anti DNS rebinding). Blokir semua IP non-publik. Re-validate setiap hop redirect (maks 5). Port allowlist (`80`, `443`, atau port khusus lab saat mode lab aktif). |
| **DNS Rebinding** | Domain berubah dari IP publik ke IP privat di antara validasi dan koneksi. | Validasi dilakukan langsung pada IP koneksi aktual di `Dialer.Control`, bukan lookup terpisah sebelum request. |
| **Pemindaian tanpa izin** | Website pihak ketiga ter-scan tanpa hak atau website prod kantor terganggu. | Target wajib lolos verifikasi kepemilikan domain sebelum scan. Mode `active` diblokir untuk `production` kecuali ada flag approval eksplisit + audit log. |
| **Command Injection (Phase 3)** | Eksekusi perintah liar di server worker lewat URL/parameter. | Larangan mutlak `sh -c` / string shell. Wajib `exec.CommandContext(ctx, fixedBinaryPath, validatedArgs...)` di container worker non-root yang terisolasi. |
| **Kebocoran secret hasil probe** | Isi `.env`/credential target tersimpan mentah di database/log Kedavra. | Redaction pipeline sebelum menyimpan `evidence_redacted`, sebelum logging, dan sebelum mengirim input ke AI lokal. Hanya simpan status HTTP, panjang response, dan nama key env yang ter-redact (`KEY=[REDACTED]`). |
| **Prompt Injection via konten web (Phase 2.5)** | Halaman judol menyisipkan instruksi agar Ollama melapor "situs aman". | Pisahkan ketat system prompt vs data web (*untrusted* dalam delimiter eksplisit), wajib structured JSON output + validasi schema di Go, **tanpa tool-calling**, dan AI dilarang mengubah status `findings` secara otomatis. |
| **SSRF / Exposure via endpoint Ollama** | User mengarahkan server ke host internal melalui URL AI atau Ollama `11434` terekspos publik. | `OLLAMA_BASE_URL` hanya berasal dari konfigurasi server (`.env`), tidak pernah dari input bebas user. Bind Ollama hanya di localhost/jaringan privat internal. |
| **Resource Exhaustion / Zip-bomb / Overload GPU** | Worker hang/OOM atau Ollama macet karena payload besar. | Timeout request ketat (10s HTTP scan; 60–120s AI), `io.LimitReader` (default 2 MB), HTML stripping & batas karakter sebelum masuk prompt AI, concurrency Asynq terpisah (`1`–`2` untuk job AI), dan rate limit per target host. |
| **Stored XSS dari HTML target / output AI** | Nama judul halaman, potongan HTML judol, atau teks AI mengeksekusi JS di dashboard. | Backend mengembalikan teks sebagai JSON; frontend **dilarang** memakai `dangerouslySetInnerHTML` untuk data hasil scan maupun output AI. |
| **Upload lockfile berbahaya (`A03:2025`, Phase 3)** | Zip-bomb, file terlalu besar, atau eksekusi script dari manifest. | Hanya terima manifest allowlist (`package-lock.json`, `composer.lock`, `go.sum`, `requirements.txt`), batas ukuran ketat, strict parser tanpa eksekusi kode, simpan hanya hash & ringkasan paket (bukan source code). |
| **False Assurance / Klaim '100% Aman'** | User awam mengira web bebas bug karena scanner otomatis tidak menemukan isu. | Laporan wajib membedakan status *Automated Check* vs *Manual Verified* vs *Not Yet Checked* (mengacu `docs/OWASP_MAPPING.md`). |
| **Upload `.env` mentah / Private key di White-Box** | Kedavra menjadi *single point of compromise* untuk semua aplikasi kantor. | Redaction **wajib di sisi browser** (client-side) sebelum upload + double-redaction di server. Tolak keras ekstensi `.pem`, `.key`, `.pfx`, `.p12`, `.sql`, `id_rsa`. |
| **Zip-Slip / Symlink / Zip-Bomb (`source_zip`)** | Path traversal menulis file liar di worker atau menghabiskan disk/RAM. | Tolak entri `..`/absolute path & symlink; batas ukuran terkompresi (50 MB), hasil ekstrak (200 MB), rasio kompresi, dan jumlah file (10.000); skip `vendor/`, `node_modules/`, `.git/`. |
| **SSRF / Hook RCE via Git Repo (`source_git`)** | Worker memanggil host internal atau mengeksekusi hook berbahaya saat clone. | Hanya skema `https://`; SSRF guard aktif (host internal hanya boleh jika masuk `ALLOWED_GIT_HOSTS`); token read-only AES-256-GCM; wajib `git clone --depth 1 --single-branch --no-tags --config core.hooksPath=/dev/null` via `exec.CommandContext` tanpa shell string; hapus workspace segera setelah scan. |
| **Kebocoran PII / Token dari Log (`access_log`/`app_log`)** | Bearer token, session cookie, atau NIM/email tersimpan di Kedavra. | Redaction client-side & server-side sebelum parsing; simpan hanya agregasi/indikator anomali; file log mentah otomatis di-purge setelah analisis (`purged_at`). |
| **Penyalahgunaan Kredensial Grey-Box** | Token/cookie akun test bocor atau scan merusak akun prod. | Wajib akun test non-admin; enkripsi AES-256-GCM (`secret_encrypted`), `expires_at` wajib, tidak pernah dikirim balik plaintext atau ditulis ke log. |
| **Kebocoran kredensial notifikasi** | Token bot Telegram / webhook bocor lewat API atau DB dump. | Enkripsi AES-256-GCM sebelum simpan (`config_encrypted`) dan mask di response API. |

## 2. Daftar CIDR Terblokir (Default)

Selalu tolak koneksi scanner ke:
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
| `standard` | Staging / approved | Fondasi `KEDAVR-17` siap namun **nonaktif di runtime** (`NUCLEI_ENABLED=false`) sampai isolasi jaringan egress fail-closed ditegakkan. |
| `active` | Hanya `staging`/`lab`/approval tertulis | Fondasi `KEDAVR-17` siap namun **nonaktif di runtime** (`NUCLEI_ENABLED=false`) sampai isolasi jaringan egress fail-closed ditegakkan. |

## 4. Prinsip Penggunaan AI Lokal (Ollama)

- **Opt-in & Fail-open untuk UX**: default `AI_ENABLED=false`; jika Ollama offline/timeout, job AI ditandai `skipped`/`failed` di `ai_analyses`, **tidak pernah** menggagalkan `scan_runs` utama.
- **Deterministic-first**: skor kesehatan & status temuan murni berasal dari rule dan check deterministik.
- **Zero auto-mutation**: AI tidak memiliki hak mengubah `findings.status`, memicu scan, atau mengeksekusi perintah sistem.
