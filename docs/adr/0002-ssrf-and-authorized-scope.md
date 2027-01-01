# ADR-0002: Guardrail Anti-SSRF, Verifikasi Domain, & Dummy Lab

- **Status:** Accepted
- **Tanggal:** 2027-01-01

## Konteks
Scanner web yang menerima URL dari pengguna sangat rawan disalahgunakan untuk SSRF, DNS rebinding, atau memindai target tanpa izin.

## Keputusan
1. Semua request scanner wajib melewati paket `safefetch` dengan validasi IP aktual di `net.Dialer.Control`, CIDR blocklist IPv4/IPv6, dan re-validasi setiap hop redirect (maks 5).
2. Target wajib terverifikasi kepemilikannya sebelum scan; mode `active` memerlukan environment non-production atau approval tertulis.
3. Testing otomatis hanya diarahkan ke dummy target container lokal (`lab/`) dengan opt-in `ALLOW_LAB_TARGETS=true` dan `LAB_ALLOWED_HOSTS`.

## Konsekuensi
Keamanan operasional tinggi sejak hari pertama, dan automated testing aman dijalankan tanpa menyentuh website production.
