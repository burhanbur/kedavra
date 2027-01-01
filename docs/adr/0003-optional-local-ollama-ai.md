# ADR-0003: Integrasi Opsional AI Lokal via Ollama (Qwen4 35B)

- **Status:** Accepted (Phase 2.5 / Opsional)
- **Tanggal:** 2027-01-01

## Konteks
Pemilik proyek memiliki Ollama lokal dengan model Qwen4 35B. Di sisi lain, website yang diaudit sering mengandung data internal yang tidak boleh dikirim ke layanan cloud AI pihak ketiga, dan halaman judol berpotensi mengandung prompt injection.

## Keputusan
1. Tambahkan dukungan AI lokal opsional (`internal/platform/ai`, default `AI_ENABLED=false`) yang hanya terhubung ke `OLLAMA_BASE_URL` dari konfigurasi server.
2. AI hanya berperan sebagai *assistive co-pilot* (penjelasan bahasa awam, second-opinion anti-judol untuk skor abu-abu, executive summary laporan) dan disimpan terpisah di tabel `ai_analyses`.
3. Deteksi utama dan status `findings` tetap 100% deterministik. Semua panggilan AI berjalan asinkron via Asynq worker (concurrency 1–2), memakai output JSON terstruktur, tanpa tool-calling, dan input telah di-strip & di-redact.

## Konsekuensi
Privasi terjaga penuh dan sistem tetap berjalan normal meski Ollama offline atau sibuk.
