# ADR-0005: Cakupan Penuh OWASP Top 10:2025 (Hybrid Automated + Guided Checklist)

- **Status:** Accepted
- **Tanggal:** 2027-01-01

## Konteks
Kedavra sebelumnya hanya memetakan sebagian cek keamanan otomatis dan belum secara eksplisit mengacu pada standar terbaru **OWASP Top 10:2025**. Selain itu, beberapa kategori (`A01` IDOR/akses kontrol, `A06` Insecure Design, `A07` MFA/lockout, `A09` logging/alerting target) tidak dapat diverifikasi secara andal hanya melalui black-box scanner otomatis.

## Keputusan
1. Gunakan **OWASP Top 10:2025** sebagai kerangka acuan utama di `docs/OWASP_MAPPING.md`.
2. Lengkapi cek otomatis ringan di Phase 2 (`mixed_content`, `tls` versi/cipher, `sri_integrity`, `verbose_errors`) serta di Phase 3 (`nuclei_curated` & `dependency_audit` lockfile berbasis OSV).
3. Tambahkan modul **Guided OWASP Top 10:2025 Checklist** (`checklist_templates`, `assessments`, `assessment_items`) pada Phase 2.5 agar 10/10 kategori tercakup jujur. Item gagal dapat dipromosikan menjadi `findings` dengan `source = 'manual'`.
4. Tambahkan kolom `source` (`automated` | `manual`) pada `findings` dan kategori OWASP 2025 pada enum `finding_category`.

## Konsekuensi
Laporan keamanan transparan membedakan temuan otomatis vs verifikasi manual, dan cakupan Kedavra mencakup OWASP Top 10:2025 sekaligus ancaman nyata anti-judol/defacement.
