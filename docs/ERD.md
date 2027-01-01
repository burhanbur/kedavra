# ERD & Desain Database — Kedavra

**Sumber kebenaran (Single Source of Truth) untuk diagram ERD ada di [`docs/schema.dbml`](./schema.dbml)** — format **DBML** yang siap langsung di-paste/import ke **[dbdiagram.io](https://dbdiagram.io/d)**.

## Cara Membuka di `dbdiagram.io`

1. Buka [https://dbdiagram.io/d](https://dbdiagram.io/d).
2. Salin seluruh isi `docs/schema.dbml` dan tempel ke panel editor DBML (atau import file `.dbml`).
3. Semua tabel sudah dikelompokkan dengan `TableGroup` (`auth_rbac`, `phase_1_foundation`, `phase_2_scanner_antijudol`, `phase_2_5_optional_ai`, `phase_3_pentest_reporting`, `phase_4_monitoring_alerts`) dan `Enum` bertipe PostgreSQL.

## Konvensi Skema

Mengikuti konvensi starter kit (`apps/api/migrations/00001_create_users_and_rbac.sql`):
- Primary key: `UUID` (RFC 9562 **UUIDv7**).
- Timestamp: `TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP` (UTC).
- Soft delete: `deleted_at TIMESTAMPTZ NULL` pada entitas utama (`users`, `roles`, `assets`, `finding_comments`).
- Migrasi: **Goose SQL** di `apps/api/migrations/`.

## Ringkasan Tabel per Phase

| Group | Tabel | Keterangan |
|---|---|---|
| `auth_rbac` | `users`, `roles`, `permissions`, `user_roles`, `role_permissions` | Sudah ada di migrasi `00001_create_users_and_rbac.sql`. |
| `phase_1_foundation` | `assets`, `asset_verifications`, `audit_logs` | Registry website target, verifikasi kepemilikan domain, jejak audit. |
| `phase_2_scanner_antijudol` | `scan_runs`, `scan_checks`, `findings`, `finding_occurrences`, `page_baselines`, `keyword_rules` | Engine scan async, deduplikasi temuan, snapshot baseline, kamus judol berbobot. |
| `phase_2_5_ai_owasp_greybox` | `ai_analyses`, `checklist_templates`, `assessments`, `assessment_items`, `greybox_auth_profiles` | Analisis opsional AI lokal (Ollama), Guided OWASP Top 10:2025 Checklist, & profil auth sementara grey-box. |
| `phase_3_pentest_whitebox_reporting` | `asset_technologies`, `dependency_scans`, `asset_repositories`, `whitebox_artifacts`, `whitebox_scans`, `finding_comments`, `finding_evidences`, `reports` | Tech fingerprinting, audit lockfile `A03:2025`, white-box Git/ZIP/config/log, kolaborasi, laporan ekspor. |
| `phase_4_monitoring_alerts` | `scan_schedules`, `notification_channels`, `notification_deliveries` | Jadwal scan berkala & notifikasi terenkripsi. |

## Constraint Khusus di Migrasi PostgreSQL (Di Luar DBML Dasar)

DBML tidak menampilkan predikat `WHERE` pada partial index dan ekspresi `CHECK`. Implementasikan constraint berikut di file migrasi Goose:
- **`users`**: partial unique index `lower(username)` dan `lower(email)` `WHERE deleted_at IS NULL`; CHECK normalisasi `lower(btrim(...))`.
- **`roles`**: partial unique index `lower(name)` `WHERE deleted_at IS NULL`; CHECK format `code`.
- **`permissions`**: CHECK format `code` (`module.action`).
- **`assets`**: partial unique index `(lower(hostname), environment)` `WHERE deleted_at IS NULL`; CHECK `health_score IS NULL OR health_score BETWEEN 0 AND 100`.
- **`scan_runs`**: CHECK `health_score IS NULL OR health_score BETWEEN 0 AND 100`.
- **`page_baselines`**: partial unique index `(asset_id, page_path)` `WHERE is_approved = TRUE` (hanya 1 baseline aktif per path).
- **`keyword_rules`**: CHECK `weight BETWEEN 1 AND 100`.
- **`ai_analyses`**: CHECK minimal satu target (`finding_id`, `scan_run_id`, atau `report_id`) tidak NULL; CHECK `confidence IS NULL OR (confidence >= 0 AND confidence <= 1)`.
- **`finding_evidences`**: CHECK `size_bytes > 0`.
- **`whitebox_artifacts`**: CHECK `size_bytes >= 0`.
- **`scan_schedules`**: CHECK `profile IN ('passive', 'safe', 'standard')`.

## Catatan Desain Penting

1. **Deduplikasi `findings`**: Unique constraint `(asset_id, fingerprint)`. Saat scan ulang menemukan isu sama, `last_seen_at` dan `occurrence_count` di-update serta baris baru ditambahkan ke `finding_occurrences`. Saat isu hilang pada scan lengkap, status otomatis berpindah ke `resolved`.
2. **Token verifikasi**: `asset_verifications.token_hash` menyimpan hash SHA-256 token verifikasi; jangan menyimpan token mentah jangka panjang.
3. **Sumber temuan transparan**: kolom `findings.source` membedakan temuan `automated` (scanner) vs `manual` (promosi item `fail` dari `assessment_items` Guided OWASP Top 10:2025 Checklist).
4. **AI bersifat assistive**: `ai_analyses` terpisah dari `findings` sehingga keputusan utama & status `findings` tetap deterministik (AI hanya memberi saran/anotasi, tidak pernah mengubah status otomatis).
5. **Katalog Permission RBAC Kedavra**:
   - `assets.read`, `assets.create`, `assets.update`, `assets.delete`, `assets.verify`, `assets.approve_active`
   - `scans.read`, `scans.create`, `scans.cancel`
   - `findings.read`, `findings.update`, `findings.comment`
   - `rules.read`, `rules.manage`
   - `baselines.read`, `baselines.manage`
   - `ai.read`, `ai.analyze`
   - `assessments.read`, `assessments.manage`
   - `dependencies.scan`
   - `greybox.manage`
   - `whitebox.read`, `whitebox.manage`
   - `repositories.manage`
   - `reports.read`, `reports.generate`
   - `schedules.read`, `schedules.manage`
   - `notifications.read`, `notifications.manage`
   - `audit_logs.read`
