# ERD & Desain Database — Kedavra

Semua tabel mengikuti konvensi starter kit (`apps/api/migrations/`):
- Primary key: `UUID` (RFC 9562 **UUIDv7**).
- Timestamp: `TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP`.
- Soft delete: `deleted_at TIMESTAMPTZ NULL` pada entitas utama.
- Migrasi: **Goose SQL** di `apps/api/migrations/`.

## Diagram Relasi (Phase 1–4)

```mermaid
erDiagram
    users ||--o{ user_roles : has
    roles ||--o{ user_roles : assigned
    roles ||--o{ role_permissions : grants
    permissions ||--o{ role_permissions : included

    users ||--o{ assets : owns
    users ||--o{ audit_logs : performs
    assets ||--o{ asset_verifications : verifies
    assets ||--o{ scan_runs : scanned_by
    assets ||--o{ findings : has
    assets ||--o{ page_baselines : baselines
    assets ||--o{ asset_technologies : runs
    assets ||--o{ scan_schedules : scheduled_with
    assets ||--o{ reports : reported_in

    scan_runs ||--o{ scan_checks : contains
    scan_runs ||--o{ finding_occurrences : detects
    findings ||--o{ finding_occurrences : tracks
    findings ||--o{ finding_comments : discusses
    findings ||--o{ finding_evidences : attaches

    users ||--o{ finding_comments : writes
    users ||--o{ finding_evidences : uploads
    users ||--o{ reports : generates
    scan_schedules ||--o{ scan_runs : triggers
    notification_channels ||--o{ notification_deliveries : sends
    scan_runs ||--o{ notification_deliveries : notifies

    users {
        uuid id PK
        varchar username UK
        varchar email UK
        text password_hash
        varchar name
        boolean is_active
        timestamptz created_at
        timestamptz updated_at
        timestamptz deleted_at
    }

    assets {
        uuid id PK
        varchar name
        varchar base_url
        varchar hostname
        varchar environment "production|staging|development|lab"
        varchar criticality "low|medium|high|critical"
        varchar verification_status "unverified|pending|verified|failed"
        timestamptz verified_at
        uuid owner_id FK
        uuid active_scan_approved_by FK
        timestamptz active_scan_approved_at
        integer health_score "0..100"
        timestamptz last_scan_at
        jsonb tags
        text notes
        timestamptz created_at
        timestamptz updated_at
        timestamptz deleted_at
    }

    asset_verifications {
        uuid id PK
        uuid asset_id FK
        varchar method "dns_txt|http_well_known|meta_tag"
        varchar token_hash
        varchar status "pending|verified|failed|expired"
        text last_error
        timestamptz expires_at
        timestamptz verified_at
        uuid created_by FK
        timestamptz created_at
    }

    audit_logs {
        uuid id PK
        uuid actor_id FK
        varchar action
        varchar resource_type
        uuid resource_id
        jsonb metadata
        varchar ip_address
        timestamptz created_at
    }

    scan_runs {
        uuid id PK
        uuid asset_id FK
        uuid schedule_id FK
        varchar profile "passive|safe|standard|active"
        varchar status "queued|running|completed|failed|cancelled"
        varchar target_url
        varchar resolved_ip
        integer health_score
        integer critical_count
        integer high_count
        integer medium_count
        integer low_count
        integer info_count
        text error_message
        timestamptz started_at
        timestamptz finished_at
        uuid created_by FK
        timestamptz created_at
    }

    scan_checks {
        uuid id PK
        uuid scan_run_id FK
        varchar check_key
        varchar status "passed|warning|failed|skipped|error"
        integer duration_ms
        text summary
        jsonb details
        timestamptz created_at
    }

    findings {
        uuid id PK
        uuid asset_id FK
        varchar fingerprint "hash unik asset+rule+lokasi"
        varchar rule_code
        varchar category "config|tls|headers|exposure|judol|cloaking|redirect|defacement|vuln"
        varchar severity "critical|high|medium|low|info"
        varchar status "open|in_progress|resolved|accepted_risk|false_positive"
        varchar title
        text summary_plain
        text impact_plain
        text remediation_steps
        varchar owasp_category
        varchar cwe_id
        varchar affected_url
        integer occurrence_count
        timestamptz first_seen_at
        timestamptz last_seen_at
        timestamptz resolved_at
        uuid assigned_to FK
        timestamptz created_at
        timestamptz updated_at
    }

    finding_occurrences {
        uuid id PK
        uuid finding_id FK
        uuid scan_run_id FK
        varchar check_key
        jsonb evidence_redacted
        timestamptz detected_at
    }

    page_baselines {
        uuid id PK
        uuid asset_id FK
        varchar page_path
        varchar content_hash
        varchar title
        jsonb external_domains
        jsonb script_sources
        integer outbound_link_count
        boolean is_approved
        uuid approved_by FK
        timestamptz approved_at
        timestamptz created_at
    }

    keyword_rules {
        uuid id PK
        varchar keyword
        varchar match_type "substring|word|regex"
        varchar category "judol|slot|togel|spam|phishing"
        integer weight "1..100"
        boolean is_active
        uuid created_by FK
        timestamptz created_at
        timestamptz updated_at
    }

    asset_technologies {
        uuid id PK
        uuid asset_id FK
        varchar name
        varchar version
        varchar category
        varchar confidence
        timestamptz first_seen_at
        timestamptz last_seen_at
    }

    finding_comments {
        uuid id PK
        uuid finding_id FK
        uuid author_id FK
        text body
        timestamptz created_at
        timestamptz updated_at
        timestamptz deleted_at
    }

    finding_evidences {
        uuid id PK
        uuid finding_id FK
        varchar storage_key
        varchar original_name
        varchar mime_type
        bigint size_bytes
        uuid uploaded_by FK
        timestamptz created_at
    }

    reports {
        uuid id PK
        uuid asset_id FK
        uuid scan_run_id FK
        varchar format "markdown|html|pdf"
        varchar title
        varchar storage_key
        integer score_snapshot
        jsonb summary_snapshot
        uuid generated_by FK
        timestamptz created_at
    }

    scan_schedules {
        uuid id PK
        uuid asset_id FK
        varchar cron_expr
        varchar profile "passive|safe|standard"
        boolean is_enabled
        timestamptz next_run_at
        timestamptz last_run_at
        uuid created_by FK
        timestamptz created_at
        timestamptz updated_at
    }

    notification_channels {
        uuid id PK
        varchar name
        varchar channel_type "telegram|email|webhook"
        text config_encrypted
        varchar min_severity "critical|high|medium"
        boolean is_active
        uuid created_by FK
        timestamptz created_at
        timestamptz updated_at
    }

    notification_deliveries {
        uuid id PK
        uuid channel_id FK
        uuid scan_run_id FK
        varchar status "pending|sent|failed"
        integer attempt_count
        text last_error
        timestamptz sent_at
        timestamptz created_at
    }
```

## Catatan Desain Penting

1. **Deduplikasi `findings`**: Unique constraint pada `(asset_id, fingerprint)`. Saat scan ulang masih menemukan isu yang sama, baris `findings` di-update (`last_seen_at`, `occurrence_count++`) dan satu baris baru ditambahkan ke `finding_occurrences`. Saat isu tidak lagi muncul pada scan lengkap, status otomatis berpindah ke `resolved`.
2. **Keamanan token verifikasi**: `asset_verifications.token_hash` menyimpan hash token (SHA-256), bukan token mentah jangka panjang — token mentah hanya ditampilkan saat dibuat atau diturunkan aman dari verifikasi aktif (atau disimpan terenkripsi bila perlu tampil ulang; **keputusan final di ADR Phase 1**).
3. **Katalog Permission Tambahan (RBAC)**:
   - `assets.read`, `assets.create`, `assets.update`, `assets.delete`, `assets.verify`, `assets.approve_active`
   - `scans.read`, `scans.create`, `scans.cancel`
   - `findings.read`, `findings.update`, `findings.comment`
   - `rules.read`, `rules.manage`
   - `baselines.read`, `baselines.manage`
   - `reports.read`, `reports.generate`
   - `schedules.read`, `schedules.manage`
   - `notifications.read`, `notifications.manage`
   - `audit_logs.read`
4. **Indeks Penting**:
   - `assets`: unique partial index `(lower(hostname), environment)` where `deleted_at IS NULL`.
   - `scan_runs`: `(asset_id, created_at DESC)`, `(status, created_at)`.
   - `findings`: unique `(asset_id, fingerprint)`, index `(asset_id, status, severity)`.
   - `audit_logs`: `(created_at DESC)`, `(resource_type, resource_id)`.
