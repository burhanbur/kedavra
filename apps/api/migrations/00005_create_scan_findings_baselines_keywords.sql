-- +goose Up
CREATE TYPE assessment_mode AS ENUM ('black_box', 'grey_box', 'white_box');
CREATE TYPE scan_profile AS ENUM ('passive', 'safe', 'standard', 'active');
CREATE TYPE scan_run_status AS ENUM ('queued', 'running', 'completed', 'failed', 'cancelled');
CREATE TYPE scan_check_status AS ENUM ('passed', 'warning', 'failed', 'skipped', 'error');
CREATE TYPE finding_category AS ENUM (
    'access_control',
    'config',
    'supply_chain',
    'tls',
    'headers',
    'exposure',
    'auth',
    'integrity',
    'error_handling',
    'secret_leak',
    'log_anomaly',
    'judol',
    'cloaking',
    'redirect',
    'defacement',
    'vuln'
);
CREATE TYPE severity_level AS ENUM ('critical', 'high', 'medium', 'low', 'info');
CREATE TYPE finding_status AS ENUM ('open', 'in_progress', 'resolved', 'accepted_risk', 'false_positive');
CREATE TYPE finding_source AS ENUM ('automated', 'manual');
CREATE TYPE keyword_match_type AS ENUM ('substring', 'word', 'regex');
CREATE TYPE keyword_category AS ENUM ('judol', 'slot', 'togel', 'spam', 'phishing');

-- Note: schedule_id FK to scan_schedules will be added in Phase 4 (KEDAVR-24) when scan_schedules is created.
CREATE TABLE scan_runs (
    id UUID PRIMARY KEY,
    asset_id UUID NOT NULL,
    schedule_id UUID NULL,
    mode assessment_mode NOT NULL DEFAULT 'black_box',
    profile scan_profile NOT NULL DEFAULT 'safe',
    status scan_run_status NOT NULL DEFAULT 'queued',
    target_url VARCHAR(512) NOT NULL,
    resolved_ip VARCHAR(45) NULL,
    health_score INTEGER NULL,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    info_count INTEGER NOT NULL DEFAULT 0,
    error_message TEXT NULL,
    started_at TIMESTAMPTZ NULL,
    finished_at TIMESTAMPTZ NULL,
    created_by UUID NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT scan_runs_asset_fk FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT scan_runs_created_by_fk FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT scan_runs_target_url_not_blank CHECK (btrim(target_url) <> ''),
    CONSTRAINT scan_runs_health_score_range CHECK (health_score IS NULL OR (health_score >= 0 AND health_score <= 100)),
    CONSTRAINT scan_runs_counts_non_negative CHECK (
        critical_count >= 0 AND high_count >= 0 AND medium_count >= 0 AND low_count >= 0 AND info_count >= 0
    )
);

CREATE INDEX scan_runs_asset_created_idx ON scan_runs (asset_id, created_at);
CREATE INDEX scan_runs_status_created_idx ON scan_runs (status, created_at);
CREATE INDEX scan_runs_schedule_id_idx ON scan_runs (schedule_id);

CREATE TABLE scan_checks (
    id UUID PRIMARY KEY,
    scan_run_id UUID NOT NULL,
    check_key VARCHAR(80) NOT NULL,
    status scan_check_status NOT NULL,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    summary TEXT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT scan_checks_run_fk FOREIGN KEY (scan_run_id) REFERENCES scan_runs (id) ON DELETE CASCADE,
    CONSTRAINT scan_checks_run_key_uk UNIQUE (scan_run_id, check_key),
    CONSTRAINT scan_checks_key_not_blank CHECK (btrim(check_key) <> ''),
    CONSTRAINT scan_checks_duration_non_negative CHECK (duration_ms >= 0)
);

CREATE TABLE findings (
    id UUID PRIMARY KEY,
    asset_id UUID NOT NULL,
    fingerprint VARCHAR(64) NOT NULL,
    rule_code VARCHAR(100) NOT NULL,
    category finding_category NOT NULL,
    severity severity_level NOT NULL,
    status finding_status NOT NULL DEFAULT 'open',
    source finding_source NOT NULL DEFAULT 'automated',
    detection_mode assessment_mode NOT NULL DEFAULT 'black_box',
    title VARCHAR(255) NOT NULL,
    summary_plain TEXT NOT NULL,
    impact_plain TEXT NOT NULL,
    remediation_steps TEXT NOT NULL,
    owasp_category VARCHAR(80) NULL,
    cwe_id VARCHAR(30) NULL,
    affected_url VARCHAR(512) NULL,
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMPTZ NULL,
    assigned_to UUID NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT findings_asset_fk FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT findings_assigned_to_fk FOREIGN KEY (assigned_to) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT findings_asset_fingerprint_uk UNIQUE (asset_id, fingerprint),
    CONSTRAINT findings_fingerprint_hex CHECK (char_length(fingerprint) = 64 AND fingerprint ~ '^[0-9a-f]{64}$'),
    CONSTRAINT findings_rule_code_not_blank CHECK (btrim(rule_code) <> ''),
    CONSTRAINT findings_title_not_blank CHECK (btrim(title) <> ''),
    CONSTRAINT findings_occurrence_count_positive CHECK (occurrence_count >= 1)
);

CREATE INDEX findings_asset_status_severity_idx ON findings (asset_id, status, severity);
CREATE INDEX findings_category_severity_idx ON findings (category, severity);

CREATE TABLE finding_occurrences (
    id UUID PRIMARY KEY,
    finding_id UUID NOT NULL,
    scan_run_id UUID NOT NULL,
    check_key VARCHAR(80) NOT NULL,
    evidence_redacted JSONB NOT NULL DEFAULT '{}'::jsonb,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT finding_occurrences_finding_fk FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE,
    CONSTRAINT finding_occurrences_scan_run_fk FOREIGN KEY (scan_run_id) REFERENCES scan_runs (id) ON DELETE CASCADE,
    CONSTRAINT finding_occurrences_finding_run_uk UNIQUE (finding_id, scan_run_id),
    CONSTRAINT finding_occurrences_check_key_not_blank CHECK (btrim(check_key) <> '')
);

CREATE INDEX finding_occurrences_scan_run_idx ON finding_occurrences (scan_run_id);

CREATE TABLE page_baselines (
    id UUID PRIMARY KEY,
    asset_id UUID NOT NULL,
    page_path VARCHAR(512) NOT NULL DEFAULT '/',
    content_hash VARCHAR(64) NOT NULL,
    title VARCHAR(255) NULL,
    external_domains JSONB NOT NULL DEFAULT '[]'::jsonb,
    script_sources JSONB NOT NULL DEFAULT '[]'::jsonb,
    outbound_link_count INTEGER NOT NULL DEFAULT 0,
    is_approved BOOLEAN NOT NULL DEFAULT false,
    approved_by UUID NULL,
    approved_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT page_baselines_asset_fk FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT page_baselines_approved_by_fk FOREIGN KEY (approved_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT page_baselines_content_hash_hex CHECK (char_length(content_hash) = 64 AND content_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT page_baselines_outbound_non_negative CHECK (outbound_link_count >= 0)
);

CREATE UNIQUE INDEX page_baselines_approved_unique
    ON page_baselines (asset_id, page_path)
    WHERE is_approved = TRUE;
CREATE INDEX page_baselines_asset_path_created_idx ON page_baselines (asset_id, page_path, created_at);
CREATE INDEX page_baselines_approved_lookup_idx ON page_baselines (asset_id, page_path, is_approved);

CREATE TABLE keyword_rules (
    id UUID PRIMARY KEY,
    keyword VARCHAR(150) NOT NULL,
    match_type keyword_match_type NOT NULL DEFAULT 'word',
    category keyword_category NOT NULL DEFAULT 'judol',
    weight INTEGER NOT NULL DEFAULT 10,
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_by UUID NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT keyword_rules_created_by_fk FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT keyword_rules_unique_def UNIQUE (keyword, match_type, category),
    CONSTRAINT keyword_rules_keyword_normalized CHECK (btrim(keyword) <> '' AND keyword = lower(btrim(keyword))),
    CONSTRAINT keyword_rules_weight_range CHECK (weight >= 1 AND weight <= 100)
);

CREATE INDEX keyword_rules_active_cat_idx ON keyword_rules (is_active, category);

-- +goose Down
DROP TABLE IF EXISTS keyword_rules;
DROP TABLE IF EXISTS page_baselines;
DROP TABLE IF EXISTS finding_occurrences;
DROP TABLE IF EXISTS findings;
DROP TABLE IF EXISTS scan_checks;
DROP TABLE IF EXISTS scan_runs;
DROP TYPE IF EXISTS keyword_category;
DROP TYPE IF EXISTS keyword_match_type;
DROP TYPE IF EXISTS finding_source;
DROP TYPE IF EXISTS finding_status;
DROP TYPE IF EXISTS severity_level;
DROP TYPE IF EXISTS finding_category;
DROP TYPE IF EXISTS scan_check_status;
DROP TYPE IF EXISTS scan_run_status;
DROP TYPE IF EXISTS scan_profile;
DROP TYPE IF EXISTS assessment_mode;
