-- +goose Up
-- +goose StatementBegin
CREATE TYPE git_provider AS ENUM ('github', 'gitlab', 'gitea', 'generic');
CREATE TYPE whitebox_input_type AS ENUM (
    'env_redacted', 'server_config', 'proxy_config',
    'access_log', 'app_log', 'lockfile', 'source_zip', 'source_git'
);
CREATE TYPE whitebox_scan_status AS ENUM ('queued', 'running', 'completed', 'failed', 'purged');

CREATE TABLE asset_repositories (
    id UUID PRIMARY KEY,
    asset_id UUID NOT NULL,
    provider git_provider NOT NULL DEFAULT 'github',
    repo_url VARCHAR(512) NOT NULL,
    default_branch VARCHAR(120) NOT NULL DEFAULT 'main',
    token_encrypted TEXT,
    is_active BOOLEAN NOT NULL DEFAULT true,
    last_synced_at TIMESTAMPTZ,
    created_by UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT asset_repositories_asset_fk FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT asset_repositories_created_by_fk FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT asset_repositories_asset_url_uk UNIQUE (asset_id, repo_url),
    CONSTRAINT asset_repositories_url_https CHECK (repo_url LIKE 'https://%')
);

CREATE TABLE whitebox_artifacts (
    id UUID PRIMARY KEY,
    asset_id UUID NOT NULL,
    repository_id UUID,
    input_type whitebox_input_type NOT NULL,
    original_name VARCHAR(255) NOT NULL,
    content_hash VARCHAR(64) NOT NULL,
    size_bytes BIGINT NOT NULL,
    is_client_redacted BOOLEAN NOT NULL DEFAULT false,
    storage_key VARCHAR(255),
    expires_at TIMESTAMPTZ,
    purged_at TIMESTAMPTZ,
    uploaded_by UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT whitebox_artifacts_asset_fk FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT whitebox_artifacts_repo_fk FOREIGN KEY (repository_id) REFERENCES asset_repositories (id) ON DELETE SET NULL,
    CONSTRAINT whitebox_artifacts_uploaded_by_fk FOREIGN KEY (uploaded_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT whitebox_artifacts_hash_hex CHECK (char_length(content_hash) = 64 AND content_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT whitebox_artifacts_size_non_negative CHECK (size_bytes >= 0)
);

CREATE INDEX whitebox_artifacts_asset_type_idx ON whitebox_artifacts (asset_id, input_type, created_at);
CREATE INDEX whitebox_artifacts_purge_idx ON whitebox_artifacts (purged_at, expires_at);

CREATE TABLE whitebox_scans (
    id UUID PRIMARY KEY,
    asset_id UUID NOT NULL,
    artifact_id UUID,
    repository_id UUID,
    commit_sha VARCHAR(64),
    input_type whitebox_input_type NOT NULL,
    status whitebox_scan_status NOT NULL DEFAULT 'queued',
    findings_count INTEGER NOT NULL DEFAULT 0,
    summary_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    error_message TEXT,
    created_by UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TIMESTAMPTZ,
    CONSTRAINT whitebox_scans_asset_fk FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT whitebox_scans_artifact_fk FOREIGN KEY (artifact_id) REFERENCES whitebox_artifacts (id) ON DELETE SET NULL,
    CONSTRAINT whitebox_scans_repo_fk FOREIGN KEY (repository_id) REFERENCES asset_repositories (id) ON DELETE SET NULL,
    CONSTRAINT whitebox_scans_created_by_fk FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT whitebox_scans_findings_non_negative CHECK (findings_count >= 0)
);

CREATE INDEX whitebox_scans_asset_created_idx ON whitebox_scans (asset_id, created_at);
CREATE INDEX whitebox_scans_status_created_idx ON whitebox_scans (status, created_at);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS whitebox_scans;
DROP TABLE IF EXISTS whitebox_artifacts;
DROP TABLE IF EXISTS asset_repositories;
DROP TYPE IF EXISTS whitebox_scan_status;
DROP TYPE IF EXISTS whitebox_input_type;
DROP TYPE IF EXISTS git_provider;
-- +goose StatementEnd
