-- +goose Up
-- +goose StatementBegin
CREATE TYPE dependency_ecosystem AS ENUM ('npm', 'composer', 'go', 'pip');
CREATE TYPE dependency_scan_status AS ENUM ('queued', 'running', 'completed', 'failed');

CREATE TABLE dependency_scans (
    id UUID PRIMARY KEY,
    asset_id UUID NOT NULL,
    artifact_id UUID,
    ecosystem dependency_ecosystem NOT NULL,
    manifest_name VARCHAR(120) NOT NULL,
    manifest_hash VARCHAR(64) NOT NULL,
    status dependency_scan_status NOT NULL DEFAULT 'queued',
    total_packages INTEGER NOT NULL DEFAULT 0,
    vulnerable_count INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    uploaded_by UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TIMESTAMPTZ,
    CONSTRAINT dependency_scans_asset_fk FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT dependency_scans_uploaded_by_fk FOREIGN KEY (uploaded_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT dependency_scans_hash_hex CHECK (char_length(manifest_hash) = 64 AND manifest_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT dependency_scans_manifest_not_blank CHECK (btrim(manifest_name) <> ''),
    CONSTRAINT dependency_scans_counts_non_negative CHECK (total_packages >= 0 AND vulnerable_count >= 0)
);

CREATE INDEX dependency_scans_asset_created_idx ON dependency_scans (asset_id, created_at);
CREATE INDEX dependency_scans_status_idx ON dependency_scans (status);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS dependency_scans;
DROP TYPE IF EXISTS dependency_scan_status;
DROP TYPE IF EXISTS dependency_ecosystem;
-- +goose StatementEnd
