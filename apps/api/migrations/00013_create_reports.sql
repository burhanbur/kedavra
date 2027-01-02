-- +goose Up
-- +goose StatementBegin
CREATE TYPE report_format AS ENUM ('markdown', 'html', 'pdf');

CREATE TABLE reports (
    id UUID PRIMARY KEY,
    asset_id UUID NOT NULL,
    scan_run_id UUID,
    format report_format NOT NULL,
    title VARCHAR(255) NOT NULL,
    storage_key VARCHAR(255) NOT NULL UNIQUE,
    score_snapshot INTEGER,
    summary_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    generated_by UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT reports_asset_fk FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT reports_scan_run_fk FOREIGN KEY (scan_run_id) REFERENCES scan_runs (id) ON DELETE SET NULL,
    CONSTRAINT reports_generated_by_fk FOREIGN KEY (generated_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT reports_title_not_blank CHECK (btrim(title) <> ''),
    CONSTRAINT reports_score_range CHECK (score_snapshot IS NULL OR (score_snapshot >= 0 AND score_snapshot <= 100))
);

CREATE INDEX reports_asset_created_idx ON reports (asset_id, created_at);
CREATE INDEX reports_scan_run_idx ON reports (scan_run_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS reports;
DROP TYPE IF EXISTS report_format;
-- +goose StatementEnd
