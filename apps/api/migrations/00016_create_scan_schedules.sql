-- +goose Up
CREATE TABLE scan_schedules (
    id UUID PRIMARY KEY,
    asset_id UUID NOT NULL,
    cron_expr VARCHAR(100) NOT NULL,
    profile scan_profile NOT NULL DEFAULT 'passive',
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    next_run_at TIMESTAMPTZ NULL,
    last_run_at TIMESTAMPTZ NULL,
    created_by UUID NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT scan_schedules_asset_fk FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT scan_schedules_created_by_fk FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT scan_schedules_cron_not_blank CHECK (btrim(cron_expr) <> ''),
    CONSTRAINT scan_schedules_profile_allowed CHECK (profile IN ('passive', 'safe', 'standard'))
);

CREATE INDEX scan_schedules_asset_idx ON scan_schedules (asset_id);
CREATE INDEX scan_schedules_due_idx ON scan_schedules (is_enabled, next_run_at);

ALTER TABLE scan_runs
    ADD CONSTRAINT scan_runs_schedule_fk FOREIGN KEY (schedule_id) REFERENCES scan_schedules (id) ON DELETE SET NULL;

-- +goose Down
ALTER TABLE scan_runs DROP CONSTRAINT IF EXISTS scan_runs_schedule_fk;
DROP INDEX IF EXISTS scan_schedules_due_idx;
DROP INDEX IF EXISTS scan_schedules_asset_idx;
DROP TABLE IF EXISTS scan_schedules;
