-- +goose Up
CREATE TYPE notification_channel_type AS ENUM ('telegram', 'email', 'webhook');
CREATE TYPE notification_min_severity AS ENUM ('critical', 'high', 'medium');
CREATE TYPE delivery_status AS ENUM ('pending', 'sent', 'failed');

CREATE TABLE notification_channels (
    id UUID PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    channel_type notification_channel_type NOT NULL,
    config_encrypted TEXT NOT NULL,
    min_severity notification_min_severity NOT NULL DEFAULT 'high',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_by UUID NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT notification_channels_created_by_fk FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT notification_channels_name_not_blank CHECK (btrim(name) <> ''),
    CONSTRAINT notification_channels_config_not_blank CHECK (btrim(config_encrypted) <> '')
);

CREATE INDEX notification_channels_active_idx ON notification_channels (is_active, channel_type);

CREATE TABLE notification_deliveries (
    id UUID PRIMARY KEY,
    channel_id UUID NOT NULL,
    scan_run_id UUID NOT NULL,
    status delivery_status NOT NULL DEFAULT 'pending',
    attempt_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NULL,
    sent_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT notification_deliveries_channel_fk FOREIGN KEY (channel_id) REFERENCES notification_channels (id) ON DELETE CASCADE,
    CONSTRAINT notification_deliveries_scan_run_fk FOREIGN KEY (scan_run_id) REFERENCES scan_runs (id) ON DELETE CASCADE,
    CONSTRAINT notification_deliveries_attempts_non_negative CHECK (attempt_count >= 0)
);

CREATE INDEX notification_deliveries_status_idx ON notification_deliveries (status, created_at);
CREATE INDEX notification_deliveries_channel_run_idx ON notification_deliveries (channel_id, scan_run_id);

-- +goose Down
DROP INDEX IF EXISTS notification_deliveries_channel_run_idx;
DROP INDEX IF EXISTS notification_deliveries_status_idx;
DROP TABLE IF EXISTS notification_deliveries;
DROP INDEX IF EXISTS notification_channels_active_idx;
DROP TABLE IF EXISTS notification_channels;
DROP TYPE IF EXISTS delivery_status;
DROP TYPE IF EXISTS notification_min_severity;
DROP TYPE IF EXISTS notification_channel_type;
