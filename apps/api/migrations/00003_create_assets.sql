-- +goose Up
CREATE TYPE asset_environment AS ENUM ('production', 'staging', 'development', 'lab');
CREATE TYPE criticality_level AS ENUM ('low', 'medium', 'high', 'critical');
CREATE TYPE verification_status AS ENUM ('unverified', 'pending', 'verified', 'failed');
CREATE TYPE app_stack AS ENUM ('laravel', 'go_fiber', 'react', 'wordpress', 'ojs', 'codeigniter3', 'express', 'other');
CREATE TYPE proxy_type AS ENUM ('none', 'nginx', 'apache2', 'haproxy', 'cloudflare', 'other');

CREATE TABLE assets (
    id UUID PRIMARY KEY,
    name VARCHAR(150) NOT NULL,
    base_url VARCHAR(512) NOT NULL,
    hostname VARCHAR(255) NOT NULL,
    environment asset_environment NOT NULL DEFAULT 'production',
    criticality criticality_level NOT NULL DEFAULT 'medium',
    verification_status verification_status NOT NULL DEFAULT 'unverified',
    verified_at TIMESTAMPTZ NULL,
    owner_id UUID NOT NULL,
    active_scan_approved_by UUID NULL,
    active_scan_approved_at TIMESTAMPTZ NULL,
    health_score INTEGER NULL,
    last_scan_at TIMESTAMPTZ NULL,
    tags JSONB NOT NULL DEFAULT '[]'::jsonb,
    notes TEXT NULL,
    app_stack app_stack NOT NULL DEFAULT 'other',
    proxy_type proxy_type NOT NULL DEFAULT 'none',
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    deleted_at TIMESTAMPTZ NULL,
    CONSTRAINT assets_owner_fk FOREIGN KEY (owner_id) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT assets_active_scan_approved_by_fk FOREIGN KEY (active_scan_approved_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT assets_name_not_blank CHECK (btrim(name) <> ''),
    CONSTRAINT assets_base_url_not_blank CHECK (btrim(base_url) <> ''),
    CONSTRAINT assets_hostname_normalized CHECK (btrim(hostname) <> '' AND hostname = lower(btrim(hostname))),
    CONSTRAINT assets_health_score_range CHECK (health_score IS NULL OR (health_score >= 0 AND health_score <= 100))
);

CREATE UNIQUE INDEX assets_hostname_env_unique_active
    ON assets (lower(hostname), environment)
    WHERE deleted_at IS NULL;
CREATE INDEX assets_owner_id_idx ON assets (owner_id);
CREATE INDEX assets_verification_status_idx ON assets (verification_status);

-- +goose Down
DROP TABLE IF EXISTS assets;
DROP TYPE IF EXISTS proxy_type;
DROP TYPE IF EXISTS app_stack;
DROP TYPE IF EXISTS verification_status;
DROP TYPE IF EXISTS criticality_level;
DROP TYPE IF EXISTS asset_environment;
