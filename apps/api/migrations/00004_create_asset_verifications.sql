-- +goose Up
CREATE TYPE verification_method AS ENUM ('dns_txt', 'http_well_known', 'meta_tag');
CREATE TYPE verification_record_status AS ENUM ('pending', 'verified', 'failed', 'expired');

CREATE TABLE asset_verifications (
    id UUID PRIMARY KEY,
    asset_id UUID NOT NULL,
    method verification_method NOT NULL,
    token_hash VARCHAR(64) NOT NULL,
    status verification_record_status NOT NULL DEFAULT 'pending',
    last_error TEXT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    verified_at TIMESTAMPTZ NULL,
    created_by UUID NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT asset_verifications_asset_fk FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT asset_verifications_created_by_fk FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT asset_verifications_token_hash_hex CHECK (char_length(token_hash) = 64 AND token_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX asset_verifications_asset_created_idx ON asset_verifications (asset_id, created_at);
CREATE INDEX asset_verifications_status_expires_idx ON asset_verifications (status, expires_at);

-- +goose Down
DROP TABLE IF EXISTS asset_verifications;
DROP TYPE IF EXISTS verification_record_status;
DROP TYPE IF EXISTS verification_method;
