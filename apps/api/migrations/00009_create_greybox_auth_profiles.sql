-- +goose Up
CREATE TYPE greybox_auth_type AS ENUM (
    'bearer_token',
    'cookie',
    'custom_header'
);

CREATE TABLE greybox_auth_profiles (
    id UUID PRIMARY KEY,
    asset_id UUID NOT NULL,
    name VARCHAR(120) NOT NULL,
    auth_type greybox_auth_type NOT NULL,
    secret_encrypted TEXT NOT NULL,
    role_label VARCHAR(60) NOT NULL DEFAULT 'standard_user',
    is_active BOOLEAN NOT NULL DEFAULT true,
    expires_at TIMESTAMPTZ NOT NULL,
    created_by UUID NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT greybox_auth_profiles_asset_fk FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT greybox_auth_profiles_created_by_fk FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT greybox_auth_profiles_name_not_blank CHECK (btrim(name) <> ''),
    CONSTRAINT greybox_auth_profiles_secret_not_blank CHECK (btrim(secret_encrypted) <> ''),
    CONSTRAINT greybox_auth_profiles_role_not_blank CHECK (btrim(role_label) <> '')
);

CREATE INDEX greybox_auth_profiles_asset_active_idx ON greybox_auth_profiles (asset_id, is_active);

-- +goose Down
DROP TABLE IF EXISTS greybox_auth_profiles;
DROP TYPE IF EXISTS greybox_auth_type;
