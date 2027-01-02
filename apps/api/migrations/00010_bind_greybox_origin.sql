-- +goose Up
ALTER TABLE greybox_auth_profiles
    ADD COLUMN bound_origin VARCHAR(512) NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE greybox_auth_profiles
    DROP COLUMN IF EXISTS bound_origin;
