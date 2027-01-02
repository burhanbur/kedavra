-- +goose Up
CREATE TABLE asset_technologies (
    id UUID PRIMARY KEY,
    asset_id UUID NOT NULL,
    name VARCHAR(120) NOT NULL,
    version VARCHAR(80) NOT NULL DEFAULT '',
    category VARCHAR(80) NOT NULL,
    confidence VARCHAR(30) NOT NULL DEFAULT 'medium',
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT asset_technologies_asset_fk FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT asset_technologies_unique_uk UNIQUE (asset_id, name, version),
    CONSTRAINT asset_technologies_name_not_blank CHECK (btrim(name) <> ''),
    CONSTRAINT asset_technologies_category_not_blank CHECK (btrim(category) <> ''),
    CONSTRAINT asset_technologies_confidence_valid CHECK (confidence IN ('high', 'medium', 'low'))
);

CREATE INDEX asset_technologies_asset_idx ON asset_technologies (asset_id, last_seen_at);

-- +goose Down
DROP TABLE IF EXISTS asset_technologies;
