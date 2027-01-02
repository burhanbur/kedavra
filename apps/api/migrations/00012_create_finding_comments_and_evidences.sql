-- +goose Up
-- +goose StatementBegin
CREATE TABLE finding_comments (
    id UUID PRIMARY KEY,
    finding_id UUID NOT NULL,
    author_id UUID,
    body TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    deleted_at TIMESTAMPTZ,
    CONSTRAINT finding_comments_finding_fk FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE,
    CONSTRAINT finding_comments_author_fk FOREIGN KEY (author_id) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT finding_comments_body_not_blank CHECK (btrim(body) <> '')
);

CREATE INDEX finding_comments_finding_created_idx ON finding_comments (finding_id, created_at);

CREATE TABLE finding_evidences (
    id UUID PRIMARY KEY,
    finding_id UUID NOT NULL,
    storage_key VARCHAR(255) NOT NULL UNIQUE,
    original_name VARCHAR(255) NOT NULL,
    mime_type VARCHAR(120) NOT NULL,
    size_bytes BIGINT NOT NULL,
    uploaded_by UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT finding_evidences_finding_fk FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE,
    CONSTRAINT finding_evidences_uploaded_by_fk FOREIGN KEY (uploaded_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT finding_evidences_size_positive CHECK (size_bytes > 0)
);

CREATE INDEX finding_evidences_finding_created_idx ON finding_evidences (finding_id, created_at);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS finding_evidences;
DROP TABLE IF EXISTS finding_comments;
-- +goose StatementEnd
