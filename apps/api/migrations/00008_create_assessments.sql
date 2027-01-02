-- +goose Up
CREATE TYPE assessment_status AS ENUM (
    'draft',
    'in_progress',
    'completed'
);

CREATE TYPE owasp_check_status AS ENUM (
    'not_started',
    'pass',
    'fail',
    'not_applicable'
);

CREATE TABLE checklist_templates (
    id UUID PRIMARY KEY,
    mode assessment_mode NOT NULL DEFAULT 'black_box',
    framework VARCHAR(40) NOT NULL DEFAULT 'owasp-2025',
    item_code VARCHAR(30) NOT NULL,
    owasp_category VARCHAR(30) NOT NULL,
    title VARCHAR(255) NOT NULL,
    question_plain TEXT NOT NULL,
    how_to_verify TEXT NOT NULL,
    remediation_hint TEXT NOT NULL,
    default_severity severity_level NOT NULL DEFAULT 'medium',
    sort_order INTEGER NOT NULL DEFAULT 0,
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT checklist_templates_fw_code_uk UNIQUE (framework, item_code),
    CONSTRAINT checklist_templates_code_not_blank CHECK (btrim(item_code) <> ''),
    CONSTRAINT checklist_templates_title_not_blank CHECK (btrim(title) <> ''),
    CONSTRAINT checklist_templates_owasp_not_blank CHECK (btrim(owasp_category) <> '')
);

CREATE INDEX checklist_templates_fw_order_idx ON checklist_templates (framework, is_active, sort_order);

CREATE TABLE assessments (
    id UUID PRIMARY KEY,
    asset_id UUID NOT NULL,
    scan_run_id UUID NULL,
    mode assessment_mode NOT NULL DEFAULT 'black_box',
    framework VARCHAR(40) NOT NULL DEFAULT 'owasp-2025',
    status assessment_status NOT NULL DEFAULT 'draft',
    summary_notes TEXT NULL,
    created_by UUID NULL,
    completed_by UUID NULL,
    completed_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT assessments_asset_fk FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT assessments_scan_run_fk FOREIGN KEY (scan_run_id) REFERENCES scan_runs (id) ON DELETE SET NULL,
    CONSTRAINT assessments_created_by_fk FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT assessments_completed_by_fk FOREIGN KEY (completed_by) REFERENCES users (id) ON DELETE SET NULL
);

CREATE INDEX assessments_asset_created_idx ON assessments (asset_id, created_at);
CREATE INDEX assessments_status_idx ON assessments (status);

CREATE TABLE assessment_items (
    id UUID PRIMARY KEY,
    assessment_id UUID NOT NULL,
    template_id UUID NOT NULL,
    status owasp_check_status NOT NULL DEFAULT 'not_started',
    notes TEXT NULL,
    evidence_url VARCHAR(512) NULL,
    linked_finding_id UUID NULL,
    checked_by UUID NULL,
    checked_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT assessment_items_assessment_fk FOREIGN KEY (assessment_id) REFERENCES assessments (id) ON DELETE CASCADE,
    CONSTRAINT assessment_items_template_fk FOREIGN KEY (template_id) REFERENCES checklist_templates (id) ON DELETE RESTRICT,
    CONSTRAINT assessment_items_finding_fk FOREIGN KEY (linked_finding_id) REFERENCES findings (id) ON DELETE SET NULL,
    CONSTRAINT assessment_items_checked_by_fk FOREIGN KEY (checked_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT assessment_items_unique_uk UNIQUE (assessment_id, template_id)
);

CREATE INDEX assessment_items_status_idx ON assessment_items (status);

-- +goose Down
DROP TABLE IF EXISTS assessment_items;
DROP TABLE IF EXISTS assessments;
DROP TABLE IF EXISTS checklist_templates;
DROP TYPE IF EXISTS owasp_check_status;
DROP TYPE IF EXISTS assessment_status;
