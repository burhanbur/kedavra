-- +goose Up
CREATE TYPE ai_analysis_kind AS ENUM (
    'finding_explain',
    'judol_second_opinion',
    'executive_summary',
    'remediation_qa'
);

CREATE TYPE ai_analysis_status AS ENUM (
    'queued',
    'running',
    'completed',
    'failed',
    'skipped'
);

-- Note: report_id FK to reports will be added in Phase 4 when the reports table is created.
CREATE TABLE ai_analyses (
    id UUID PRIMARY KEY,
    kind ai_analysis_kind NOT NULL,
    status ai_analysis_status NOT NULL DEFAULT 'queued',
    finding_id UUID NULL,
    scan_run_id UUID NULL,
    report_id UUID NULL,
    provider VARCHAR(40) NOT NULL DEFAULT 'ollama',
    model_name VARCHAR(120) NOT NULL,
    prompt_version VARCHAR(40) NOT NULL,
    verdict VARCHAR(60) NULL,
    confidence NUMERIC(4,3) NULL,
    summary_plain TEXT NULL,
    remediation_suggestion TEXT NULL,
    structured_output JSONB NOT NULL DEFAULT '{}'::jsonb,
    input_tokens INTEGER NULL,
    output_tokens INTEGER NULL,
    duration_ms INTEGER NULL,
    error_message TEXT NULL,
    requested_by UUID NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TIMESTAMPTZ NULL,
    CONSTRAINT ai_analyses_finding_fk FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE,
    CONSTRAINT ai_analyses_scan_run_fk FOREIGN KEY (scan_run_id) REFERENCES scan_runs (id) ON DELETE CASCADE,
    CONSTRAINT ai_analyses_requested_by_fk FOREIGN KEY (requested_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT ai_analyses_has_target CHECK (finding_id IS NOT NULL OR scan_run_id IS NOT NULL OR report_id IS NOT NULL),
    CONSTRAINT ai_analyses_confidence_range CHECK (confidence IS NULL OR (confidence >= 0 AND confidence <= 1)),
    CONSTRAINT ai_analyses_model_not_blank CHECK (btrim(model_name) <> ''),
    CONSTRAINT ai_analyses_prompt_version_not_blank CHECK (btrim(prompt_version) <> '')
);

CREATE INDEX ai_analyses_finding_idx ON ai_analyses (finding_id, created_at);
CREATE INDEX ai_analyses_scan_kind_idx ON ai_analyses (scan_run_id, kind);

-- +goose Down
DROP TABLE IF EXISTS ai_analyses;
DROP TYPE IF EXISTS ai_analysis_status;
DROP TYPE IF EXISTS ai_analysis_kind;
