-- PoC guides of reports and the sandbox checks of their PoCs (T4.3, requirement S1; docs/poc.md).
-- Like report_texts, every draft and edit of a guide is a new version, and a person approves a
-- version before its PoC runs. poc_status gives each finding of a report the result of the
-- latest check of its report's latest guide, which the review screens show.
ALTER TABLE jobs DROP CONSTRAINT jobs_kind_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_kind_check
    CHECK (kind IN ('scan', 'triage', 'report_draft', 'poc_guide', 'poc_check'));

CREATE TABLE poc_guides (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    report_id uuid NOT NULL REFERENCES reports,
    version integer NOT NULL CHECK (version >= 1),
    source text NOT NULL CHECK (source IN ('llm_draft', 'reviewer_edit')),
    llm_call_id uuid REFERENCES llm_calls,
    author text,
    target text NOT NULL,
    steps text[] NOT NULL CHECK (cardinality(steps) >= 1),
    poc jsonb NOT NULL CHECK (jsonb_typeof(poc) = 'object'),
    approved_by text,
    approved_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (report_id, version),
    CHECK ((source = 'llm_draft') = (llm_call_id IS NOT NULL)),
    CHECK ((source = 'reviewer_edit') = (author IS NOT NULL)),
    CHECK (num_nulls(approved_by, approved_at) IN (0, 2))
);

CREATE TABLE poc_checks (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    guide_id uuid NOT NULL REFERENCES poc_guides,
    job_id uuid REFERENCES jobs,
    status text NOT NULL CHECK (status IN ('verified', 'not_verified', 'error')),
    reason text NOT NULL,
    target text NOT NULL,
    target_image text NOT NULL,
    target_image_id text,
    runner_image text NOT NULL,
    runner_image_id text,
    log text NOT NULL,
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL CHECK (finished_at >= started_at)
);

CREATE INDEX poc_checks_guide ON poc_checks (guide_id, finished_at);

CREATE VIEW poc_status AS
SELECT rf.finding_id, rf.report_id, g.id AS guide_id, g.version AS guide_version,
       c.id AS check_id, c.status, c.finished_at
FROM report_findings rf
JOIN LATERAL (
    SELECT id, version FROM poc_guides
    WHERE report_id = rf.report_id ORDER BY version DESC LIMIT 1
) g ON true
JOIN LATERAL (
    SELECT id, status, finished_at FROM poc_checks
    WHERE guide_id = g.id ORDER BY finished_at DESC, id LIMIT 1
) c ON true;
