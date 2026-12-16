-- Reports submitted to the mock platform server (requirement S4, docs/platform.md). Sieve
-- submits only to the mock server, never to a real program. A report is submitted at most once
-- to each program.

CREATE TABLE submissions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    report_id uuid NOT NULL REFERENCES reports,
    scope_id uuid NOT NULL REFERENCES program_scopes,
    -- The in-scope asset the report is on, by its ID on the platform.
    asset_remote_id text NOT NULL,
    platform_url text NOT NULL,
    -- The report's ID on the platform, from the answer to the submission.
    remote_id text NOT NULL,
    submitted_by text NOT NULL,
    submitted_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (report_id, scope_id)
);
