-- The scope of a bug bounty program, imported through the HackerOne Hacker API (requirement S3,
-- docs/platform.md). One row per program, and one row per asset of its structured scope, in
-- scope or not, as the API listed it at the last import. A new import of the same program
-- replaces its assets. The researcher's API token is never stored.

CREATE TABLE program_scopes (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    platform text NOT NULL CHECK (platform IN ('hackerone')),
    handle text NOT NULL CHECK (handle ~ '^[a-z0-9_-]{1,100}$'),
    imported_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (platform, handle)
);

CREATE TABLE program_assets (
    scope_id uuid NOT NULL REFERENCES program_scopes ON DELETE CASCADE,
    -- The structured scope's ID on the platform, which a submission names.
    remote_id text NOT NULL,
    asset_type text NOT NULL,
    identifier text NOT NULL,
    eligible_for_submission boolean NOT NULL,
    eligible_for_bounty boolean NOT NULL,
    max_severity text,
    instruction text,
    PRIMARY KEY (scope_id, remote_id)
);
