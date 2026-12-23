-- Plug-ins added, removed and turned off while Sieve runs (requirement N5; docs/interfaces.md,
-- Adding and removing a plug-in).

-- The adapter that made a run's findings, which also masks their lines wherever the code is
-- shown. It outlives the plug-in, so the findings of a removed one can still be read. Until now
-- every plug-in was named like its adapter.
ALTER TABLE analyzer_runs ADD COLUMN adapter text;
UPDATE analyzer_runs SET adapter = plugin;
ALTER TABLE analyzer_runs ALTER COLUMN adapter SET NOT NULL;

ALTER TABLE jobs DROP CONSTRAINT jobs_kind_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_kind_check CHECK (
    kind IN (
        'scan', 'triage', 'report_draft', 'poc_guide', 'poc_check', 'plugin_add', 'plugin_remove'
    )
);

-- One row per plug-in added from a repository or a zip file, kept after the plug-in is removed.
-- Until it is added, its job says how far it is, or why it was refused.
CREATE TABLE plugin_uploads (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id uuid NOT NULL REFERENCES jobs,
    -- The page of the plug-in's folder at a commit on GitHub or GitLab. NULL for a zip file.
    url text,
    -- The zip file, until its job ends.
    archive bytea,
    -- plugin.toml, once it has passed the checks.
    manifest jsonb CHECK (jsonb_typeof(manifest) = 'object'),
    name text GENERATED ALWAYS AS (manifest ->> 'name') STORED,
    image_id text,
    log text,
    created_at timestamptz NOT NULL DEFAULT now(),
    added_at timestamptz,
    removed_at timestamptz,
    CHECK (added_at IS NULL OR num_nulls(manifest, image_id) = 0),
    CHECK (removed_at IS NULL OR added_at IS NOT NULL)
);

-- One plug-in of a name at a time.
CREATE UNIQUE INDEX plugin_uploads_name ON plugin_uploads (name)
    WHERE added_at IS NOT NULL AND removed_at IS NULL;

-- The plug-ins turned off, uploaded or not. Scans leave them out.
CREATE TABLE plugins_off (
    name text PRIMARY KEY,
    turned_off_at timestamptz NOT NULL DEFAULT now()
);
