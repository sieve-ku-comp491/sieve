-- Accounts: the people who share one Sieve. Each has scans, findings, reviews, reports, plug-ins,
-- repositories and API keys of their own (docs/database.md, Accounts).

CREATE TABLE accounts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    -- The person's ID at the login, which never changes, unlike the email address. NULL only for
    -- the account below.
    subject text UNIQUE,
    email text,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- The account of a Sieve without a login, and of everything stored before there were accounts.
INSERT INTO accounts (id) VALUES ('00000000-0000-0000-0000-000000000000');

-- The account that a connection works for. app.store.accounts sets it when it connects. Without
-- one, as from the command line, it is the account of a Sieve without a login.
CREATE FUNCTION current_account() RETURNS uuid LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT coalesce(
        nullif(current_setting('sieve.account', true), ''),
        '00000000-0000-0000-0000-000000000000'
    )::uuid
$$;

-- The repositories an account added by their link on GitHub. It may scan them as well as those of
-- the scope file (requirement F2).
CREATE TABLE repositories (
    url text NOT NULL,
    added_at timestamptz NOT NULL DEFAULT now()
);

-- An account's own API keys, by the provider's name in models.json. Each is sealed for the worker
-- (app.llm.keys), so neither the API nor a copy of the database can read one.
CREATE TABLE api_keys (
    provider text NOT NULL,
    sealed bytea NOT NULL,
    -- The last characters of the key, so that its owner can tell which one it is.
    ending text NOT NULL,
    saved_at timestamptz NOT NULL DEFAULT now()
);

-- What the API seals the keys with. The worker writes it when it starts.
CREATE TABLE worker_key (
    public_key bytea NOT NULL
);
CREATE UNIQUE INDEX worker_key_one ON worker_key ((true));

-- PostgreSQL applies the policies below to everyone but superusers and the owner of a table, and
-- the user of DATABASE_URL is one. So a connection for one account takes this role. Roles belong
-- to the whole server, so another database can have made it already.
DO $$
BEGIN
    CREATE ROLE sieve_account NOLOGIN;
EXCEPTION WHEN duplicate_object OR unique_violation THEN
    NULL;
END
$$;

DO $$
DECLARE
    name text;
BEGIN
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO sieve_account', current_schema());
    GRANT SELECT ON accounts, worker_key, finding_states, poc_status TO sieve_account;

    -- Every other table belongs to accounts, row by row. The column fills itself in, and the
    -- policy hides the rows of the others and refuses to write any.
    FOREACH name IN ARRAY ARRAY[
        'scans', 'analyzer_runs', 'jobs', 'duplicate_groups', 'findings', 'locations',
        'llm_calls', 'triage_runs', 'duplicate_group_llm_calls', 'verdicts',
        'verdict_llm_calls', 'finding_edits', 'reviews', 'reports', 'report_texts',
        'report_findings', 'report_exports', 'poc_guides', 'poc_checks', 'program_scopes',
        'program_assets', 'submissions', 'plugin_uploads', 'plugins_off', 'repositories',
        'api_keys'
    ] LOOP
        EXECUTE format(
            'ALTER TABLE %I ADD COLUMN account_id uuid NOT NULL DEFAULT current_account()'
            ' REFERENCES accounts',
            name
        );
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', name);
        -- As a subquery, the account is looked up once per query and not once per row.
        EXECUTE format(
            'CREATE POLICY own_rows ON %I USING (account_id = (SELECT current_account()))',
            name
        );
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO sieve_account', name);
    END LOOP;
END
$$;

ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;
CREATE POLICY own_row ON accounts USING (id = (SELECT current_account()));

-- A view reads its tables with the rights of its owner, whom no policy holds back, unless it says
-- otherwise.
ALTER VIEW finding_states SET (security_invoker = true);
ALTER VIEW poc_status SET (security_invoker = true);

-- What there can be only one of is now one per account.
ALTER TABLE repositories ADD PRIMARY KEY (account_id, url);
ALTER TABLE api_keys ADD PRIMARY KEY (account_id, provider);
ALTER TABLE plugins_off DROP CONSTRAINT plugins_off_pkey;
ALTER TABLE plugins_off ADD PRIMARY KEY (account_id, name);
ALTER TABLE program_scopes DROP CONSTRAINT program_scopes_platform_handle_key;
ALTER TABLE program_scopes ADD UNIQUE (account_id, platform, handle);
DROP INDEX plugin_uploads_name;
CREATE UNIQUE INDEX plugin_uploads_name ON plugin_uploads (account_id, name)
    WHERE added_at IS NOT NULL AND removed_at IS NULL;

CREATE INDEX scans_account_created ON scans (account_id, created_at);
