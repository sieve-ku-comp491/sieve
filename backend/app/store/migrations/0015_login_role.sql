-- The role that the API and the worker log in with when several people share a Sieve
-- (docs/database.md, Accounts). It owns nothing, so nothing that goes wrong in the API can change
-- the tables or their policies. A connection for one account takes the role sieve_account. This
-- role itself does only what goes across accounts, column by column below. It can't log in until
-- app.store.migrate gets a password for it. Roles belong to the whole server, so another database
-- can have made it already.
DO $$
BEGIN
    -- Without NOINHERIT it would have the rights of sieve_account all the time.
    CREATE ROLE sieve_app NOLOGIN NOINHERIT;
EXCEPTION WHEN duplicate_object OR unique_violation THEN
    NULL;
END
$$;
GRANT sieve_account TO sieve_app;

DO $$
BEGIN
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO sieve_app', current_schema());
END
$$;

-- Signs people in (app.store.accounts), and says what the API seals API keys with (app.llm.keys).
GRANT SELECT, INSERT (subject, email), UPDATE (email) ON accounts TO sieve_app;
GRANT SELECT, INSERT, UPDATE ON worker_key TO sieve_app;

-- Hands out the jobs of every account in turn, and ends what a stopped worker or a failed job left
-- unfinished (app.store.jobs).
GRANT SELECT, UPDATE (status, error, started_at, finished_at) ON jobs TO sieve_app;
GRANT SELECT (id, status), UPDATE (status, error, finished_at) ON scans TO sieve_app;
GRANT SELECT (scan_id, status), UPDATE (status, reason, finished_at) ON analyzer_runs
    TO sieve_app;
GRANT SELECT (id, status), UPDATE (status, error, finished_at, cost_usd) ON triage_runs
    TO sieve_app;
GRANT SELECT (triage_run_id, cost_usd) ON llm_calls TO sieve_app;
GRANT SELECT (id), UPDATE (archive) ON plugin_uploads TO sieve_app;

-- The policies of the accounts would hide all of these rows from it.
CREATE POLICY login ON accounts TO sieve_app USING (true);
CREATE POLICY login ON jobs TO sieve_app USING (true);
CREATE POLICY login ON scans TO sieve_app USING (true);
CREATE POLICY login ON analyzer_runs TO sieve_app USING (true);
CREATE POLICY login ON triage_runs TO sieve_app USING (true);
CREATE POLICY login ON llm_calls TO sieve_app USING (true);
CREATE POLICY login ON plugin_uploads TO sieve_app USING (true);
