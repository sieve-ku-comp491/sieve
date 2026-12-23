-- A connection with the role of an account that doesn't say which account it works for finds
-- nothing. current_account() gives it the one of a Sieve without a login, which is meant only for
-- the rows that a command writes as the owner of the tables.
DO $$
DECLARE
    name text;
BEGIN
    FOR name IN
        SELECT tablename FROM pg_policies
        WHERE schemaname = current_schema() AND policyname = 'own_rows'
    LOOP
        EXECUTE format(
            'ALTER POLICY own_rows ON %I USING (account_id = '
            '(SELECT nullif(current_setting(''sieve.account'', true), '''')::uuid))',
            name
        );
    END LOOP;
END
$$;
ALTER POLICY own_row ON accounts
    USING (id = (SELECT nullif(current_setting('sieve.account', true), '')::uuid));
