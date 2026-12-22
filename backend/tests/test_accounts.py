"""Two people, one Sieve: each sees and changes only what is theirs (docs/database.md, Accounts)."""

import uuid
from types import SimpleNamespace

import psycopg
import pytest

from app.store.__main__ import main as store_command
from app.store.accounts import LOCAL, for_account, sign_in

REPO = "https://github.com/example/repo"
# Tables that belong to no account: the accounts, what the API seals keys with, and the list of
# the migrations. The role of an account may read the first two.
SHARED = {"accounts", "worker_key", "schema_migrations"}


def rows(conninfo: str, query: str, *values) -> list[tuple]:
    with psycopg.connect(conninfo) as conn:
        return conn.execute(query, values).fetchall()


@pytest.fixture
def people(database) -> SimpleNamespace:
    """The database as Ada and as Ben see it."""
    found = {}
    for name in ("ada", "ben"):
        account = sign_in(database, f"{name}-{uuid.uuid4()}", f"{name}@example.test")
        found[name] = for_account(database, account.id)
        found[f"{name}_id"] = account.id
    return SimpleNamespace(**found)


# The database ----------------------------------------------------------------------------


def test_every_table_keeps_its_rows_apart(database):
    """A table that a later migration adds has to do the same, or be named above."""
    tables = rows(
        database,
        "SELECT c.relname, c.relrowsecurity,"
        " (SELECT string_agg(p.qual, ' ') FROM pg_policies p"
        "  WHERE p.schemaname = current_schema() AND p.tablename = c.relname)"
        " FROM pg_class c WHERE c.relnamespace = current_schema()::regnamespace"
        " AND c.relkind = 'r'",
    )
    owned = {name: (on, rule) for name, on, rule in tables if name not in SHARED}
    assert len(owned) >= 26
    for name, (on, rule) in owned.items():
        assert on and "account_id = ( SELECT current_account()" in rule, name
    views = rows(
        database,
        "SELECT relname, reloptions FROM pg_class"
        " WHERE relnamespace = current_schema()::regnamespace AND relkind = 'v'",
    )
    assert views and all("security_invoker=true" in (options or []) for _, options in views), views


def test_a_row_belongs_to_whoever_writes_it_and_nobody_else_finds_it(database, people):
    add = "INSERT INTO scans (repo_url, requested_ref) VALUES (%s, 'HEAD') RETURNING id"
    ((scan,),) = rows(people.ada, add, REPO)

    assert rows(database, "SELECT account_id::text FROM scans WHERE id = %s", scan) == [
        (people.ada_id,)
    ]
    assert rows(people.ada, "SELECT id FROM scans") == [(scan,)]
    for query in (
        "SELECT id FROM scans WHERE id = %s",
        "UPDATE scans SET status = 'failed' WHERE id = %s RETURNING id",
        "DELETE FROM scans WHERE id = %s RETURNING id",
    ):
        assert rows(people.ben, query, scan) == []
    assert rows(people.ben, "SELECT email FROM accounts") == [("ben@example.test",)]


def test_nobody_can_write_a_row_for_someone_else(people):
    for query in (
        "INSERT INTO repositories (url, account_id) VALUES ('u', %s) RETURNING url",
        "UPDATE repositories SET account_id = %s RETURNING url",
    ):
        rows(people.ben, "INSERT INTO repositories (url) VALUES (%s) RETURNING url", query[:6])
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
            rows(people.ben, query, people.ada_id)


def test_an_account_cant_change_the_tables_or_the_accounts(people):
    for query in (
        "UPDATE accounts SET email = 'x' RETURNING id",
        "DELETE FROM worker_key RETURNING public_key",
        "ALTER TABLE scans DISABLE ROW LEVEL SECURITY",
        "TRUNCATE scans",
    ):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            rows(people.ben, query)


def test_the_id_of_an_account_is_checked_before_it_gets_into_an_address(database):
    with pytest.raises(ValueError):
        for_account(database, "x -c role=postgres")


# Before there were accounts ---------------------------------------------------------------


def test_the_adopt_command_moves_everything_to_one_person(database, monkeypatch, capsys):
    add = "INSERT INTO scans (repo_url, requested_ref) VALUES (%s, 'HEAD') RETURNING id"
    ((scan,),) = rows(database, add, REPO)
    monkeypatch.setenv("DATABASE_URL", database)
    name = f"first-{uuid.uuid4().hex[:8]}"

    assert store_command(["adopt", name, "--email", "first@example.test"]) == 0

    assert " scans" in capsys.readouterr().out
    account = sign_in(database, name, "first@example.test")
    assert (scan,) in rows(for_account(database, account.id), "SELECT id FROM scans")
    assert rows(for_account(database, LOCAL), "SELECT id FROM scans") == []
