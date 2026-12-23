"""The accounts of the people who share one Sieve, and the connections that work for one of them
(docs/database.md, Accounts).

PostgreSQL keeps the accounts apart. A connection made with for_account() reads and writes only the
rows of its account, whatever a query asks for, so no query has to name the account."""

import os
import uuid
from dataclasses import dataclass

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

# The account of a Sieve without a login, made by migration 0012.
LOCAL = "00000000-0000-0000-0000-000000000000"
ROLE = "sieve_account"
# What the API and the worker log in as on a Sieve with accounts, made by migration 0015.
LOGIN_ROLE = "sieve_app"

SIGN_IN = """
INSERT INTO accounts (subject, email) VALUES (%s, %s)
ON CONFLICT (subject) DO UPDATE SET email = coalesce(EXCLUDED.email, accounts.email)
RETURNING id::text
"""

# What an account can have only one of, and the person has already: theirs stays, and the one from
# before there were accounts goes.
DROP_DUPLICATES = (
    # The image of an uploaded plug-in goes with it, as when someone removes the plug-in.
    """
    WITH removed AS (
        UPDATE plugin_uploads old SET removed_at = now() FROM plugin_uploads own
        WHERE old.account_id = %(old)s AND own.account_id = %(own)s AND own.name = old.name
            AND old.added_at IS NOT NULL AND old.removed_at IS NULL
            AND own.added_at IS NOT NULL AND own.removed_at IS NULL
        RETURNING old.id, old.name
    ), turned_on AS (
        DELETE FROM plugins_off
        WHERE account_id = %(old)s AND name IN (SELECT name FROM removed)
    )
    INSERT INTO jobs (kind, payload, account_id)
    SELECT 'plugin_remove', jsonb_build_object('upload_id', id), %(own)s FROM removed
    """,
    """
    DELETE FROM plugins_off old USING plugins_off own
    WHERE old.account_id = %(old)s AND own.account_id = %(own)s AND own.name = old.name
    """,
    """
    DELETE FROM repositories old USING repositories own
    WHERE old.account_id = %(old)s AND own.account_id = %(own)s AND own.url = old.url
    """,
    # A submission of an old report then names the person's import of the same program.
    """
    UPDATE submissions SET scope_id = own.id FROM program_scopes old, program_scopes own
    WHERE scope_id = old.id AND old.account_id = %(old)s AND own.account_id = %(own)s
        AND (own.platform, own.handle) = (old.platform, old.handle)
    """,
    """
    DELETE FROM program_scopes old USING program_scopes own
    WHERE old.account_id = %(old)s AND own.account_id = %(own)s
        AND (own.platform, own.handle) = (old.platform, old.handle)
    """,
)

OWNED = """
SELECT table_name FROM information_schema.columns
WHERE table_schema = current_schema() AND column_name = 'account_id' ORDER BY table_name
"""


@dataclass(frozen=True)
class Account:
    id: str
    # None for the account of a Sieve without a login.
    email: str | None = None


def accounts_on() -> bool:
    """Whether everyone who signs in has an account of their own (SIEVE_ACCOUNTS). It takes the
    login proxy, so it is off unless it is asked for."""
    return os.environ.get("SIEVE_ACCOUNTS", "").strip().lower() == "on"


def for_account(conninfo: str, account_id: str) -> str:
    """The database's address for connections that work for this account only."""
    options = conninfo_to_dict(conninfo).get("options") or ""
    own = f"-c role={ROLE} -c sieve.account={uuid.UUID(account_id)}"
    return make_conninfo(conninfo, options=f"{options} {own}".strip())


def let_log_in(conn: psycopg.Connection, password: str) -> None:
    """Lets the API and the worker log in as LOGIN_ROLE, with this password from now on."""
    # Hashed here, so the database gets nothing that a log of it could give away.
    hashed = conn.pgconn.encrypt_password(password.encode(), LOGIN_ROLE.encode()).decode()
    alter = sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}")
    conn.execute(alter.format(sql.Identifier(LOGIN_ROLE), sql.Literal(hashed)))


def sign_in(conninfo: str, subject: str, email: str | None) -> Account:
    """The account of the person with this ID at the login, made the first time they come."""
    with psycopg.connect(conninfo) as conn:
        return Account(conn.execute(SIGN_IN, (subject, email)).fetchone()[0], email)


def adopt(conninfo: str, subject: str, email: str | None) -> dict[str, int]:
    """Gives everything of the account of a Sieve without a login to the person with this ID at
    the login, for a Sieve that had scans before it had accounts. What they have of the same
    already stays as it is. Returns how many rows of each table that was."""
    account = sign_in(conninfo, subject, email)
    moved = {}
    with psycopg.connect(conninfo) as conn:
        for statement in DROP_DUPLICATES:
            conn.execute(statement, {"old": LOCAL, "own": account.id})
        for (table,) in conn.execute(OWNED).fetchall():
            update = sql.SQL("UPDATE {} SET account_id = %s WHERE account_id = %s")
            rows = conn.execute(update.format(sql.Identifier(table)), (account.id, LOCAL))
            moved[table] = rows.rowcount
    return moved
