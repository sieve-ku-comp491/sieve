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

SIGN_IN = """
INSERT INTO accounts (subject, email) VALUES (%s, %s)
ON CONFLICT (subject) DO UPDATE SET email = coalesce(EXCLUDED.email, accounts.email)
RETURNING id::text
"""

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


def sign_in(conninfo: str, subject: str, email: str | None) -> Account:
    """The account of the person with this ID at the login, made the first time they come."""
    with psycopg.connect(conninfo) as conn:
        return Account(conn.execute(SIGN_IN, (subject, email)).fetchone()[0], email)


def adopt(conninfo: str, subject: str, email: str | None) -> dict[str, int]:
    """Gives everything of the account of a Sieve without a login to the person with this ID at
    the login, for a Sieve that had scans before it had accounts. Returns how many rows of each
    table that was."""
    account = sign_in(conninfo, subject, email)
    moved = {}
    with psycopg.connect(conninfo) as conn:
        for (table,) in conn.execute(OWNED).fetchall():
            update = sql.SQL("UPDATE {} SET account_id = %s WHERE account_id = %s")
            rows = conn.execute(update.format(sql.Identifier(table)), (account.id, LOCAL))
            moved[table] = rows.rowcount
    return moved
