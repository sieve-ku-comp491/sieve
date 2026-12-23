"""The repositories an account added by their link on GitHub. It may scan these as well as the ones
of the scope file (requirement F2)."""

import re
from dataclasses import dataclass

import psycopg

from app.scan.scope import UrlError

MAX_REPOSITORIES = 200
# What people paste: the address of any page of a repository, with or without https://, and the
# two forms that GitHub offers for git clone.
LINK = re.compile(
    r"(?:https?://)?(?:www\.)?github\.com/(?P<owner>[^/?#]+)/(?P<name>[^/?#]+)(?P<page>[/?#].*)?"
    r"|git@github\.com:(?P<ssh_owner>[^/]+)/(?P<ssh_name>[^/]+)",
    re.I,
)
OWNER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")
NAME = re.compile(r"(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}")
# A page of one branch, tag or commit. A folder can follow it, or the rest of a branch's name with
# a slash, and nobody can tell which, so only a page without one says what to scan.
AT_REF = re.compile(r"/(?:tree|commits?)/(?P<ref>[^/?#]+)/?(?:[?#].*)?")


class TooManyRepositories(ValueError):
    pass


@dataclass(frozen=True)
class Link:
    url: str
    ref: str | None


def parse_link(link: str) -> Link:
    """The repository of a link to GitHub, and the branch, tag or commit whose page it is. Raises
    UrlError for anything else."""
    match = LINK.fullmatch(link.strip())
    if match is None:
        raise UrlError(
            "that isn't a link to a repository on GitHub, such as https://github.com/owner/name"
        )
    owner = match["owner"] or match["ssh_owner"]
    name = (match["name"] or match["ssh_name"]).removesuffix(".git")
    if not OWNER.fullmatch(owner) or not NAME.fullmatch(name):
        raise UrlError(f"github.com has no repository called {owner[:60]}/{name[:120]}")
    at = AT_REF.fullmatch(match["page"] or "")
    return Link(f"https://github.com/{owner}/{name}", at and at["ref"])


class RepositoryStore:
    """The repositories of the account that conninfo works for (app.store.accounts)."""

    def __init__(self, conninfo: str):
        self.conninfo = conninfo

    def reasons(self) -> dict[str, str]:
        """Why each one may be scanned, by its URL. The latest comes first."""
        with psycopg.connect(self.conninfo) as conn:
            rows = conn.execute("SELECT url, reason FROM repositories ORDER BY added_at DESC, url")
            return dict(rows.fetchall())

    def add(self, url: str, reason: str) -> None:
        with psycopg.connect(self.conninfo) as conn:
            others = "SELECT count(*) FROM repositories WHERE url <> %s"
            count = conn.execute(others, (url,)).fetchone()[0]
            if count >= MAX_REPOSITORIES:
                raise TooManyRepositories(
                    f"you have {MAX_REPOSITORIES} repositories already, remove one first"
                )
            conn.execute(
                "INSERT INTO repositories (url, reason) VALUES (%s, %s)"
                " ON CONFLICT (account_id, url)"
                " DO UPDATE SET reason = EXCLUDED.reason, added_at = now()",
                (url, reason),
            )

    def remove(self, url: str) -> None:
        with psycopg.connect(self.conninfo) as conn:
            conn.execute("DELETE FROM repositories WHERE url = %s", (url,))
