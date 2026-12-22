"""A bug bounty program's imported scope, and the check that a report is on an asset in it
(requirement S3, docs/platform.md).

Sieve reports on source code, so a report's asset is the repository of the scan its findings
come from. The two sides of the check are matched differently, so that a doubt always ends in a
refusal:

- In scope, strictly: the program lists the repository as a SOURCE_CODE asset that is eligible
  for submission, either by its URL or by a wildcard for its owner, such as
  https://github.com/example-org/*. The owner and the name are compared in lowercase, as GitHub
  compares them. Assets of other types, such as URL or WILDCARD for a web application, never
  allow a repository.
- Out of scope, loosely: an asset of any type that names the repository's host and owner and
  name in any case, a path under the repository, such as .../legacy-app/tree/main, the owner
  alone, or a pattern with *, such as .../legacy-*, excludes it. An excluded repository is
  refused even when an in-scope wildcard covers it.
"""

import fnmatch
import urllib.parse
from dataclasses import dataclass
from datetime import datetime

import psycopg
from psycopg.rows import dict_row

from app.platform.hackerone import Asset, check_handle
from app.scan.scope import UrlError, normalize_url

PLATFORMS = ("hackerone",)
SOURCE_CODE = "SOURCE_CODE"


class NoProgramScope(LookupError):
    """The program's scope hasn't been imported."""

    def __init__(self, platform: str, handle: str):
        super().__init__(
            f"the scope of {platform} program {handle} has not been imported: run "
            f"python -m app.platform import-scope {handle} first"
        )


class OutsideProgramScope(LookupError):
    """A report on an asset that the program's imported scope doesn't allow. The message names
    the asset and the program."""

    def __init__(self, asset: str, platform: str, handle: str, why: str):
        super().__init__(f"{asset} {why} of {platform} program {handle}")
        self.asset = asset
        self.platform = platform
        self.handle = handle


@dataclass(frozen=True)
class ProgramScope:
    platform: str
    handle: str
    imported_at: datetime
    assets: tuple[Asset, ...]

    @property
    def in_scope(self) -> tuple[Asset, ...]:
        return tuple(asset for asset in self.assets if asset.in_scope)

    @property
    def out_of_scope(self) -> tuple[Asset, ...]:
        return tuple(asset for asset in self.assets if not asset.in_scope)

    def check(self, repo_url: str) -> Asset:
        """The in-scope asset that covers this repository. Raises OutsideProgramScope, naming
        the repository, when none does or the program lists it as out of scope."""
        try:
            repository = normalize_url(repo_url)
        except UrlError:
            raise OutsideProgramScope(
                repo_url, self.platform, self.handle, "is not a repository URL in the scope"
            ) from None
        excluded = [a for a in self.out_of_scope if _excludes(a, repository)]
        if excluded:
            raise OutsideProgramScope(
                repository,
                self.platform,
                self.handle,
                f"is listed as out of scope (asset {excluded[0].remote_id}) in the scope",
            )
        exact = [a for a in self.in_scope if _covers(a, repository) and not _wildcard(a)]
        matches = exact or [a for a in self.in_scope if _covers(a, repository)]
        if not matches:
            raise OutsideProgramScope(
                repository, self.platform, self.handle, "is not an in-scope asset"
            )
        return matches[0]


def _wildcard(asset: Asset) -> bool:
    return asset.identifier.rstrip("/").endswith("/*")


def _with_scheme(identifier: str) -> str:
    identifier = identifier.strip().rstrip("/")
    return identifier if "://" in identifier else f"https://{identifier}"


def _covers(asset: Asset, repository: str) -> bool:
    """Whether an in-scope SOURCE_CODE asset names this repository exactly, or is a wildcard
    for its owner. The owner and the name are compared in lowercase."""
    if asset.asset_type != SOURCE_CODE:
        return False
    identifier = _with_scheme(asset.identifier)
    repository = repository.lower()
    try:
        if _wildcard(asset):
            owner = normalize_url(identifier.removesuffix("/*")).lower()
            rest = repository.removeprefix(owner + "/")
            return rest != repository and rest != "" and "/" not in rest
        return normalize_url(identifier).lower() == repository
    except UrlError:
        return False


def _excludes(asset: Asset, repository: str) -> bool:
    """Whether an out-of-scope asset of any type could mean this repository: the same host, and
    its path segments matching the repository's as far as both go, in lowercase, with * as a
    pattern. So the owner alone, the repository, or a path under it all exclude it."""
    try:
        parts = urllib.parse.urlsplit(_with_scheme(asset.identifier).lower())
        host = parts.hostname or ""
    except ValueError:
        return False
    target = urllib.parse.urlsplit(repository.lower())
    # www.github.com and github.com are the same host to a program's reader.
    host = host.removeprefix("www.")
    if not host or not fnmatch.fnmatchcase((target.hostname or "").removeprefix("www."), host):
        return False
    wanted = [segment for segment in parts.path.split("/") if segment]
    if len(wanted) >= 2:
        wanted[1] = wanted[1].removesuffix(".git")
    have = [segment for segment in target.path.split("/") if segment]
    return all(
        fnmatch.fnmatchcase(segment, pattern)
        for segment, pattern in zip(have, wanted, strict=False)
    )


SAVE_PROGRAM = """
INSERT INTO program_scopes (platform, handle) VALUES (%(platform)s, %(handle)s)
ON CONFLICT (account_id, platform, handle) DO UPDATE SET imported_at = now()
RETURNING id
"""

INSERT_ASSET = """
INSERT INTO program_assets (scope_id, remote_id, asset_type, identifier, eligible_for_submission,
    eligible_for_bounty, max_severity, instruction)
VALUES (%(scope_id)s, %(remote_id)s, %(asset_type)s, %(identifier)s, %(eligible_for_submission)s,
    %(eligible_for_bounty)s, %(max_severity)s, %(instruction)s)
"""


def save_scope(conninfo: str, platform: str, handle: str, assets: list[Asset]) -> ProgramScope:
    """Saves the program's assets as its scope, in place of those of an earlier import, in one
    transaction."""
    _check_platform(platform)
    check_handle(handle)
    seen = {}
    for asset in assets:
        if asset.remote_id in seen and seen[asset.remote_id] != asset:
            raise ValueError(f"structured scope {asset.remote_id} is listed twice")
        seen[asset.remote_id] = asset
    with psycopg.connect(conninfo) as conn:
        scope_id = conn.execute(SAVE_PROGRAM, {"platform": platform, "handle": handle}).fetchone()[
            0
        ]
        conn.execute("DELETE FROM program_assets WHERE scope_id = %s", (scope_id,))
        conn.cursor().executemany(
            INSERT_ASSET,
            [{"scope_id": scope_id, **asset.__dict__} for asset in seen.values()],
        )
    scope = load_scope(conninfo, platform, handle)
    assert scope is not None
    return scope


def load_scope(conninfo: str, platform: str, handle: str) -> ProgramScope | None:
    """The program's imported scope, or None when it hasn't been imported."""
    _check_platform(platform)
    with psycopg.connect(conninfo, row_factory=dict_row) as conn:
        program = conn.execute(
            "SELECT id, imported_at FROM program_scopes WHERE platform = %s AND handle = %s",
            (platform, handle),
        ).fetchone()
        if program is None:
            return None
        rows = conn.execute(
            """SELECT remote_id, asset_type, identifier, eligible_for_submission,
                   eligible_for_bounty, max_severity, instruction
               FROM program_assets WHERE scope_id = %s
               ORDER BY NOT eligible_for_submission, asset_type, identifier, remote_id""",
            (program["id"],),
        ).fetchall()
    return ProgramScope(
        platform, handle, program["imported_at"], tuple(Asset(**row) for row in rows)
    )


def report_repository(conninfo: str, report_id: str) -> str:
    """The repository of the scan whose findings the report covers. Raises LookupError for a
    report that doesn't exist."""
    with psycopg.connect(conninfo) as conn:
        try:
            rows = conn.execute(
                """SELECT DISTINCT s.repo_url FROM report_findings rf
                   JOIN findings f ON f.id = rf.finding_id
                   JOIN scans s ON s.id = f.scan_id
                   WHERE rf.report_id = %s""",
                (report_id,),
            ).fetchall()
        except psycopg.errors.InvalidTextRepresentation:
            rows = []
    if len(rows) != 1:
        raise LookupError(f"there is no report {report_id}")
    return rows[0][0]


def check_report(conninfo: str, report_id: str, platform: str, handle: str) -> Asset:
    """The in-scope asset of the program that the report is on. Raises NoProgramScope when the
    program's scope hasn't been imported, and OutsideProgramScope, naming the repository, when
    the scope doesn't allow it."""
    scope = load_scope(conninfo, platform, check_handle(handle))
    if scope is None:
        raise NoProgramScope(platform, handle)
    return scope.check(report_repository(conninfo, report_id))


def _check_platform(platform: str) -> None:
    if platform not in PLATFORMS:
        raise ValueError(f"Sieve imports scopes only from {', '.join(PLATFORMS)}")
