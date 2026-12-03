"""Where PoC guides and checks are kept: an interface, and an in-memory store for tests.

The Postgres store, on the tables poc_guides and poc_checks of docs/database.md, implements the
same interface, and the same service tests run against each.
"""

from dataclasses import replace
from datetime import datetime
from typing import Protocol
from uuid import uuid4

from app.poc.models import NoGuide, PocCheck, PocGuide
from app.poc.sandbox import SandboxResult
from app.reports.models import StaleVersion


class PocStore(Protocol):
    def scan_of(self, finding_ids: tuple[str, ...]) -> tuple[str, str | None]:
        """The repository URL and the commit of the scan the findings come from."""

    def guides(self, report_id: str) -> list[PocGuide]:
        """Every version of the report's guide, oldest first."""

    def add_guide(self, report_id: str, guide: PocGuide, after: int | None = None) -> PocGuide:
        """Saves guide as the next version, without an approval, and returns it with its
        number. after is the version it was made from, 0 for none: raises StaleVersion when
        that is no longer the newest."""

    def approve_guide(self, report_id: str, version: int, approver: str, at: datetime) -> PocGuide:
        """Sets the approval of the newest version. Raises StaleVersion for an older one."""

    def add_check(
        self, report_id: str, version: int, result: SandboxResult, job_id: str | None = None
    ) -> PocCheck:
        """Records a sandbox run of the PoC of that version."""

    def checks(self, report_id: str) -> list[PocCheck]:
        """Every check of every version of the report's guide, newest first."""


class InMemoryPocStore:
    """A store in memory. scans maps each finding to the repository URL and commit of its
    scan."""

    def __init__(self, scans: dict[str, tuple[str, str | None]]):
        self._scans = scans
        self._guides: dict[str, list[PocGuide]] = {}
        self._checks: dict[str, list[PocCheck]] = {}

    def scan_of(self, finding_ids: tuple[str, ...]) -> tuple[str, str | None]:
        try:
            return self._scans[finding_ids[0]]
        except KeyError:
            raise LookupError(f"no finding {finding_ids[0]}") from None

    def guides(self, report_id: str) -> list[PocGuide]:
        return list(self._guides.get(report_id, []))

    def add_guide(self, report_id: str, guide: PocGuide, after: int | None = None) -> PocGuide:
        versions = self._guides.setdefault(report_id, [])
        if after is not None and after != len(versions):
            raise StaleVersion(f"version {after} is not the newest, which is {len(versions)}")
        saved = replace(
            guide,
            version=len(versions) + 1,
            guide_id=uuid4().hex,
            approved_by=None,
            approved_at=None,
        )
        versions.append(saved)
        return saved

    def approve_guide(self, report_id: str, version: int, approver: str, at: datetime) -> PocGuide:
        versions = self._guides.get(report_id, [])
        if not versions:
            raise NoGuide(f"report {report_id} has no PoC guide")
        if version != len(versions):
            raise StaleVersion(f"version {version} is not the newest, which is {len(versions)}")
        versions[-1] = replace(versions[-1], approved_by=approver, approved_at=at)
        return versions[-1]

    def add_check(
        self, report_id: str, version: int, result: SandboxResult, job_id: str | None = None
    ) -> PocCheck:
        check = PocCheck(
            check_id=uuid4().hex,
            guide_version=version,
            status=result.status,
            reason=result.reason,
            target=result.target,
            target_image=result.target_image,
            target_image_id=result.target_image_id,
            runner_image=result.runner_image,
            runner_image_id=result.runner_image_id,
            log=result.log,
            started_at=result.started_at,
            finished_at=result.finished_at,
        )
        self._checks.setdefault(report_id, []).insert(0, check)
        return check

    def checks(self, report_id: str) -> list[PocCheck]:
        return list(self._checks.get(report_id, []))
