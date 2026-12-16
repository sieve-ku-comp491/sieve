"""PoC guides and checks in PostgreSQL: the tables poc_guides and poc_checks (docs/database.md)."""

from datetime import datetime

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from app.poc.models import NoGuide, PocCheck, PocGuide, ordered
from app.poc.sandbox import SandboxResult
from app.reports.models import StaleVersion, UnknownReport

GUIDE_COLUMNS = """id::text, version, source, llm_call_id::text, author, target, steps, poc,
    approved_by, approved_at, created_at"""
CHECK_COLUMNS = """c.id::text, g.version, c.status, c.reason, c.target, c.target_image,
    c.target_image_id, c.runner_image, c.runner_image_id, c.log, c.started_at, c.finished_at"""


class PostgresPocStore:
    """Every method opens its own connection, and every change is one transaction."""

    def __init__(self, conninfo: str):
        self.conninfo = conninfo

    def _connect(self) -> psycopg.Connection:
        return psycopg.connect(self.conninfo, row_factory=dict_row)

    def scan_of(self, finding_ids: tuple[str, ...]) -> tuple[str, str | None]:
        with self._connect() as conn:
            row = conn.execute(
                """SELECT s.repo_url, s.commit_sha FROM findings f JOIN scans s ON s.id = f.scan_id
                   WHERE f.id = %s""",
                (finding_ids[0],),
            ).fetchone()
        if row is None:
            raise LookupError(f"no finding {finding_ids[0]}")
        return row["repo_url"], row["commit_sha"]

    def guides(self, report_id: str) -> list[PocGuide]:
        with self._connect() as conn:
            self._report(conn, report_id)
            rows = conn.execute(
                f"SELECT {GUIDE_COLUMNS} FROM poc_guides WHERE report_id = %s ORDER BY version",
                (report_id,),
            ).fetchall()
        return [_guide(row) for row in rows]

    def add_guide(self, report_id: str, guide: PocGuide, after: int | None = None) -> PocGuide:
        """Saves the guide as the next version under the lock of the report row, so two guides
        saved at once get two numbers, and raises StaleVersion when after is no longer the
        newest."""
        with self._connect() as conn:
            self._report(conn, report_id, lock=True)
            newest = self._newest(conn, report_id)
            if after is not None and after != newest:
                raise StaleVersion(f"version {after} is not the newest, which is {newest}")
            row = conn.execute(
                f"""INSERT INTO poc_guides (report_id, version, source, llm_call_id, author,
                        target, steps, poc)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING {GUIDE_COLUMNS}""",
                (
                    report_id,
                    newest + 1,
                    guide.source,
                    guide.llm_call_id,
                    guide.author,
                    guide.target,
                    list(guide.steps),
                    Jsonb(guide.poc),
                ),
            ).fetchone()
        return _guide(row)

    def approve_guide(self, report_id: str, version: int, approver: str, at: datetime) -> PocGuide:
        with self._connect() as conn:
            self._report(conn, report_id, lock=True)
            newest = self._newest(conn, report_id)
            if newest == 0:
                raise NoGuide(f"report {report_id} has no PoC guide")
            if version != newest:
                raise StaleVersion(f"version {version} is not the newest, which is {newest}")
            row = conn.execute(
                f"""UPDATE poc_guides SET approved_by = %s, approved_at = %s
                    WHERE report_id = %s AND version = %s RETURNING {GUIDE_COLUMNS}""",
                (approver, at, report_id, version),
            ).fetchone()
        return _guide(row)

    def add_check(
        self, report_id: str, version: int, result: SandboxResult, job_id: str | None = None
    ) -> PocCheck:
        with self._connect() as conn:
            guide = conn.execute(
                "SELECT id FROM poc_guides WHERE report_id = %s AND version = %s",
                (report_id, version),
            ).fetchone()
            if guide is None:
                raise NoGuide(f"report {report_id} has no PoC guide version {version}")
            check_id = conn.execute(
                """INSERT INTO poc_checks (guide_id, job_id, status, reason, target,
                       target_image, target_image_id, runner_image, runner_image_id, log,
                       started_at, finished_at)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
                (
                    guide["id"],
                    job_id,
                    result.status,
                    result.reason,
                    result.target,
                    result.target_image,
                    result.target_image_id,
                    result.runner_image,
                    result.runner_image_id,
                    result.log.replace("\x00", ""),
                    result.started_at,
                    result.finished_at,
                ),
            ).fetchone()["id"]
            row = conn.execute(
                f"""SELECT {CHECK_COLUMNS} FROM poc_checks c
                    JOIN poc_guides g ON g.id = c.guide_id WHERE c.id = %s""",
                (check_id,),
            ).fetchone()
        return _check(row)

    def checks(self, report_id: str) -> list[PocCheck]:
        with self._connect() as conn:
            rows = conn.execute(
                f"""SELECT {CHECK_COLUMNS} FROM poc_checks c
                    JOIN poc_guides g ON g.id = c.guide_id
                    WHERE g.report_id = %s ORDER BY c.finished_at DESC, c.id""",
                (report_id,),
            ).fetchall()
        return [_check(row) for row in rows]

    def _report(self, conn: psycopg.Connection, report_id: str, lock: bool = False) -> dict:
        try:
            row = conn.execute(
                "SELECT status FROM reports WHERE id = %s" + (" FOR UPDATE" if lock else ""),
                (report_id,),
            ).fetchone()
        except psycopg.errors.InvalidTextRepresentation:
            raise UnknownReport(report_id) from None
        if row is None:
            raise UnknownReport(report_id)
        return row

    def _newest(self, conn: psycopg.Connection, report_id: str) -> int:
        return conn.execute(
            "SELECT coalesce(max(version), 0) AS newest FROM poc_guides WHERE report_id = %s",
            (report_id,),
        ).fetchone()["newest"]


def _guide(row: dict) -> PocGuide:
    return PocGuide(
        guide_id=row["id"],
        version=row["version"],
        source=row["source"],
        target=row["target"],
        steps=tuple(row["steps"]),
        poc=ordered(row["poc"]),
        llm_call_id=row["llm_call_id"],
        author=row["author"],
        approved_by=row["approved_by"],
        approved_at=row["approved_at"],
        created_at=row["created_at"],
    )


def _check(row: dict) -> PocCheck:
    return PocCheck(
        check_id=row["id"],
        guide_version=row["version"],
        status=row["status"],
        reason=row["reason"],
        target=row["target"],
        target_image=row["target_image"],
        target_image_id=row["target_image_id"],
        runner_image=row["runner_image"],
        runner_image_id=row["runner_image_id"],
        log=row["log"],
        started_at=row["started_at"],
        finished_at=row["finished_at"],
    )
