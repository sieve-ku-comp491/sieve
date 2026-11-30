"""Report drafts as jobs. A draft calls an LLM and only the worker has the API keys
(docs/architecture.md), so the API records a report_draft job here and the worker runs it.

A draft is charged to the latest triage run of the finding's scan, within what is left of that
run's budget (docs/database.md, triage_runs; requirement N1).
"""

from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from app.llm.budget import Budget
from app.llm.catalog import Catalog, load_catalog
from app.llm.client import LLMClient, providers_from_env
from app.llm.postgres import PostgresCallStore
from app.llm.provider import LLMProvider
from app.reports.models import NotApproved, ReportError, ReportExported
from app.reports.postgres import PostgresReportStore
from app.reports.service import ReportService
from app.store.jobs import INSERT_JOB

KIND = "report_draft"

FINDING = "SELECT group_id::text FROM findings WHERE id = %s"

STATES = """
SELECT finding_id::text, state FROM finding_states
WHERE (%(group)s::uuid IS NOT NULL AND group_id = %(group)s::uuid)
   OR finding_id = %(finding)s::uuid
ORDER BY finding_id
"""

REPORT_OF_ITEM = """
SELECT id::text FROM reports
WHERE finding_id = %(item)s::uuid OR group_id = %(item)s::uuid
ORDER BY created_at LIMIT 1
"""

# The latest job that drafts, or drafts again, the report of one triage item.
LATEST_JOB = """
SELECT id::text, status, error, payload ->> 'report_id' AS report_id, created_at, finished_at
FROM jobs
WHERE kind = 'report_draft' AND payload ->> 'item_id' = %(item)s
ORDER BY created_at DESC, id LIMIT 1
"""

LATEST_RUN = """
SELECT t.id::text, t.model, t.budget_usd
FROM triage_runs t JOIN findings f ON f.scan_id = t.scan_id
WHERE f.id = %s
ORDER BY t.created_at DESC LIMIT 1
"""

SPENT = "SELECT coalesce(sum(cost_usd), 0) FROM llm_calls WHERE triage_run_id = %s"

UPDATE_COST = """
UPDATE triage_runs
SET cost_usd = (SELECT coalesce(sum(cost_usd), 0) FROM llm_calls WHERE triage_run_id = %(id)s)
WHERE id = %(id)s
"""


@dataclass(frozen=True)
class DraftJob:
    id: str
    status: str
    error: str | None = None
    report_id: str | None = None


@dataclass(frozen=True)
class Item:
    """What one report covers: a finding, or the members of its duplicate group."""

    item_id: str
    approved: tuple[str, ...]
    report_id: str | None
    job: DraftJob | None


class ReportJobs:
    def __init__(self, conninfo: str):
        self.conninfo = conninfo

    def _connect(self) -> psycopg.Connection:
        return psycopg.connect(self.conninfo, row_factory=dict_row)

    def item(self, finding_id: str) -> Item:
        """Raises LookupError for a finding that doesn't exist."""
        with self._connect() as conn:
            return self._item(conn, finding_id)[0]

    def queue_draft(self, finding_id: str) -> Item:
        """Queues the first draft of the report of the finding, or of the approved members of
        its group. An item that has a report, or a draft already waiting or running, gets no
        second job. Raises LookupError for a finding that doesn't exist, and NotApproved when
        the finding isn't approved, so the client hears it without waiting for the job."""
        with self._connect() as conn:
            item, state = self._item(conn, finding_id, lock=True)
            if item.report_id is not None or _active(item.job):
                return item
            if state != "approved":
                raise NotApproved([f"finding {finding_id} is {state}, not approved"])
            payload = {"item_id": item.item_id, "finding_ids": list(item.approved)}
            job = self._insert(conn, payload)
        return Item(item.item_id, item.approved, None, job)

    def queue_redraft(self, report_id: str, finding_id: str) -> DraftJob:
        """Queues a new draft of the report, which covers finding_id. A draft already waiting
        or running is returned instead. Raises ReportExported for an exported report and
        NotApproved when no finding of the item is approved."""
        with self._connect() as conn:
            item, _ = self._item(conn, finding_id, lock=True)
            status = conn.execute(
                "SELECT status FROM reports WHERE id = %s", (report_id,)
            ).fetchone()["status"]
            if status == "exported":
                raise ReportExported(f"report {report_id} was exported and can't change")
            if _active(item.job):
                return item.job
            if not item.approved:
                raise NotApproved(["no approved finding in the report"])
            return self._insert(conn, {"item_id": item.item_id, "report_id": report_id})

    def _item(
        self, conn: psycopg.Connection, finding_id: str, lock: bool = False
    ) -> tuple[Item, str]:
        finding = conn.execute(FINDING, (finding_id,)).fetchone()
        if finding is None:
            raise LookupError(f"no finding {finding_id}")
        group_id = finding["group_id"]
        item_id = group_id or finding_id
        if lock:
            # Held until the transaction ends, so two requests at once queue one job.
            conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"report_job:{item_id}",))
        states = {
            row["finding_id"]: row["state"]
            for row in conn.execute(STATES, {"group": group_id, "finding": finding_id})
        }
        report = conn.execute(REPORT_OF_ITEM, {"item": item_id}).fetchone()
        job = conn.execute(LATEST_JOB, {"item": item_id}).fetchone()
        item = Item(
            item_id=item_id,
            approved=tuple(fid for fid, state in states.items() if state == "approved"),
            report_id=report["id"] if report else None,
            job=DraftJob(job["id"], job["status"], job["error"], job["report_id"]) if job else None,
        )
        return item, states[finding_id]

    def _insert(self, conn: psycopg.Connection, payload: dict) -> DraftJob:
        job = conn.execute(INSERT_JOB, (KIND, Jsonb(payload))).fetchone()
        return DraftJob(str(job["id"]), "queued", None, payload.get("report_id"))


def _active(job: DraftJob | None) -> bool:
    return job is not None and job.status in ("queued", "running")


def run_draft_job(
    conninfo: str,
    job_id: str,
    payload: Mapping[str, object],
    *,
    data_dir: Path,
    exports_dir: Path,
    providers: Mapping[str, LLMProvider] | None = None,
    catalog: Catalog | None = None,
) -> str:
    """Drafts the report that a report_draft job asks for, with the first model of the triage
    run, and returns the report's ID. BudgetExceeded and the errors of ReportService.draft()
    and redraft() pass through, so the job fails with the reason and the approvals stay."""
    report_id = payload.get("report_id")
    store = PostgresReportStore(conninfo, data_dir=data_dir)
    if report_id:
        finding_ids = store.get_report(str(report_id)).finding_ids
    else:
        finding_ids = tuple(str(fid) for fid in payload["finding_ids"])
    if not finding_ids:
        raise ReportError("the report has no finding")
    with psycopg.connect(conninfo) as conn:
        run = conn.execute(LATEST_RUN, (finding_ids[0],)).fetchone()
        if run is None:
            raise ReportError("the scan has no triage run to charge the draft to")
        run_id, model, budget_usd = run
        spent = conn.execute(SPENT, (run_id,)).fetchone()[0]
    catalog = catalog if catalog is not None else load_catalog()
    calls = PostgresCallStore(conninfo)
    client = LLMClient(
        providers if providers is not None else providers_from_env(catalog),
        catalog,
        Budget(max(budget_usd - spent, Decimal(0))),
        calls,
        calls,
        job_id=job_id,
        triage_run_id=run_id,
    )
    service = ReportService(store, client, exports_dir, model=model)
    try:
        if report_id:
            return service.redraft(str(report_id)).report_id
        return service.draft(finding_ids).report_id
    finally:
        with psycopg.connect(conninfo) as conn:
            conn.execute(UPDATE_COST, {"id": run_id})
