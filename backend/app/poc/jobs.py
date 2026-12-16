"""PoC guides and checks as jobs. A guide calls an LLM and a check starts containers, and only the
worker has the API keys and the Docker socket (docs/architecture.md), so the API records a
poc_guide or poc_check job here and the worker runs it.

A guide is charged like a report's draft: to the latest triage run of the finding's scan, within
what is left of that run's budget (app.reports.jobs, requirement N1).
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
from app.poc.postgres import PostgresPocStore
from app.poc.sandbox import Sandbox
from app.poc.service import PocService
from app.poc.targets import Target, load_targets
from app.reports.jobs import LATEST_RUN, SPENT, UPDATE_COST
from app.reports.models import ReportError
from app.reports.postgres import PostgresReportStore
from app.store.jobs import INSERT_JOB

GUIDE = "poc_guide"
CHECK = "poc_check"

LATEST_JOB = """
SELECT id::text, status, error FROM jobs
WHERE kind = %(kind)s AND payload ->> 'report_id' = %(report)s
ORDER BY created_at DESC, id LIMIT 1
"""


@dataclass(frozen=True)
class PocJob:
    id: str
    status: str
    error: str | None = None

    @property
    def active(self) -> bool:
        return self.status in ("queued", "running")


class PocJobs:
    def __init__(self, conninfo: str):
        self.conninfo = conninfo

    def latest(self, report_id: str, kind: str) -> PocJob | None:
        with psycopg.connect(self.conninfo, row_factory=dict_row) as conn:
            return _latest(conn, report_id, kind)

    def queue(self, report_id: str, kind: str) -> PocJob:
        """Queues a guide or a check of the report. One that is waiting or running already is
        returned instead, so two requests at once queue one job."""
        with psycopg.connect(self.conninfo, row_factory=dict_row) as conn:
            conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"{kind}:{report_id}",))
            job = _latest(conn, report_id, kind)
            if job is not None and job.active:
                return job
            row = conn.execute(INSERT_JOB, (kind, Jsonb({"report_id": report_id}))).fetchone()
        return PocJob(str(row["id"]), "queued")


def _latest(conn: psycopg.Connection, report_id: str, kind: str) -> PocJob | None:
    row = conn.execute(LATEST_JOB, {"kind": kind, "report": report_id}).fetchone()
    return None if row is None else PocJob(row["id"], row["status"], row["error"])


def run_guide_job(
    conninfo: str,
    job_id: str,
    payload: Mapping[str, object],
    *,
    data_dir: Path,
    providers: Mapping[str, LLMProvider] | None = None,
    catalog: Catalog | None = None,
    targets: list[Target] | None = None,
) -> str:
    """Drafts the next version of the report's PoC guide with the first model of the triage
    run, and says which version it saved. BudgetExceeded and the errors of PocService.draft()
    pass through, so the job fails with the reason."""
    report_id = str(payload["report_id"])
    reports = PostgresReportStore(conninfo, data_dir=data_dir)
    finding_ids = reports.get_report(report_id).finding_ids
    with psycopg.connect(conninfo) as conn:
        run = conn.execute(LATEST_RUN, (finding_ids[0],)).fetchone()
        if run is None:
            raise ReportError("the scan has no triage run to charge the guide to")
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
    service = PocService(
        PostgresPocStore(conninfo),
        reports,
        targets if targets is not None else load_targets(),
        client=client,
        model=model,
    )
    try:
        return f"PoC guide version {service.draft(report_id).version}"
    finally:
        with psycopg.connect(conninfo) as conn:
            conn.execute(UPDATE_COST, {"id": run_id})


def run_check_job(
    conninfo: str,
    job_id: str,
    payload: Mapping[str, object],
    *,
    sandbox: Sandbox,
    targets: list[Target] | None = None,
) -> str:
    """Runs the PoC of the report's approved guide in the sandbox and says how it ended. The
    check's network and containers are named after the job."""
    report_id = str(payload["report_id"])
    service = PocService(
        PostgresPocStore(conninfo),
        PostgresReportStore(conninfo),
        targets if targets is not None else load_targets(),
        sandbox=sandbox,
    )
    check = service.check(report_id, job_id.replace("-", "")[:12], job_id=job_id)
    return f"PoC check {check.status}: {check.reason}"
