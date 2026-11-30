"""A triage run of one scan: grouping and the false-positive check, both charged to the run's
budget (T3.3, docs/interfaces.md, Triage API, Entry point).

triage_scan() records the run in triage_runs before anything else. Every LLM call of the run
goes through one LLMClient with the run's Budget and ID, so each of its rows in llm_calls has
the run's triage_run_id, and the run's cost is the sum of their cost_usd (requirement N1). The
scan is grouped first, unless it was grouped before: the rules, text similarity and the LLM
step, with the run's models and the tree-sitter lookup on the checkout. Then the
false-positive check decides each triage item.

The run stops at the first call its budget can't cover, as stopped_at_budget. A provider error
stops it as failed, with the error, also one while grouping, which then saves no groups, and
any other error does too and is raised again. Verdicts aren't saved until the score step
(T3.4), so a new run checks every item again, and pays only for the calls that the cache
doesn't have. The run's cost is written after each item, so a client can follow it, and when it
ends.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from decimal import Decimal
from pathlib import Path

import psycopg

from app.checkout import CheckoutReader
from app.context.functions import TreeSitterFunctionLookup
from app.context.items import ContextCollector, TriageItem
from app.context.store import scan_flagged, scan_items
from app.dedup.groups import Group
from app.dedup.llm import LLMStep
from app.dedup.similarity import SimilarityStep
from app.dedup.store import ALREADY_GROUPED, GROUPABLE, group_scan
from app.llm.budget import Budget, BudgetExceeded
from app.llm.catalog import Catalog, load_catalog
from app.llm.client import LLMClient, providers_from_env
from app.llm.postgres import PostgresCallStore
from app.llm.provider import LLMProvider, ProviderError
from app.triage.check import FalsePositiveCheck, Verdict
from app.triage.tools import AgentTools

BUDGET_PER_FINDING = Decimal("0.02")
"""The budget of N1 for the whole triage of one finding (docs/evaluation.md, Budget per
finding)."""

SCAN = "SELECT status FROM scans WHERE id = %(scan_id)s"
COUNT_FINDINGS = "SELECT count(*) FROM findings WHERE scan_id = %(scan_id)s AND NOT hidden"

INSERT_RUN = """
INSERT INTO triage_runs (scan_id, model, second_model, budget_usd)
VALUES (%(scan_id)s, %(model)s, %(second_model)s, %(budget_usd)s)
RETURNING id::text
"""

RUN_COST = "(SELECT coalesce(sum(cost_usd), 0) FROM llm_calls WHERE triage_run_id = %(id)s)"

UPDATE_COST = f"UPDATE triage_runs SET cost_usd = {RUN_COST} WHERE id = %(id)s RETURNING cost_usd"

FINISH = f"""
UPDATE triage_runs
SET status = %(status)s, error = %(error)s, cost_usd = {RUN_COST}, finished_at = now()
WHERE id = %(id)s AND status = 'running'
RETURNING cost_usd
"""


@dataclass(frozen=True)
class TriageRun:
    """A row of triage_runs, the TriageRun of docs/interfaces.md."""

    id: str
    scan_id: str
    model: str
    second_model: str | None
    budget_usd: Decimal
    status: str = "running"
    cost_usd: Decimal = Decimal(0)
    error: str | None = None


@dataclass
class TriageResult:
    run: TriageRun
    items: list[TriageItem]
    """Every item of the scan, also the ones the run didn't get to."""
    verdicts: dict[str, Verdict]
    """The verdict of each item the run checked, by item ID."""
    groups: list[Group] | None
    """The groups the run made, or None when the scan was grouped before."""


def scan_budget(conninfo: str, scan_id: str) -> Decimal:
    """BUDGET_PER_FINDING for each finding of the scan that isn't hidden."""
    with psycopg.connect(conninfo) as conn:
        count = conn.execute(COUNT_FINDINGS, {"scan_id": scan_id}).fetchone()[0]
    return BUDGET_PER_FINDING * count


def start_run(conninfo: str, scan_id: str, budget_usd: Decimal, models: Sequence[str]) -> TriageRun:
    """Records a running triage run of the scan, with the checks of insert_run()."""
    with psycopg.connect(conninfo) as conn:
        return insert_run(conn, scan_id, budget_usd, models)


def insert_run(
    conn: psycopg.Connection, scan_id: str, budget_usd: Decimal, models: Sequence[str]
) -> TriageRun:
    """Records a running triage run of the scan in the caller's transaction. Raises LookupError
    for a scan that doesn't exist, and ValueError for a scan that hasn't ended as completed or
    partial, a budget that isn't above 0, or anything but one or two different models."""
    if not 1 <= len(models) <= 2 or len(set(models)) != len(models):
        raise ValueError(f"a triage run has one model or two different ones, not {models}")
    if budget_usd <= 0:
        raise ValueError(f"a triage run's budget is above 0, not {budget_usd}")
    check_scan(conn, scan_id)
    second = models[1] if len(models) == 2 else None
    params = {
        "scan_id": scan_id,
        "model": models[0],
        "second_model": second,
        "budget_usd": budget_usd,
    }
    run_id = conn.execute(INSERT_RUN, params).fetchone()[0]
    return TriageRun(run_id, scan_id, models[0], second, budget_usd)


def check_scan(conn: psycopg.Connection, scan_id: str) -> None:
    """Raises LookupError for a scan that doesn't exist, and ValueError for one that hasn't ended
    as completed or partial, since findings it stores later would never be triaged."""
    scan = conn.execute(SCAN, {"scan_id": scan_id}).fetchone()
    if scan is None:
        raise LookupError(f"no scan {scan_id}")
    if scan[0] not in GROUPABLE:
        raise ValueError(
            f"scan {scan_id} is {scan[0]}, only a completed or partial scan is triaged"
        )


def triage_scan(
    conninfo: str,
    scan_id: str,
    budget_usd: Decimal,
    models: Sequence[str],
    *,
    data_dir: Path,
    providers: Mapping[str, LLMProvider] | None = None,
    catalog: Catalog | None = None,
    effort: str | None = None,
    job_id: str | None = None,
    progress: Callable[[TriageItem, Verdict], None] | None = None,
) -> TriageResult:
    """Groups the scan, unless it was grouped before, and checks each of its items, within
    budget_usd. The scan's checkout is in data_dir/scans/<scan ID>/src, where the worker keeps
    it. Without providers, the ones whose API keys are set are used. progress, if given, gets
    each item with its verdict as soon as it is decided.

    Raises before it records a run as check_scan() does, and when the checkout is gone or a
    model is unknown or has no provider."""
    with psycopg.connect(conninfo) as conn:
        check_scan(conn, scan_id)
    catalog = catalog if catalog is not None else load_catalog()
    providers = providers if providers is not None else providers_from_env(catalog)
    for model in models:
        provider = catalog.get(model).provider
        if provider not in providers:
            raise ValueError(f"{model} needs the {provider} provider, check its API key in .env")
    checkout = Path(data_dir) / "scans" / scan_id / "src"
    if not checkout.is_dir():
        raise FileNotFoundError(f"the checkout of scan {scan_id} is gone, no {checkout}")

    run = start_run(conninfo, scan_id, budget_usd, models)
    store = PostgresCallStore(conninfo)
    client = LLMClient(
        providers,
        catalog,
        Budget(budget_usd),
        store,
        store,
        job_id=job_id,
        triage_run_id=run.id,
    )
    reader = CheckoutReader(checkout)
    lookup = TreeSitterFunctionLookup(reader)
    items: list[TriageItem] = []
    verdicts: dict[str, Verdict] = {}
    groups: list[Group] | None = None
    status, error = "finished", None
    try:
        with psycopg.connect(conninfo) as conn:
            grouped = conn.execute(ALREADY_GROUPED, {"scan_id": scan_id}).fetchone()[0]
        if not grouped:
            ask = LLMStep(client, run.model, run.second_model, lookup, effort=effort)
            steps = [SimilarityStep(lookup), ask]
            groups = group_scan(conninfo, scan_id, lookup, steps, triage_run_id=run.id)
        items = scan_items(conninfo, scan_id, ContextCollector(reader, lookup=lookup))
        tools = AgentTools(reader, scan_flagged(conninfo, scan_id))
        check = FalsePositiveCheck(client, tools, models, effort=effort)
        for item in items:
            verdicts[item.item_id] = check.check(item)
            _update_cost(conninfo, run.id)
            if progress is not None:
                progress(item, verdicts[item.item_id])
    except BudgetExceeded:
        status = "stopped_at_budget"
    except ProviderError as stopped:
        status, error = "failed", f"{type(stopped).__name__}: {stopped}"
    except BaseException as failed:
        _finish(conninfo, run, "failed", f"{type(failed).__name__}: {failed}")
        raise
    return TriageResult(_finish(conninfo, run, status, error), items, verdicts, groups)


def _update_cost(conninfo: str, run_id: str) -> None:
    with psycopg.connect(conninfo) as conn:
        conn.execute(UPDATE_COST, {"id": run_id})


def _finish(conninfo: str, run: TriageRun, status: str, error: str | None) -> TriageRun:
    with psycopg.connect(conninfo) as conn:
        row = conn.execute(FINISH, {"id": run.id, "status": status, "error": error}).fetchone()
    cost = run.cost_usd if row is None else row[0]
    return replace(run, status=status, error=error, cost_usd=cost)
