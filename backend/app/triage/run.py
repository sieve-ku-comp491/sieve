"""A triage run of one scan: grouping, the false-positive check and the score step, all charged
to the run's budget (T3.3 and T3.4, docs/interfaces.md, Triage API, Entry point).

A run is recorded in triage_runs before anything else, by triage_scan() for the command line or
by queue_triage() together with the triage job that the worker runs. Every LLM call of the run
goes through one LLMClient with the run's Budget and ID, so each of its rows in llm_calls has the
run's triage_run_id, and the run's cost is the sum of their cost_usd (requirement N1). The scan
is grouped first, unless it was grouped before: the rules, text similarity and the LLM step,
with the run's models and the tree-sitter lookup on the checkout. Then each item that no earlier
run decided is checked and scored, and its verdict is saved with its severity and the calls
behind both in one transaction (requirement N3). An item that no model gave an answer for, or
that the score step gives no severity, is left for the next run. A run with more than one worker
triages that many items at a time, each in a thread of its own, since an item's time goes mostly
to waiting for the API.

The run stops at the first call its budget can't cover, as stopped_at_budget: the items it
saved keep their verdicts, and the next run triages the rest. A provider error stops it as
failed, with the error, also one while grouping, which then saves no groups, and so does any
other error, which is raised again. With several workers, no item starts after the first error
or Ctrl+C, and the run ends once the items already started have ended, so the calls it paid for
are not lost. Its cost is written after each item, so a client can follow it, and when it ends.
"""

import logging
import signal
import threading
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import closing
from dataclasses import dataclass, replace
from decimal import Decimal
from functools import partial
from itertools import islice
from pathlib import Path

import psycopg
from psycopg.types.json import Jsonb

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
from app.store.jobs import INSERT_JOB
from app.triage.check import FalsePositiveCheck, Verdict
from app.triage.severity import Severity, SeverityScore
from app.triage.tools import AgentTools

log = logging.getLogger(__name__)

LIMIT_PER_FINDING = Decimal("0.20")
"""What a run may spend at most for each finding of its scan. The budget of N1, which the cost of
the runs is measured against, is US$0.02 (docs/evaluation.md, Budget per finding). The limit is
higher, so that a more expensive model isn't cut off."""
DEFAULT_WORKERS = 32
"""How many items python -m app.triage and the worker's triage jobs triage at a time, unless
told otherwise. run_triage() itself triages one item at a time unless it is given workers."""
MAX_WORKERS = 32
"""The most items a run triages at a time. Each item in flight uses one database connection at a
time, and PostgreSQL allows 100 by default, which the API and the worker share."""
MIN_BUDGET = Decimal("0.0001")
"""The smallest budget that triage_runs.budget_usd, a numeric(10, 4), holds as it is. A budget
below US$0.00005 would be rounded to 0 there."""

SCAN = "SELECT status FROM scans WHERE id = %(scan_id)s"
COUNT_FINDINGS = "SELECT count(*) FROM findings WHERE scan_id = %(scan_id)s AND NOT hidden"

INSERT_RUN = """
INSERT INTO triage_runs (scan_id, model, second_model, budget_usd)
VALUES (%(scan_id)s, %(model)s, %(second_model)s, %(budget_usd)s)
RETURNING id::text
"""

# One run of a scan at a time: a session lock on the scan, held until the run ends, so a second
# run doesn't pay for the same items, and a run whose process died releases it. triage_scan()
# takes it before it records its run.
LOCK_SCAN = "SELECT pg_try_advisory_lock(hashtextextended(%(scan_id)s, 491))"

# Whether the worker has the run t in its queue or is running it.
HAS_JOB = """EXISTS (
        SELECT 1 FROM jobs j
        WHERE j.payload ->> 'triage_run_id' = t.id::text AND j.status IN ('queued', 'running')
    )"""

# With the scan's lock held, a running run of the scan with no queued or running job is one
# whose process died, such as a python -m app.triage that was killed, since triage_scan()
# records a run only with the lock held. A run that start_run() recorded for a later
# run_triage() without a job would be ended too, which is why the worker's runs are recorded
# with their job by queue_triage().
INTERRUPTED_RUNS = f"""
UPDATE triage_runs t
SET status = 'failed', error = 'interrupted', finished_at = now(),
    cost_usd = (SELECT coalesce(sum(cost_usd), 0) FROM llm_calls WHERE triage_run_id = t.id)
WHERE t.scan_id = %(scan_id)s AND t.status = 'running' AND t.id <> %(run_id)s
    AND NOT {HAS_JOB}
"""

RUNNING = f"""
SELECT 1 FROM triage_runs t
WHERE t.scan_id = %(scan_id)s AND t.status = 'running' AND {HAS_JOB} LIMIT 1
"""

RUN_COST = "(SELECT coalesce(sum(cost_usd), 0) FROM llm_calls WHERE triage_run_id = %(id)s)"

SELECT_RUN = """
SELECT id::text, scan_id::text, model, second_model, budget_usd, status, cost_usd, error
FROM triage_runs WHERE id = %(id)s
"""

# The items an earlier run of the scan decided, by finding or group ID.
DECIDED = """
SELECT coalesce(v.group_id, v.finding_id)::text
FROM verdicts v JOIN triage_runs t ON t.id = v.triage_run_id
WHERE t.scan_id = %(scan_id)s
"""

INSERT_VERDICT = """
INSERT INTO verdicts (
    triage_run_id, finding_id, group_id, verdict, reasoning, cited_lines, injection_suspected,
    injection_lines, model_version, cvss_v4_vector, cvss_v4_score, cvss_v4_level,
    cvss_v4_justifications, cvss_v31_vector, cvss_v31_score, cvss_v31_level,
    cvss_v31_justifications
) VALUES (
    %(run)s, %(finding)s, %(group)s, %(verdict)s, %(reasoning)s, %(cited)s, %(suspected)s,
    %(injection)s, %(model)s, %(v4_vector)s, %(v4_score)s, %(v4_level)s, %(v4_why)s,
    %(v31_vector)s, %(v31_score)s, %(v31_level)s, %(v31_why)s
)
RETURNING id::text
"""

INSERT_CALL = """
INSERT INTO verdict_llm_calls (verdict_id, llm_call_id, role) VALUES (%s, %s, %s)
ON CONFLICT DO NOTHING
"""

UPDATE_COST = f"UPDATE triage_runs SET cost_usd = {RUN_COST} WHERE id = %(id)s RETURNING cost_usd"

FINISH = f"""
UPDATE triage_runs
SET status = %(status)s, error = %(error)s, cost_usd = {RUN_COST}, finished_at = now()
WHERE id = %(id)s AND status = 'running'
RETURNING cost_usd
"""


# The order the pilot chose: the first model checks every item, and the second decides the
# items the first leaves unsure (docs/evaluation.md, "The two models").
DEFAULT_TRIAGE_MODELS = ("deepseek-flash", "gpt-6-luna")


def triage_models(value: str | None) -> tuple[str, ...]:
    """The models of SIEVE_TRIAGE_MODELS: one, or two separated by a comma. An empty or unset
    value gives the default ones, and off gives none, so no triage is queued."""
    if value is None or not value.strip():
        return DEFAULT_TRIAGE_MODELS
    if value.strip().lower() == "off":
        return ()
    models = tuple(model.strip() for model in value.split(","))
    if not 1 <= len(models) <= 2 or not all(models) or len(set(models)) != len(models):
        raise ValueError(
            f"SIEVE_TRIAGE_MODELS is one model or two different ones separated by a comma, "
            f"not {value!r}"
        )
    return models


class ScanBusy(ValueError):
    """Another triage run of the scan is running."""


class NothingToTriage(ValueError):
    """The scan has no finding that a triage run could decide."""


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
    """The verdict of each item the run finished with, by item ID, saved or not."""
    severities: dict[str, Severity]
    """The severity of each item the run scored, by item ID. An item with both was saved."""
    decided_before: set[str]
    """The items an earlier run had decided, which this one skipped."""
    groups: list[Group] | None
    """The groups the run made, or None when the scan was grouped before."""


def scan_budget(conninfo: str, scan_id: str) -> Decimal:
    """LIMIT_PER_FINDING for each finding of the scan that isn't hidden."""
    with psycopg.connect(conninfo) as conn:
        return _budget(conn, scan_id)


def _budget(conn: psycopg.Connection, scan_id: str) -> Decimal:
    count = conn.execute(COUNT_FINDINGS, {"scan_id": scan_id}).fetchone()[0]
    return LIMIT_PER_FINDING * count


def start_run(conninfo: str, scan_id: str, budget_usd: Decimal, models: Sequence[str]) -> TriageRun:
    """Records a running triage run of the scan, with the checks of insert_run()."""
    with psycopg.connect(conninfo) as conn:
        return insert_run(conn, scan_id, budget_usd, models)


def insert_run(
    conn: psycopg.Connection, scan_id: str, budget_usd: Decimal, models: Sequence[str]
) -> TriageRun:
    """Records a running triage run of the scan in the caller's transaction. Raises LookupError
    for a scan that doesn't exist, and ValueError for a scan that hasn't ended as completed or
    partial, a budget below MIN_BUDGET, or anything but one or two different models."""
    if not 1 <= len(models) <= 2 or len(set(models)) != len(models):
        raise ValueError(f"a triage run has one model or two different ones, not {models}")
    if budget_usd < MIN_BUDGET:
        raise ValueError(f"a triage run's budget is at least US${MIN_BUDGET}, not {budget_usd}")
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


def load_run(conninfo: str, run_id: str) -> TriageRun:
    with psycopg.connect(conninfo) as conn:
        row = conn.execute(SELECT_RUN, {"id": run_id}).fetchone()
    if row is None:
        raise LookupError(f"no triage run {run_id}")
    return TriageRun(*row)


def queue_triage(
    conninfo: str, scan_id: str, budget_usd: Decimal, models: Sequence[str]
) -> tuple[TriageRun, str]:
    """Records a running triage run of the scan and the triage job that runs it in one
    transaction, so a run never waits for a job that isn't there, and returns both. The checks
    are those of insert_run()."""
    with psycopg.connect(conninfo) as conn:
        run = insert_run(conn, scan_id, budget_usd, models)
        job = conn.execute(INSERT_JOB, ("triage", Jsonb({"triage_run_id": run.id}))).fetchone()
    return run, str(job[0])


def ask_triage(conninfo: str, scan_id: str, models: Sequence[str]) -> tuple[str, str]:
    """Queues a triage run of the scan with scan_budget(), and returns the run's and the job's
    IDs. A second request while the worker has a run of the scan raises ScanBusy, and a scan
    without a finding to triage NothingToTriage. A run whose process died doesn't count, and the
    new one ends it. The other errors are those of insert_run()."""
    with psycopg.connect(conninfo) as conn:
        # Held until the transaction ends, so two requests at once queue one run.
        conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"ask_triage:{scan_id}",))
        check_scan(conn, scan_id)
        if conn.execute(RUNNING, {"scan_id": scan_id}).fetchone() is not None:
            raise ScanBusy(f"scan {scan_id} is being triaged already")
        budget = _budget(conn, scan_id)
        if budget <= 0:
            raise NothingToTriage(f"scan {scan_id} has no findings to triage")
        run = insert_run(conn, scan_id, budget, models)
        job = conn.execute(INSERT_JOB, ("triage", Jsonb({"triage_run_id": run.id}))).fetchone()
    return run.id, str(job[0])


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
    cvss_v31: bool = False,
    workers: int = 1,
    progress: Callable[[TriageItem, Verdict, Severity | None], None] | None = None,
) -> TriageResult:
    """Records a triage run of the scan within budget_usd and runs it with run_triage().
    It takes the scan's lock before it records the run, so no other run of the scan can end
    the new one as interrupted before it starts. Raises before it records the run as
    check_scan() does, ScanBusy when another run of the scan holds the lock, and when the
    checkout is gone, a model is unknown or has no provider, or workers isn't from 1 to
    MAX_WORKERS."""
    with psycopg.connect(conninfo) as conn:
        check_scan(conn, scan_id)
    catalog = catalog if catalog is not None else load_catalog()
    providers = providers if providers is not None else providers_from_env(catalog)
    _check_setup(scan_id, models, data_dir, providers, catalog, workers)
    with _lock_scan(conninfo, scan_id) as lock:
        run = start_run(conninfo, scan_id, budget_usd, models)
        return run_triage(
            conninfo,
            run,
            data_dir=data_dir,
            providers=providers,
            catalog=catalog,
            effort=effort,
            cvss_v31=cvss_v31,
            workers=workers,
            progress=progress,
            scan_lock=lock,
        )


def run_triage(
    conninfo: str,
    run: TriageRun,
    *,
    data_dir: Path,
    providers: Mapping[str, LLMProvider] | None = None,
    catalog: Catalog | None = None,
    effort: str | None = None,
    job_id: str | None = None,
    cvss_v31: bool = False,
    workers: int = 1,
    progress: Callable[[TriageItem, Verdict, Severity | None], None] | None = None,
    scan_lock: psycopg.Connection | None = None,
) -> TriageResult:
    """Groups the run's scan, unless it was grouped before, and checks and scores each item
    that no earlier run decided, saving each verdict with its severity. The scan's checkout is
    in data_dir/scans/<scan ID>/src, where the worker keeps it. Without providers, the ones
    whose API keys are set are used. cvss_v31 asks for v3.1 metrics too, for evaluation runs.
    workers is how many items are triaged at a time. progress, if given, gets each item with
    its verdict and severity as soon as it is done, in the caller's thread. scan_lock is a
    connection that holds the scan's lock already, as triage_scan() takes it before it records
    the run. Without one, the run takes the lock itself, and fails with ScanBusy when another
    run of the scan holds it."""
    models = [model for model in (run.model, run.second_model) if model]
    scan_id = run.scan_id
    items: list[TriageItem] = []
    verdicts: dict[str, Verdict] = {}
    severities: dict[str, Severity] = {}
    decided: set[str] = set()
    groups: list[Group] | None = None
    status, error = "finished", None
    lock = scan_lock
    try:
        try:
            if lock is None:
                lock = _lock_scan(conninfo, scan_id)
            lock.execute(INTERRUPTED_RUNS, {"scan_id": scan_id, "run_id": run.id})
            catalog = catalog if catalog is not None else load_catalog()
            providers = providers if providers is not None else providers_from_env(catalog)
            _check_setup(scan_id, models, data_dir, providers, catalog, workers)
            store = PostgresCallStore(conninfo)
            client = LLMClient(
                providers,
                catalog,
                Budget(run.budget_usd),
                store,
                store,
                job_id=job_id,
                triage_run_id=run.id,
            )
            reader = CheckoutReader(Path(data_dir) / "scans" / scan_id / "src")
            lookup = TreeSitterFunctionLookup(reader)
            with psycopg.connect(conninfo) as conn:
                grouped = conn.execute(ALREADY_GROUPED, {"scan_id": scan_id}).fetchone()[0]
                decided = {row[0] for row in conn.execute(DECIDED, {"scan_id": scan_id})}
            if not grouped:
                ask = LLMStep(client, run.model, run.second_model, lookup, effort=effort)
                steps = [SimilarityStep(lookup), ask]
                groups = group_scan(conninfo, scan_id, lookup, steps, triage_run_id=run.id)
            items = scan_items(conninfo, scan_id, ContextCollector(reader, lookup=lookup))
            tools = AgentTools(reader, scan_flagged(conninfo, scan_id))
            check = FalsePositiveCheck(client, tools, models, effort=effort)
            score = SeverityScore(client, tools, models, effort=effort, cvss_v31=cvss_v31)
            triage = partial(_triage_item, conninfo, run.id, check, score)
            todo = [item for item in items if item.item_id not in decided]
            # closing() makes an error in progress wait for the items still running, so the
            # run is marked failed after they are saved.
            with closing(_as_done(triage, todo, workers)) as done:
                for item, verdict, severity in done:
                    verdicts[item.item_id] = verdict
                    if severity is not None:
                        severities[item.item_id] = severity
                    if progress is not None:
                        progress(item, verdict, severity)
        except BudgetExceeded:
            status = "stopped_at_budget"
        except ProviderError as stopped:
            status, error = "failed", f"{type(stopped).__name__}: {stopped}"
        except BaseException as failed:
            _finish(conninfo, run, "failed", f"{type(failed).__name__}: {failed}")
            raise
        run = _finish(conninfo, run, status, error)
    finally:
        if scan_lock is None and lock is not None:
            lock.close()
    return TriageResult(
        run, items, verdicts, severities, decided & {i.item_id for i in items}, groups
    )


def _triage_item(
    conninfo: str, run_id: str, check: FalsePositiveCheck, score: SeverityScore, item: TriageItem
) -> tuple[TriageItem, Verdict, Severity | None]:
    """Checks and scores the item, saves its verdict with its severity, and writes the run's
    cost."""
    verdict = check.check(item)
    # An item no model answered is left for the next run, unscored, since its unsure is the
    # check's own and a cut-off answer, unlike a whole one, isn't cached.
    severity = score.score(item, verdict) if verdict.answered else None
    if severity is not None:
        save_verdict(conninfo, run_id, item, verdict, severity)
    _update_cost(conninfo, run_id)
    return item, verdict, severity


def _as_done[T, R](work: Callable[[T], R], items: Iterable[T], workers: int) -> Iterator[R]:
    """Yields work(item) for each item as it ends. With more than one worker, up to that many
    items run at a time, each in a thread of the pool. After the first error no item starts,
    and the error is raised again once the items already running have ended and their results
    have been yielded. When the generator stops early, on Ctrl+C or because its caller raised,
    it first waits for the items still running, see _wait_for()."""
    if workers == 1:
        for item in items:
            yield work(item)
        return
    todo = iter(items)
    failure: BaseException | None = None
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="triage") as pool:
        # The items start inside the try, so a Ctrl+C while they start still waits for them.
        running: set = set()
        try:
            for item in islice(todo, workers):
                running.add(pool.submit(work, item))
            while running:
                ended, running = wait(running, return_when=FIRST_COMPLETED)
                for future in ended:
                    if future.exception() is None:
                        yield future.result()
                    elif failure is None:
                        failure = future.exception()
                if failure is None:
                    for item in islice(todo, len(ended)):
                        running.add(pool.submit(work, item))
        except BaseException:
            _wait_for(pool, running)
            raise
    if failure is not None:
        raise failure


def _wait_for(pool: ThreadPoolExecutor, running: set) -> None:
    """Waits for the items still running, so the run ends, and frees its scan's lock, only after
    their verdicts are saved, and drops the ones that haven't started. It waits on the pool, not
    only on running, since a Ctrl+C can come after an item started but before running had it. An
    item can take minutes, so it says how many are running, and in the main thread a second
    Ctrl+C only says it is still waiting, instead of stopping the wait as it would on Linux,
    where it interrupts the join of the pool's threads."""
    pending = sum(1 for future in running if not future.done())
    if pending:
        log.warning("waiting for the %d items still running to end and be saved", pending)
    if threading.current_thread() is not threading.main_thread():
        pool.shutdown(wait=True, cancel_futures=True)
        return
    previous = signal.signal(signal.SIGINT, _still_waiting)
    try:
        pool.shutdown(wait=True, cancel_futures=True)
    finally:
        signal.signal(
            signal.SIGINT, previous if previous is not None else signal.default_int_handler
        )


def _still_waiting(signum, frame) -> None:
    log.warning("still waiting for the items running, which end on their own")


def save_verdict(
    conninfo: str, run_id: str, item: TriageItem, verdict: Verdict, severity: Severity
) -> str:
    """Saves the item's verdict with its severity, and links it to every call behind both, in
    one transaction. Returns the verdict's ID."""
    single = len(item.findings) == 1 and item.item_id == item.findings[0].finding_id
    v31 = severity.cvss_v31
    params = {
        "run": run_id,
        "finding": item.item_id if single else None,
        "group": None if single else item.item_id,
        "verdict": verdict.verdict,
        "reasoning": verdict.reasoning,
        "cited": Jsonb([_lines(c) for c in verdict.cited_lines]),
        "suspected": verdict.injection_suspected,
        "injection": Jsonb([_lines(c) for c in verdict.injection_lines]),
        "model": verdict.model,
        "v4_vector": severity.cvss_v4.vector,
        "v4_score": severity.cvss_v4.score,
        "v4_level": severity.cvss_v4.level,
        "v4_why": Jsonb(severity.cvss_v4.justifications),
        "v31_vector": v31.vector if v31 else None,
        "v31_score": v31.score if v31 else None,
        "v31_level": v31.level if v31 else None,
        "v31_why": Jsonb(v31.justifications) if v31 else None,
    }
    with psycopg.connect(conninfo) as conn:
        verdict_id = conn.execute(INSERT_VERDICT, params).fetchone()[0]
        for role, calls in (("verdict", verdict.llm_calls), ("severity", severity.llm_calls)):
            for call_id in calls:
                conn.execute(INSERT_CALL, (verdict_id, call_id, role))
    return verdict_id


def _check_setup(
    scan_id: str,
    models: Sequence[str],
    data_dir: Path,
    providers: Mapping[str, LLMProvider],
    catalog: Catalog,
    workers: int,
) -> None:
    if not 1 <= workers <= MAX_WORKERS:
        raise ValueError(f"a triage run has 1 to {MAX_WORKERS} workers, not {workers}")
    for model in models:
        provider = catalog.get(model).provider
        if provider not in providers:
            raise ValueError(f"{model} needs the {provider} provider, check its API key")
    checkout = Path(data_dir) / "scans" / scan_id / "src"
    if not checkout.is_dir():
        raise FileNotFoundError(f"the checkout of scan {scan_id} is gone, no {checkout}")


def _lock_scan(conninfo: str, scan_id: str) -> psycopg.Connection:
    """A connection that holds the scan's lock until it is closed. Raises ScanBusy when another
    run of the scan holds it."""
    lock = psycopg.connect(conninfo, autocommit=True)
    try:
        if not lock.execute(LOCK_SCAN, {"scan_id": scan_id}).fetchone()[0]:
            raise ScanBusy(f"another triage run of scan {scan_id} is running")
    except BaseException:
        lock.close()
        raise
    return lock


def _lines(lines) -> dict:
    return {"file": lines.file, "start_line": lines.start_line, "end_line": lines.end_line}


def _update_cost(conninfo: str, run_id: str) -> None:
    with psycopg.connect(conninfo) as conn:
        conn.execute(UPDATE_COST, {"id": run_id})


def _finish(conninfo: str, run: TriageRun, status: str, error: str | None) -> TriageRun:
    with psycopg.connect(conninfo) as conn:
        row = conn.execute(FINISH, {"id": run.id, "status": status, "error": error}).fetchone()
    cost = run.cost_usd if row is None else row[0]
    return replace(run, status=status, error=error, cost_usd=cost)
