"""The worker: takes jobs from the queue and runs them (docs/architecture.md, "Background jobs").

python -m app.worker runs until it is stopped. It handles scan jobs, triage jobs, which run a
triage run that app.triage.run.queue_triage() recorded, report_draft jobs, which the API queues
through app.reports.jobs, poc_guide and poc_check jobs, which it queues through app.poc.jobs
(docs/poc.md), and plugin_add and plugin_remove jobs, which it queues through app.plugins.store
(docs/interfaces.md, "Adding and removing a plug-in"). When a scan job ends with the scan completed
or partial, the worker queues the scan's triage run, with a budget of US$0.02 for each finding that
isn't hidden (requirement N1), so a scan goes on to triage without a step outside Sieve (T5.2).
Sieve runs exactly one worker. When it starts, every job still marked as running was interrupted:
the job is marked failed, with its scan and the scan's unfinished plug-in runs, or with its triage
run, and the scan's containers are removed, together with the containers and networks of any PoC
check that was running.

Settings, from the environment: DATABASE_URL, SIEVE_SCOPE_FILE, SIEVE_PLUGINS_DIR, the runner's
SIEVE_DATA_DIR, SIEVE_DATA_VOLUME, SIEVE_BUILD_NETWORK and DOCKER_SOCKET (plugins/README.md),
the LLM API keys (docs/llm-provider.md), and SIEVE_TRIAGE_MODELS, the triage run's model and
second model separated by a comma, deepseek-flash,gpt-6-luna by default (docs/evaluation.md,
"The two models"). SIEVE_TRIAGE_MODELS=off queues no triage after a scan. SIEVE_TRIAGE_WORKERS
is how many items a triage job triages at a time, 32 by default and at most 32.

With SIEVE_ACCOUNTS=on, each job runs with the data of its account only (app.store.accounts), and
the LLM API keys and the models are those that the account connected (app.llm.keys), which
SIEVE_KEYS_SECRET opens. Those of the environment are not used then.
"""

import logging
import os
import signal
import sys
import time
from collections.abc import Callable, Mapping
from contextlib import suppress
from pathlib import Path

from app.adapters import AdapterRegistry
from app.llm.catalog import load_catalog
from app.llm.keys import KeyStore, keys_secret, models_for, providers_with, publish
from app.llm.provider import LLMProvider
from app.plugins.catalog import PluginCatalog
from app.plugins.jobs import run_plugin_job, uploads_on
from app.plugins.package import PluginRefused
from app.plugins.store import ADD, REMOVE, PluginStore
from app.poc.jobs import GUIDE, run_check_job, run_guide_job
from app.poc.sandbox import DockerSandbox
from app.reports.jobs import run_draft_job
from app.runner import DockerEngine, PluginRunner, RunnerSettings
from app.scan.exporter import CheckoutExporter
from app.scan.repositories import RepositoryStore
from app.scan.scope import DEFAULT_SCOPE_FILE
from app.scan.service import ScanService
from app.store.accounts import accounts_on, for_account
from app.store.jobs import Job, PostgresJobQueue
from app.store.runs import PostgresRunStore
from app.triage.run import (
    DEFAULT_WORKERS,
    MAX_WORKERS,
    NothingToTriage,
    ask_triage,
    load_run,
    run_triage,
    triage_models,
)

log = logging.getLogger("app.worker")

KINDS = ["scan", "triage", "report_draft", "poc_guide", "poc_check", ADD, REMOVE]
POLL_SECONDS = 2.0

# The scan statuses that triage takes (app.dedup.store.GROUPABLE).
TRIAGED = ("completed", "partial")


def triage_workers(value: str | None) -> int:
    """The number of SIEVE_TRIAGE_WORKERS, from 1 to MAX_WORKERS. An empty or unset value gives
    DEFAULT_WORKERS."""
    if value is None or not value.strip():
        return DEFAULT_WORKERS
    try:
        workers = int(value.strip())
    except ValueError:
        workers = 0
    if not 1 <= workers <= MAX_WORKERS:
        raise ValueError(f"SIEVE_TRIAGE_WORKERS is a number from 1 to {MAX_WORKERS}, not {value!r}")
    return workers


def triage_job(
    conninfo: str,
    job: Job,
    *,
    data_dir: Path,
    workers: int,
    providers: Mapping[str, LLMProvider] | None = None,
) -> str:
    """Runs the triage run of a triage job with that many workers and returns its status. Without
    providers, those whose API keys are set in the environment are used."""
    run = load_run(conninfo, str(job.payload["triage_run_id"]))
    result = run_triage(
        conninfo, run, data_dir=data_dir, job_id=job.id, workers=workers, providers=providers
    )
    return result.run.status


class Worker:
    """service gives the scan service that works for a job's account. triage runs a triage job and
    returns its run's status. draft runs a report_draft job, poc a poc_guide or poc_check job and
    plugin a plugin_add or plugin_remove job, and each returns what the log says about it. Without
    them, those jobs fail. after_scan gets each scan job that ended with the scan completed or
    partial, to queue its triage. An error there is logged and leaves the scan and its job as they
    are. sandbox, when given, removes what an interrupted PoC check left."""

    def __init__(
        self,
        queue: PostgresJobQueue,
        service: Callable[[Job], ScanService],
        runner: PluginRunner,
        triage: Callable[[Job], str] | None = None,
        after_scan: Callable[[Job], None] | None = None,
        draft: Callable[[Job], str] | None = None,
        poc: Callable[[Job], str] | None = None,
        plugin: Callable[[Job], str] | None = None,
        sandbox: DockerSandbox | None = None,
    ):
        self.queue = queue
        self.service = service
        self.runner = runner
        self.triage = triage
        self.after_scan = after_scan
        self.draft = draft
        self.poc = poc
        self.plugin = plugin
        self.sandbox = sandbox

    def recover(self) -> None:
        for scan_id in self.queue.recover_interrupted():
            log.warning("scan %s was interrupted, removing its containers", scan_id)
            self.runner.remove_leftovers(scan_id)
        if self.sandbox is not None:
            self.sandbox.remove()

    def run_next(self) -> bool:
        """Runs the oldest queued job, if there is one. Returns whether there was."""
        job = self.queue.claim(KINDS)
        if job is None:
            return False
        log.info("job %s: %s %s", job.id, job.kind, job.payload)
        try:
            status = self._run(job)
        except PluginRefused as error:
            log.info("job %s: the plug-in is refused: %s", job.id, error)
            self.queue.finish(job.id, error=str(error))
        except Exception as error:
            log.exception("job %s failed", job.id)
            message = f"{type(error).__name__}: {error}"
            self._fail_scan(job, message)
            self.queue.finish(job.id, error=message)
        else:
            log.info("job %s finished, the %s is %s", job.id, job.kind, status)
            self.queue.finish(job.id)
            if job.kind == "scan" and status in TRIAGED:
                self._after_scan(job)
        return True

    def _after_scan(self, job: Job) -> None:
        if self.after_scan is None:
            return
        try:
            self.after_scan(job)
        except Exception:
            log.exception("job %s: the triage of its scan could not be queued", job.id)

    def _run(self, job: Job) -> str:
        if job.kind == "triage":
            if self.triage is None:
                raise RuntimeError("this worker runs no triage jobs")
            return self.triage(job)
        if job.kind == "report_draft":
            if self.draft is None:
                raise RuntimeError("this worker drafts no reports")
            return self.draft(job)
        if job.kind in ("poc_guide", "poc_check"):
            if self.poc is None:
                raise RuntimeError("this worker runs no PoC jobs")
            return self.poc(job)
        if job.kind in (ADD, REMOVE):
            if self.plugin is None:
                raise RuntimeError("this worker adds and removes no plug-ins")
            return self.plugin(job)
        return self.service(job).run_scan(str(job.payload["scan_id"]))

    def _fail_scan(self, job: Job, message: str) -> None:
        scan_id = job.payload.get("scan_id")
        if scan_id:
            with suppress(Exception):
                self.service(job).store.update_scan(str(scan_id), "failed", error=message)

    def forever(self, poll_seconds: float = POLL_SECONDS) -> None:
        self.recover()
        log.info("waiting for jobs")
        while True:
            if not self.run_next():
                time.sleep(poll_seconds)


def stop_on_sigterm() -> None:
    """Makes SIGTERM end the worker as Ctrl+C does. Docker stops a container with SIGTERM, and
    Python started with exec as the container's first process would ignore it until Docker kills
    it 10 s later, without running a finally block. As KeyboardInterrupt it unwinds the job, so
    the job's own clean-up runs: a PoC check removes its target, PoC container and network, and
    a plug-in run its container. The job stays marked as running, and recover() marks it failed
    when the worker starts again."""
    signal.signal(signal.SIGTERM, signal.default_int_handler)


def queue_scan_triage(
    conninfo: str, scan_id: str, models: tuple[str, ...]
) -> tuple[str, str] | None:
    """Queues the triage run of a scan that ended, as ask_triage() does, and returns the run's and
    the job's IDs. A scan without findings has nothing to triage, and nothing is queued without
    models; both return None."""
    if not models:
        return None
    try:
        return ask_triage(conninfo, scan_id, models)
    except NothingToTriage as nothing:
        log.info("%s", nothing)
        return None


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    conninfo = os.environ.get("DATABASE_URL")
    if not conninfo:
        print("DATABASE_URL is not set", file=sys.stderr)
        return 2
    try:
        models = triage_models(os.environ.get("SIEVE_TRIAGE_MODELS"))
        workers = triage_workers(os.environ.get("SIEVE_TRIAGE_WORKERS"))
        secret = keys_secret(os.environ.get("SIEVE_KEYS_SECRET")) if accounts_on() else None
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2
    catalog = load_catalog()
    unknown = [model for model in models if model not in catalog]
    if unknown:
        print(f"SIEVE_TRIAGE_MODELS: not in models.json: {', '.join(unknown)}", file=sys.stderr)
        return 2

    settings = RunnerSettings.from_env()
    engine = DockerEngine.from_env()
    sandbox = DockerSandbox.from_env()
    exporter = CheckoutExporter()
    plugins_dir = Path(os.environ.get("SIEVE_PLUGINS_DIR", "/plugins"))
    if secret is not None:
        publish(conninfo, secret)
        log.info("triage after each scan: with the API keys of its account")
    else:
        log.info("triage after each scan: %s, %d at a time", ", ".join(models) or "off", workers)

    # Every part of a job gets the database as the job's account sees it.
    def database(job: Job) -> str:
        return for_account(conninfo, job.account_id)

    def runner(job: Job | None = None) -> PluginRunner:
        store = PostgresRunStore(conninfo if job is None else database(job))
        return PluginRunner(engine, store, settings)

    def plugins(job: Job) -> PluginCatalog:
        return PluginCatalog(plugins_dir, PluginStore(database(job)))

    def service(job: Job) -> ScanService:
        return ScanService(
            Path(os.environ.get("SIEVE_SCOPE_FILE", DEFAULT_SCOPE_FILE)),
            store=PostgresRunStore(database(job)),
            exporter=exporter,
            plugins=plugins(job).enabled,
            runner=runner(job),
            adapters=AdapterRegistry(),
            data_dir=settings.data_dir,
            repositories=RepositoryStore(database(job)).reasons,
        )

    def providers(job: Job) -> dict[str, LLMProvider] | None:
        """Those of the account's API keys, or None for those of the environment."""
        if secret is None:
            return None
        return providers_with(KeyStore(database(job)).open(secret), catalog)

    def triage(job: Job) -> str:
        return triage_job(
            database(job),
            job,
            data_dir=settings.data_dir,
            workers=workers,
            providers=providers(job),
        )

    def draft(job: Job) -> str:
        # The worker writes no export, so the service gets no folder it could write one to.
        report_id = run_draft_job(
            database(job),
            job.id,
            job.payload,
            data_dir=settings.data_dir,
            exports_dir=settings.data_dir / "exports",
            providers=providers(job),
        )
        return f"drafted as {report_id}"

    def poc(job: Job) -> str:
        if job.kind == GUIDE:
            return run_guide_job(
                database(job),
                job.id,
                job.payload,
                data_dir=settings.data_dir,
                providers=providers(job),
            )
        return run_check_job(database(job), job.id, job.payload, sandbox=sandbox)

    def plugin(job: Job) -> str:
        return run_plugin_job(
            job, catalog=plugins(job), engine=engine, exporter=exporter, uploads=uploads_on()
        )

    def after_scan(job: Job) -> None:
        chosen = models
        if secret is not None:
            chosen = models_for([key.provider for key in KeyStore(database(job)).saved()])
        scan_id = str(job.payload["scan_id"])
        queued = queue_scan_triage(database(job), scan_id, chosen)
        if queued is not None:
            log.info("scan %s: triage run %s queued as job %s", scan_id, *queued)

    stop_on_sigterm()
    try:
        Worker(
            PostgresJobQueue(conninfo),
            service,
            runner(),
            triage,
            after_scan=after_scan,
            draft=draft,
            poc=poc,
            plugin=plugin,
            sandbox=sandbox,
        ).forever()
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
