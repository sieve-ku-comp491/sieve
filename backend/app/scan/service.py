"""The scan service (docs/class-diagrams.md, docs/sequences.md "Scan and import").

start_scan() runs in the API: it checks the repository against the scope before anything is
created, then stores the scan with its job. The scope is the scope file, together with the
repositories that the account added by their link. run_scan() runs in the worker: it checks the
scope again, exports the commit from the URL in the scope entry, finds the languages, runs the
plug-ins for them, at most two at a time, turns each succeeded run's SARIF file into findings with
the plug-in's adapter and stores them. Both read the plug-ins again for every scan, so one that
was added, removed or turned off needs no restart.
"""

import logging
from collections.abc import Callable, Collection, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from app.adapters import AdapterError, AdapterRegistry, AdapterResult
from app.checkout import CheckoutReader
from app.runner.languages import detect_languages
from app.runner.manifest import ManifestError, PluginManifest, PluginRegistry
from app.runner.runner import (
    PluginRun,
    PluginRunner,
    Reason,
    RunLog,
    RunStatus,
    ScanTarget,
    scan_status,
)
from app.runner.sarif import SarifValidator
from app.scan.exporter import CheckoutExporter, ExportError, split_ref
from app.scan.scope import (
    OutOfScope,
    ScopeEntry,
    ScopeError,
    ScopeFile,
    UrlError,
    normalize_url,
)
from app.store.runs import ScanRequest

log = logging.getLogger(__name__)

MAX_PARALLEL_RUNS = 2
# The reason of a repository that has no entry in the scope file.
ADDED_BY_LINK = "added by its link on GitHub"


class NoQueue(RuntimeError):
    """The scan passed the scope check, but there is no database to queue it in."""


class PluginChoiceError(ValueError):
    """A scan whose list of plug-ins is empty, or names one that doesn't exist or is turned off,
    or any scan while every plug-in is turned off."""


@dataclass(frozen=True)
class StartedScan:
    scan_id: str
    job_id: str
    repo_url: str


class ScanQueue(Protocol):
    def create_scan(
        self,
        repo_url: str,
        commit_sha: str | None,
        requested_ref: str | None,
        plugins: Sequence[str] | None = None,
    ) -> tuple[str, str]: ...


class ScanStore(Protocol):
    def get_scan(self, scan_id: str) -> ScanRequest: ...

    def update_scan(
        self,
        scan_id: str,
        status: str,
        *,
        error: str | None = None,
        languages: list[str] | None = None,
        commit_sha: str | None = None,
    ) -> None: ...

    def create_run(self, scan_id: str, plugin: PluginManifest) -> PluginRun: ...

    def update(self, run: PluginRun) -> None: ...

    def save_findings(self, run: PluginRun, result: AdapterResult) -> list[str]: ...


class ScanService:
    def __init__(
        self,
        scope_path: Path,
        *,
        queue: ScanQueue | None = None,
        store: ScanStore | None = None,
        exporter: CheckoutExporter | None = None,
        plugins: Callable[[], PluginRegistry] | None = None,
        runner: PluginRunner | None = None,
        adapters: AdapterRegistry | None = None,
        data_dir: Path = Path("/data"),
        repositories: Callable[[], Collection[str]] | None = None,
    ):
        self.scope_path = scope_path
        self.repositories = repositories
        self.queue = queue
        self.store = store
        self.exporter = exporter or CheckoutExporter()
        self.plugins = plugins
        self.runner = runner
        self.adapters = adapters or AdapterRegistry()
        self.data_dir = data_dir
        self.validator = SarifValidator()
        self.log = RunLog(data_dir)

    def start_scan(
        self, repo_url: str, commit: str | None = None, plugins: Sequence[str] | None = None
    ) -> StartedScan:
        """Checks the repository against the scope and queues the scan. plugins, if given,
        are the names of the plug-ins to run, each once in the order given. Raises ScopeError,
        UrlError, OutOfScope, RefError, ManifestError or PluginChoiceError, and then nothing has
        been created."""
        entry = self._allows(repo_url)
        commit_sha, requested_ref = split_ref(commit)
        registry = self.plugins() if self.plugins is not None else PluginRegistry([])
        chosen = _chosen(plugins, registry)
        if self.queue is None:
            raise NoQueue("DATABASE_URL is not set")
        url = entry.normalized_url
        scan_id, job_id = self.queue.create_scan(url, commit_sha, requested_ref, chosen)
        return StartedScan(scan_id, job_id, url)

    def _allows(self, repo_url: str) -> ScopeEntry:
        """The scope file's entry for the repository, or one for a repository that the account
        added itself. Raises what ScopeFile.load() and allows() do."""
        scope = ScopeFile.load(self.scope_path)
        try:
            return scope.allows(repo_url)
        except OutOfScope:
            if self.repositories is None:
                raise
            url = normalize_url(repo_url)
            if url not in self.repositories():
                raise OutOfScope(url, self.scope_path, links=True) from None
            return ScopeEntry(url, ADDED_BY_LINK)

    def run_scan(self, scan_id: str) -> str:
        """Runs a queued scan to its end and returns its final status."""
        store = self._need(self.store)
        scan = store.get_scan(scan_id)
        store.update_scan(scan_id, "running")
        source = self.data_dir / "scans" / scan_id / "src"
        try:
            entry = self._allows(scan.repo_url)
            registry = self._need(self.plugins)()
            # A chosen plug-in can be removed or turned off while the scan waits.
            _chosen(scan.plugins, registry)
            commit_sha = self.exporter.export(entry, scan.commit_sha or scan.requested_ref, source)
            languages = detect_languages(source)
        except (
            ScopeError,
            UrlError,
            OutOfScope,
            ManifestError,
            PluginChoiceError,
            ExportError,
        ) as error:
            store.update_scan(scan_id, "failed", error=str(error))
            return "failed"
        store.update_scan(scan_id, "running", languages=languages, commit_sha=commit_sha)

        plugins = registry.for_languages(set(languages))
        if scan.plugins is not None:
            plugins = [plugin for plugin in plugins if plugin.name in scan.plugins]
            if not plugins:
                error = (
                    f"none of the chosen plug-ins ({', '.join(scan.plugins)}) reads the "
                    f"languages of the checkout ({', '.join(languages) or 'none found'})"
                )
                store.update_scan(scan_id, "failed", error=error)
                return "failed"
        runs = self._run_plugins(ScanTarget(scan_id, scan.repo_url), plugins, source)
        status = scan_status(runs)
        error = None
        if status == "failed":
            error = "every plug-in run failed or timed out"
        store.update_scan(scan_id, status, error=error)
        return status

    def _run_plugins(
        self, target: ScanTarget, plugins: list[PluginManifest], source: Path
    ) -> list[PluginRun]:
        """Creates every run as pending first, so the runs exist before any container starts,
        then runs them at most two at a time. Each succeeded run's findings are stored as soon
        as it ends, in this thread, one run at a time."""
        store = self._need(self.store)
        runner = self._need(self.runner)
        planned = [(plugin, store.create_run(target.scan_id, plugin)) for plugin in plugins]
        runs = []
        with ThreadPoolExecutor(max_workers=MAX_PARALLEL_RUNS) as pool:
            futures = {}
            for plugin, run in planned:
                try:
                    self.adapters.get(plugin.adapter)
                except AdapterError as error:
                    runs.append(self._fail(run, f"runner error: {error}"))
                    continue
                futures[pool.submit(runner.run, target, plugin, run)] = plugin
            for future in as_completed(futures):
                run = future.result()
                if run.status == RunStatus.SUCCEEDED:
                    run = self._import(futures[future], run, source)
                runs.append(run)
        return runs

    def _import(self, plugin: PluginManifest, run: PluginRun, source: Path) -> PluginRun:
        """Converts the run's SARIF file with the plug-in's adapter and stores the findings."""
        try:
            sarif = self.validator.validate(self.data_dir / (run.sarif_path or ""))
            result = self.adapters.get(plugin.adapter).to_findings(
                sarif, run, CheckoutReader(source)
            )
            for warning in result.warnings:
                self.log.append(run.run_id, warning)
            if result.more_warnings:
                self.log.append(run.run_id, f"{result.more_warnings} more warnings")
            dropped = ", ".join(f"{n} {reason}" for reason, n in sorted(result.dropped.items()))
            self.log.append(
                run.run_id,
                f"adapter {plugin.adapter}: {len(result.findings)} findings, "
                f"{result.dropped_count} results dropped" + (f" ({dropped})" if dropped else ""),
            )
            self._need(self.store).save_findings(run, result)
        except Exception as error:
            log.exception("storing the findings of run %s failed", run.run_id)
            return self._fail(run, f"runner error while storing findings: {error}")
        return run

    def _fail(self, run: PluginRun, message: str) -> PluginRun:
        self.log.append(run.run_id, message)
        run.log_path = run.log_path or f"runs/{run.run_id}/log"
        run.status = RunStatus.FAILED
        run.reason = Reason.RUNNER_ERROR
        run.finished_at = datetime.now(UTC)
        self._need(self.store).update(run)
        return run

    @staticmethod
    def _need[T](value: T | None) -> T:
        if value is None:
            raise RuntimeError("the scan service was created without what run_scan needs")
        return value


def _chosen(plugins: Sequence[str] | None, registry: PluginRegistry) -> list[str] | None:
    """The plug-ins a scan asks for, each once, or None when it asks for none in particular."""
    on = [plugin.name for plugin in registry.all()]
    if not on:
        # The scan would end as completed without findings, like one of clean code.
        raise PluginChoiceError("no plug-in is turned on")
    if plugins is None:
        return None
    chosen = list(dict.fromkeys(plugins))
    if not chosen:
        raise PluginChoiceError("choose at least one plug-in, or leave plugins out")
    missing = [name for name in chosen if name not in on]
    if missing:
        raise PluginChoiceError(
            f"not a plug-in that is turned on: {', '.join(map(repr, missing))}. "
            f"Turned on are {', '.join(on)}."
        )
    return chosen
