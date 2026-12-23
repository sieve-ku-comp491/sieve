"""The worker loop on the test database, with a scan service that only records its calls."""

import os
import signal
import time
import uuid
from decimal import Decimal
from pathlib import Path

import psycopg
import pytest

import app.worker as worker_module
from app.store import PostgresRunStore, load_sarif
from app.store.jobs import PostgresJobQueue
from app.triage.run import DEFAULT_TRIAGE_MODELS, load_run, queue_triage, triage_models
from app.worker import (
    Worker,
    queue_scan_triage,
    triage_job,
    triage_workers,
)

PYGOAT = "https://github.com/adeyosemanputra/pygoat"


class RecordingService:
    def __init__(self, store, error: Exception | None = None, ends: str = "completed"):
        self.store = store
        self.error = error
        self.ends = ends
        self.scans: list[str] = []

    def run_scan(self, scan_id: str) -> str:
        self.scans.append(scan_id)
        if self.error:
            raise self.error
        return self.ends


class RecordingRunner:
    def __init__(self):
        self.removed: list[str] = []

    def remove_leftovers(self, scan_id: str) -> None:
        self.removed.append(scan_id)


@pytest.fixture
def queue(database) -> PostgresJobQueue:
    with psycopg.connect(database) as conn:
        conn.execute("UPDATE jobs SET status = 'failed' WHERE status IN ('queued', 'running')")
    return PostgresJobQueue(database)


def status(database, table: str, row_id: str) -> tuple:
    with psycopg.connect(database) as conn:
        sql = f"SELECT status, error FROM {table} WHERE id = %s"
        return conn.execute(sql, (row_id,)).fetchone()


def test_the_worker_runs_a_queued_scan_and_finishes_its_job(database, queue):
    scan_id, job_id = queue.create_scan(PYGOAT, None, "HEAD")
    service = RecordingService(PostgresRunStore(database))
    worker = Worker(queue, lambda job: service, RecordingRunner())
    assert worker.run_next() is True
    assert service.scans == [scan_id]
    assert status(database, "jobs", job_id) == ("succeeded", None)
    assert worker.run_next() is False


def test_an_unexpected_error_fails_the_job_and_its_scan(database, queue):
    scan_id, job_id = queue.create_scan(PYGOAT, None, "HEAD")
    service = RecordingService(PostgresRunStore(database), error=OSError("disk full"))
    Worker(queue, lambda job: service, RecordingRunner()).run_next()
    assert status(database, "jobs", job_id) == ("failed", "OSError: disk full")
    assert status(database, "scans", scan_id) == ("failed", "OSError: disk full")


def test_a_starting_worker_removes_the_containers_of_interrupted_scans(database, queue):
    scan_id, _ = queue.create_scan(PYGOAT, None, "HEAD")
    queue.claim(["scan"])
    runner = RecordingRunner()
    Worker(queue, lambda job: RecordingService(PostgresRunStore(database)), runner).recover()
    assert runner.removed == [scan_id]


def queued_triage(database, queue) -> tuple[str, str]:
    """A triage run of a completed scan, with its job the only one queued."""
    scan_id, _ = queue.create_scan(f"https://example.test/{uuid.uuid4().hex}", None, "HEAD")
    queue.finish(queue.claim(["scan"]).id)
    with psycopg.connect(database) as conn:
        conn.execute("UPDATE scans SET status = 'completed' WHERE id = %s", (scan_id,))
    run, job_id = queue_triage(database, scan_id, Decimal("1.00"), ["deepseek-flash"])
    return run.id, job_id


def test_the_worker_runs_a_triage_job_with_its_triage(database, queue):
    run_id, job_id = queued_triage(database, queue)
    ran = []

    def triage(job) -> str:
        ran.append(job.payload["triage_run_id"])
        return "finished"

    worker = Worker(
        queue, lambda job: RecordingService(PostgresRunStore(database)), RecordingRunner(), triage
    )

    assert worker.run_next() is True
    assert ran == [run_id]
    assert status(database, "jobs", job_id) == ("succeeded", None)


def test_a_worker_without_triage_fails_a_triage_job(database, queue):
    _, job_id = queued_triage(database, queue)

    Worker(
        queue, lambda job: RecordingService(PostgresRunStore(database)), RecordingRunner()
    ).run_next()

    assert status(database, "jobs", job_id) == (
        "failed",
        "RuntimeError: this worker runs no triage jobs",
    )


@pytest.mark.parametrize("ends", ["completed", "partial"])
def test_a_scan_that_ends_with_findings_goes_on_to_triage(database, queue, ends):
    scan_id, job_id = queue.create_scan(PYGOAT, None, "HEAD")
    after = []
    service = RecordingService(PostgresRunStore(database), ends=ends)
    Worker(
        queue,
        lambda job: service,
        RecordingRunner(),
        after_scan=lambda job: after.append(job.payload["scan_id"]),
    ).run_next()
    assert after == [scan_id]
    assert status(database, "jobs", job_id) == ("succeeded", None)


@pytest.mark.parametrize("ends", ["failed", "running"])
def test_a_scan_that_didnt_complete_gets_no_triage(database, queue, ends):
    queue.create_scan(PYGOAT, None, "HEAD")
    after = []
    service = RecordingService(PostgresRunStore(database), ends=ends)
    Worker(
        queue,
        lambda job: service,
        RecordingRunner(),
        after_scan=lambda job: after.append(job.payload["scan_id"]),
    ).run_next()
    assert after == []


def test_a_scan_job_that_fails_gets_no_triage(database, queue):
    queue.create_scan(PYGOAT, None, "HEAD")
    after = []
    service = RecordingService(PostgresRunStore(database), error=OSError("disk full"))
    Worker(
        queue,
        lambda job: service,
        RecordingRunner(),
        after_scan=lambda job: after.append(job.payload["scan_id"]),
    ).run_next()
    assert after == []


def test_a_triage_that_cant_be_queued_leaves_the_scan_and_its_job_as_they_are(database, queue):
    scan_id, job_id = queue.create_scan(PYGOAT, None, "HEAD")

    def broken(job) -> None:
        raise ValueError("no models")

    service = RecordingService(PostgresRunStore(database))
    assert (
        Worker(queue, lambda job: service, RecordingRunner(), after_scan=broken).run_next() is True
    )
    assert status(database, "jobs", job_id) == ("succeeded", None)
    assert status(database, "scans", scan_id)[1] is None


FIXTURE = Path(__file__).parent / "adapter_fixture"
MANIFEST = Path(__file__).resolve().parents[2] / "plugins" / "semgrep" / "plugin.toml"


def loaded_scan(database, tmp_path) -> str:
    """A completed scan of the nine Semgrep results on PyGoat in tests/adapter_fixture."""
    return load_sarif(
        database,
        tmp_path,
        MANIFEST,
        FIXTURE / "semgrep-pygoat.sarif",
        FIXTURE / "pygoat",
        f"https://example.test/{uuid.uuid4().hex}",
        "2aa4cc14f251e4a780e94e200aed6b36a5b15c21",
    ).scan_id


def test_a_scans_triage_is_queued_with_twenty_cents_per_finding(database, tmp_path):
    scan_id = loaded_scan(database, tmp_path)

    run_id, job_id = queue_scan_triage(database, scan_id, ("deepseek-flash", "gpt-6-luna"))

    run = load_run(database, run_id)
    assert (run.scan_id, run.status) == (scan_id, "running")
    assert (run.model, run.second_model) == ("deepseek-flash", "gpt-6-luna")
    assert run.budget_usd == Decimal("1.80")
    with psycopg.connect(database) as conn:
        job = conn.execute("SELECT kind, status, payload FROM jobs WHERE id = %s", (job_id,))
        assert job.fetchone() == ("triage", "queued", {"triage_run_id": run_id})


def test_a_scan_without_findings_queues_no_triage(database, queue):
    scan_id, _ = queue.create_scan(PYGOAT, None, "HEAD")
    queue.finish(queue.claim(["scan"]).id)
    queued = "SELECT count(*) FROM jobs WHERE status = 'queued'"
    with psycopg.connect(database) as conn:
        conn.execute("UPDATE scans SET status = 'completed' WHERE id = %s", (scan_id,))
        before = conn.execute(queued).fetchone()

    assert queue_scan_triage(database, scan_id, DEFAULT_TRIAGE_MODELS) is None
    with psycopg.connect(database) as conn:
        assert conn.execute(queued).fetchone() == before
        runs = conn.execute("SELECT count(*) FROM triage_runs WHERE scan_id = %s", (scan_id,))
        assert runs.fetchone()[0] == 0


def test_triage_off_queues_nothing(database, tmp_path):
    scan_id = loaded_scan(database, tmp_path)
    assert queue_scan_triage(database, scan_id, ()) is None


@pytest.mark.parametrize(
    ("value", "models"),
    [
        (None, ("deepseek-flash", "gpt-6-luna")),
        ("", ("deepseek-flash", "gpt-6-luna")),
        ("off", ()),
        (" OFF ", ()),
        ("gpt-6-luna", ("gpt-6-luna",)),
        ("gpt-6-luna, deepseek-flash", ("gpt-6-luna", "deepseek-flash")),
    ],
)
def test_the_triage_models_come_from_the_setting(value, models):
    assert triage_models(value) == models


@pytest.mark.parametrize("value", ["a,a", "a,", ",b", "a,b,c"])
def test_a_setting_that_isnt_one_or_two_models_is_refused(value):
    with pytest.raises(ValueError, match="SIEVE_TRIAGE_MODELS"):
        triage_models(value)


@pytest.mark.parametrize(("value", "workers"), [(None, 32), ("", 32), (" 8 ", 8), ("32", 32)])
def test_the_triage_workers_come_from_the_setting(value, workers):
    assert triage_workers(value) == workers


@pytest.mark.parametrize("value", ["0", "33", "-1", "eight", "8.5"])
def test_a_setting_that_isnt_1_to_32_workers_is_refused(value):
    with pytest.raises(ValueError, match="SIEVE_TRIAGE_WORKERS"):
        triage_workers(value)


def test_a_triage_job_runs_with_the_workers_of_the_setting(database, queue, monkeypatch, tmp_path):
    run_id, job_id = queued_triage(database, queue)
    calls = []

    class Result:
        class run:
            status = "finished"

    def fake(conninfo, run, **options):
        calls.append((run.id, options))
        return Result

    monkeypatch.setattr(worker_module, "run_triage", fake)
    job = queue.claim(["triage"])

    assert triage_job(database, job, data_dir=tmp_path, workers=7) == "finished"
    options = {"data_dir": tmp_path, "job_id": job_id, "workers": 7, "providers": None}
    assert calls == [(run_id, options)]


@pytest.mark.skipif(not hasattr(signal, "SIGTERM") or os.name == "nt", reason="needs POSIX signals")
def test_sigterm_unwinds_the_job_so_its_finally_runs():
    """docker stop sends SIGTERM. The job in progress unwinds as with Ctrl+C, so a PoC check
    removes its containers instead of leaving them until the worker starts again."""
    before = signal.getsignal(signal.SIGTERM)
    cleaned = []
    try:
        worker_module.stop_on_sigterm()
        with pytest.raises(KeyboardInterrupt):
            try:
                os.kill(os.getpid(), signal.SIGTERM)
                time.sleep(5)
            finally:
                cleaned.append(True)
    finally:
        signal.signal(signal.SIGTERM, before)
    assert cleaned == [True]
