"""The job queue in the jobs table, on the test database."""

import uuid
from dataclasses import replace
from decimal import Decimal

import psycopg
import pytest

from app.runner import PluginManifest, RunStatus
from app.store import PostgresRunStore
from app.store.accounts import LOCAL, for_account
from app.store.jobs import PostgresJobQueue
from app.triage.run import queue_triage

PYGOAT = "https://github.com/adeyosemanputra/pygoat"


@pytest.fixture(params=["database", "app_database"])
def queue(request, database) -> PostgresJobQueue:
    """The queue with every job other tests left queued taken out of the way, as the owner of the
    tables and as sieve_app."""
    conninfo = request.getfixturevalue(request.param)
    queue = PostgresJobQueue(conninfo)
    # The API queues a scan with a connection for one account.
    queue.create_scan = PostgresJobQueue(for_account(conninfo, LOCAL)).create_scan
    with psycopg.connect(database) as conn:
        conn.execute("UPDATE jobs SET status = 'failed' WHERE status IN ('queued', 'running')")
    return queue


def row(database, sql: str, *params):
    with psycopg.connect(database) as conn:
        return conn.execute(sql, params).fetchone()


def test_jobs_are_claimed_oldest_first_once_each(database, queue):
    first_scan, first_job = queue.create_scan(PYGOAT, None, "HEAD")
    _, second_job = queue.create_scan(PYGOAT, None, "main")

    job = queue.claim(["scan"])
    assert (job.id, job.kind, job.payload) == (first_job, "scan", {"scan_id": first_scan})
    status, started_at = row(database, "SELECT status, started_at FROM jobs WHERE id = %s", job.id)
    assert status == "running" and started_at is not None
    assert queue.claim(["scan"]).id == second_job
    assert queue.claim(["scan"]) is None


def test_only_the_kinds_asked_for_are_claimed(database, queue):
    with psycopg.connect(database) as conn:
        conn.execute("INSERT INTO jobs (kind, payload) VALUES ('triage', '{}')")
    assert queue.claim(["scan"]) is None
    assert queue.claim(["triage"]).kind == "triage"


def test_finish_records_success_or_the_error(database, queue):
    queue.create_scan(PYGOAT, None, "HEAD")
    queue.create_scan(PYGOAT, None, "HEAD")
    done, broken = queue.claim(["scan"]), queue.claim(["scan"])
    queue.finish(done.id)
    queue.finish(broken.id, error="RuntimeError: boom")
    sql = "SELECT status, error, finished_at IS NOT NULL FROM jobs WHERE id = %s"
    assert row(database, sql, done.id) == ("succeeded", None, True)
    assert row(database, sql, broken.id) == ("failed", "RuntimeError: boom", True)


def test_a_starting_worker_fails_interrupted_jobs_with_their_scans_and_runs(database, queue):
    scan_id, job_id = queue.create_scan(PYGOAT, None, "HEAD")
    queue.claim(["scan"])
    store = PostgresRunStore(database)
    store.update_scan(scan_id, "running")
    manifest = PluginManifest("semgrep", "sieve-plugin-semgrep:1", ("python",), "semgrep", "1", "1")
    running = store.create_run(scan_id, manifest)
    running.status = RunStatus.RUNNING
    store.update(running)
    done = store.create_run(scan_id, replace(manifest, name="bandit"))
    done.status = RunStatus.SUCCEEDED
    store.update(done)

    assert queue.recover_interrupted() == [scan_id]
    assert row(database, "SELECT status, error FROM jobs WHERE id = %s", job_id) == (
        "failed",
        "interrupted",
    )
    assert row(database, "SELECT status, error FROM scans WHERE id = %s", scan_id) == (
        "failed",
        "interrupted",
    )
    runs = "SELECT status, reason FROM analyzer_runs WHERE id = %s"
    assert row(database, runs, running.run_id) == ("failed", "interrupted")
    assert row(database, runs, done.run_id) == ("succeeded", None)
    assert queue.recover_interrupted() == []


def test_a_starting_worker_fails_the_triage_run_of_an_interrupted_job(database, queue):
    scan_id, _ = queue.create_scan(f"https://example.test/{uuid.uuid4().hex}", None, "HEAD")
    with psycopg.connect(database) as conn:
        conn.execute("UPDATE scans SET status = 'completed' WHERE id = %s", (scan_id,))
    run, job_id = queue_triage(database, scan_id, Decimal("1.00"), ["deepseek-flash"])
    queue.claim(["triage"])

    assert queue.recover_interrupted() == []
    assert row(database, "SELECT status, error FROM jobs WHERE id = %s", job_id) == (
        "failed",
        "interrupted",
    )
    assert row(database, "SELECT status, error FROM triage_runs WHERE id = %s", run.id) == (
        "failed",
        "interrupted",
    )


def test_a_triage_job_that_fails_ends_its_run(database, queue):
    """Also when it failed before the run began, such as while the providers were set up."""
    scan_id, _ = queue.create_scan(f"https://example.test/{uuid.uuid4().hex}", None, "HEAD")
    with psycopg.connect(database) as conn:
        conn.execute("UPDATE scans SET status = 'completed' WHERE id = %s", (scan_id,))
    left, _ = queue_triage(database, scan_id, Decimal("1.00"), ["deepseek-flash"])
    ended, _ = queue_triage(database, scan_id, Decimal("1.00"), ["deepseek-flash"])
    run = "SELECT status, error, finished_at IS NOT NULL FROM triage_runs WHERE id = %s"

    queue.finish(queue.claim(["triage"]).id, error="ProviderError: unset OPENAI_ORG_ID")
    assert row(database, run, left.id) == ("failed", "ProviderError: unset OPENAI_ORG_ID", True)

    # A run that ended by itself keeps what it says.
    with psycopg.connect(database) as conn:
        conn.execute(
            "UPDATE triage_runs SET status = 'stopped_at_budget' WHERE id = %s", (ended.id,)
        )
    queue.finish(queue.claim(["triage"]).id, error="OSError: disk full")
    assert row(database, run, ended.id) == ("stopped_at_budget", None, False)


def test_an_interrupted_triage_run_gets_the_cost_of_its_calls(database, queue):
    scan_id, _ = queue.create_scan(f"https://example.test/{uuid.uuid4().hex}", None, "HEAD")
    with psycopg.connect(database) as conn:
        conn.execute("UPDATE scans SET status = 'completed' WHERE id = %s", (scan_id,))
    run, _ = queue_triage(database, scan_id, Decimal("1.00"), ["deepseek-flash"])
    done, _ = queue_triage(database, scan_id, Decimal("1.00"), ["deepseek-flash"])
    with psycopg.connect(database) as conn:
        conn.execute(
            "INSERT INTO llm_calls (provider, model, messages, cache_key, max_tokens, cost_usd,"
            " triage_run_id) VALUES ('fake', 'm', '[]', 'k-int', 100, 0.0042, %s)",
            (run.id,),
        )
        conn.execute("UPDATE triage_runs SET status = 'finished' WHERE id = %s", (done.id,))
    queue.claim(["triage"])
    queue.claim(["triage"])

    queue.recover_interrupted()

    cost = "SELECT status, cost_usd FROM triage_runs WHERE id = %s"
    assert row(database, cost, run.id) == ("failed", Decimal("0.0042"))
    assert row(database, cost, done.id) == ("finished", Decimal("0"))
