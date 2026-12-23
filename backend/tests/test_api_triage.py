"""Triage on request, POST /scans/{id}/triage: for a scan that ended without verdicts."""

import uuid
from decimal import Decimal
from pathlib import Path

import psycopg
import pytest
from fastapi.testclient import TestClient

from app.api.deps import Settings
from app.main import create_app
from app.store.load import load_sarif
from app.triage.run import start_run
from tests.test_api_reviews import UI
from tests.test_triage_run import COMMIT, FIXTURE, MANIFEST

TOKEN = "test-token"


def loaded_scan(conninfo: str, data_dir: Path) -> str:
    """A completed scan of a repository of its own, with 9 findings that nobody triaged."""
    repo = f"https://github.com/example/{uuid.uuid4().hex[:8]}"
    sarif = FIXTURE / "semgrep-pygoat.sarif"
    return load_sarif(conninfo, data_dir, MANIFEST, sarif, FIXTURE / "pygoat", repo, COMMIT).scan_id


def ask(client, scan: str):
    return client.post(f"/scans/{scan}/triage", json={}, headers=UI)


@pytest.fixture
def api(database, tmp_path):
    """The API with these models in SIEVE_TRIAGE_MODELS."""

    def start(*models: str) -> TestClient:
        settings = Settings(
            token=TOKEN, database_url=database, data_dir=tmp_path, models=tuple(models)
        )
        return TestClient(
            create_app(settings),
            base_url="http://localhost",
            headers={"Authorization": f"Bearer {TOKEN}"},
        )

    yield start
    # Other test files share the database, and their workers would take the jobs that wait.
    with psycopg.connect(database) as conn:
        conn.execute("UPDATE jobs SET status = 'failed' WHERE status = 'queued'")


def test_a_run_is_queued_once_with_the_models_of_the_setting(api, database, tmp_path):
    client, scan = api("deepseek-flash", "gpt-6-luna"), loaded_scan(database, tmp_path)
    queued = ask(client, scan)
    assert queued.status_code == 202, queued.text
    run = client.get(f"/scans/{scan}").json()["triage_run"]
    assert run["id"] == queued.json()["triage_run_id"]
    assert (run["model"], run["second_model"]) == ("deepseek-flash", "gpt-6-luna")
    assert (run["status"], float(run["budget_usd"])) == ("running", pytest.approx(9 * 0.02))

    again = ask(client, scan)
    assert again.status_code == 409 and "is being triaged already" in again.json()["detail"]


def test_a_run_whose_process_died_doesnt_block_the_next_one(api, database, tmp_path):
    """Such as a python -m app.triage that was killed: its run has no job and stays running."""
    client, scan = api("deepseek-flash"), loaded_scan(database, tmp_path)
    start_run(database, scan, Decimal("0.1"), ["gpt-6-luna"])
    assert client.get(f"/scans/{scan}").json()["triage_run"]["status"] == "running"
    assert ask(client, scan).status_code == 202


def test_nothing_is_queued_while_triage_is_turned_off(api, database, tmp_path):
    client, scan = api(), loaded_scan(database, tmp_path)
    refused = ask(client, scan)
    assert (refused.status_code, refused.json()["detail"]) == (409, "triage is turned off")
    assert client.get(f"/scans/{scan}").json()["triage_run"] is None


def test_a_scan_that_doesnt_exist_is_not_found(api):
    refused = ask(api("deepseek-flash"), str(uuid.uuid4()))
    assert (refused.status_code, refused.json()["detail"]) == (404, "no such scan")
