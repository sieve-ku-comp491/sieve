"""The PoC endpoints on the Semgrep fixture of PyGoat, with the jobs run as the worker runs them:
the model is a fake provider and the sandbox a fake, so these tests need PostgreSQL but not
Docker. Skipped without SIEVE_TEST_DATABASE_URL."""

import json
from dataclasses import replace

import psycopg
import pytest
from test_poc_service import POC, FakeSandbox

from app.api import poc as poc_api
from app.api import reports as reports_api
from app.llm.fake import FakeProvider
from app.poc.jobs import run_check_job, run_guide_job
from app.poc.targets import load_targets
from app.store.jobs import PostgresJobQueue
from app.worker import Worker
from tests.test_api_reports import Api, catalog
from tests.test_api_reviews import decide

GUIDE = {"steps": ["Send the lab's login form with a UNION SELECT."], "poc": POC}


class PocApi(Api):
    """The report API's scan, with a copy of PyGoat's lab target for its repository URL."""

    def __init__(self, database, tmp_path, monkeypatch):
        super().__init__(database, tmp_path)
        with psycopg.connect(database) as conn:
            (repo_url,) = conn.execute(
                "SELECT repo_url FROM scans WHERE id = %s", (self.scan_id,)
            ).fetchone()
        self.targets = [
            replace(target, repo_url=repo_url)
            for target in load_targets()
            if target.name == "pygoat-sql-injection-lab"
        ]
        monkeypatch.setattr(poc_api, "load_targets", lambda: self.targets)
        monkeypatch.setattr(reports_api, "load_targets", lambda: self.targets)
        self.sandbox = FakeSandbox()

    def work_poc(self, *replies) -> FakeProvider:
        provider = FakeProvider(replies=replies)

        def poc(job):
            if job.kind == "poc_guide":
                return run_guide_job(
                    self.database,
                    job.id,
                    job.payload,
                    data_dir=self.data,
                    providers={"fake": provider},
                    catalog=catalog(self.model),
                    targets=self.targets,
                )
            return run_check_job(
                self.database, job.id, job.payload, sandbox=self.sandbox, targets=self.targets
            )

        worker = Worker(PostgresJobQueue(self.database), None, None, poc=poc)
        while worker.run_next():
            pass
        return provider

    def patch(self, path, body):
        return self.client.patch(path, json=body, headers={"Origin": "http://localhost:8080"})


@pytest.fixture
def api(database, tmp_path, monkeypatch) -> PocApi:
    return PocApi(database, tmp_path, monkeypatch)


@pytest.fixture
def report(api) -> tuple[str, str]:
    target = api.finding()
    assert decide(api.client, target, "approve").status_code == 201
    return api.draft(target)["id"], target


def test_a_hand_written_guide_is_approved_checked_and_marks_the_finding(api, report):
    report_id, finding_id = report
    empty = api.client.get(f"/reports/{report_id}/poc").json()
    assert empty["guide"] is None and empty["status"] is None
    assert empty["target"]["name"] == "pygoat-sql-injection-lab"
    assert empty["target"]["base_url"] == "http://target:5012"

    saved = api.patch(
        f"/reports/{report_id}/poc",
        {"editor": "Ali", "version": 0, "steps": ["Send the form."], "poc": POC},
    )
    assert saved.status_code == 200, saved.text
    assert saved.json()["guide"]["version"] == 1
    refused = api.post(f"/reports/{report_id}/poc/check", {})
    assert (refused.status_code, refused.json()["detail"]) == (
        409,
        "PoC guide version 1 is not approved",
    )

    approved = api.post(f"/reports/{report_id}/poc/approve", {"approver": "Ali", "version": 1})
    assert approved.status_code == 200, approved.text
    queued = api.post(f"/reports/{report_id}/poc/check", {})
    assert queued.status_code == 202, queued.text
    again = api.post(f"/reports/{report_id}/poc/check", {})
    assert again.json()["job"]["id"] == queued.json()["job"]["id"]
    api.work_poc()

    poc = api.client.get(f"/reports/{report_id}/poc").json()
    assert poc["status"] == "verified"
    assert poc["check_job"]["status"] == "succeeded"
    assert poc["checks"][0]["target_image_id"] == "sha256:target"
    assert len(api.sandbox.runs) == 1
    detail = api.client.get(f"/findings/{finding_id}").json()
    assert detail["poc_status"] == "verified"
    rows = api.client.get(f"/scans/{api.scan_id}/findings").json()["items"]
    assert {row["id"]: row["poc_status"] for row in rows}[finding_id] == "verified"
    markdown = api.client.get(f"/reports/{report_id}").json()["markdown"]
    assert "## Proof of concept" in markdown and "1. Send the form." in markdown


def test_a_guide_from_the_model_is_a_new_version_that_is_not_checked_yet(api, report):
    report_id, finding_id = report
    queued = api.post(f"/reports/{report_id}/poc", {})
    assert queued.status_code == 202, queued.text
    api.work_poc(json.dumps(GUIDE))
    poc = api.client.get(f"/reports/{report_id}/poc").json()
    assert poc["guide_job"]["status"] == "succeeded", poc["guide_job"]
    assert (poc["guide"]["version"], poc["guide"]["source"]) == (1, "llm_draft")
    assert poc["guide"]["poc"] == POC
    assert poc["status"] is None
    assert api.client.get(f"/findings/{finding_id}").json()["poc_status"] is None


def test_a_poc_that_breaks_the_rules_is_refused(api, report):
    report_id, _ = report
    bad = POC | {"requests": [{"method": "GET", "path": "http://example.com/"}]}
    refused = api.patch(
        f"/reports/{report_id}/poc",
        {"editor": "Ali", "version": 0, "steps": ["Send it."], "poc": bad},
    )
    assert refused.status_code == 422
    assert "path is not a path on the target" in refused.json()["detail"]


def test_a_report_whose_code_no_local_copy_runs_has_no_poc(api, report, monkeypatch):
    report_id, _ = report
    monkeypatch.setattr(poc_api, "load_targets", lambda: [])
    poc = api.client.get(f"/reports/{report_id}/poc").json()
    assert poc["target"] is None
    assert "no local copy" in poc["target_problem"]
    refused = api.post(f"/reports/{report_id}/poc", {})
    assert refused.status_code == 409
    assert api.client.get("/reports/00000000-0000-4000-8000-000000000000/poc").status_code == 404


def test_a_finding_rejected_after_its_guide_was_approved_gets_no_check(api, report):
    report_id, finding_id = report
    api.patch(
        f"/reports/{report_id}/poc",
        {"editor": "Ali", "version": 0, "steps": ["Send the form."], "poc": POC},
    )
    api.post(f"/reports/{report_id}/poc/approve", {"approver": "Ali", "version": 1})
    assert decide(api.client, finding_id, "reject", comment="not reachable").status_code == 201
    refused = api.post(f"/reports/{report_id}/poc/check", {})
    assert (refused.status_code, refused.json()["detail"]) == (
        409,
        "no approved finding in the report",
    )
    assert api.client.get(f"/reports/{report_id}/poc").json()["check_job"] is None
