"""End to end through the worker and the REST API (T5.2, M5.3 with scripted models): a scan
that ends goes to triage on its own, its verdicts reach the review endpoints, an approved
finding's report is drafted by a worker job, its text approved and exported as Markdown, and
nothing is exported for a finding without an approval that still holds (F5, test 1).

The scan's findings come from the PyGoat Semgrep fixture, loaded as python -m app.store
load-sarif loads a saved run, and its scan job is then run by the worker with a scan service
that has nothing left to do, so the step after a scan is the worker's own. The models are
scripted: Judge from test_triage_run for triage, and the reply of test_reports_postgres for
drafts. Skipped without SIEVE_TEST_DATABASE_URL."""

import uuid

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.types.json import Jsonb

from app.api.deps import Settings
from app.llm.fake import FakeProvider
from app.main import create_app
from app.reports.jobs import run_draft_job
from app.store import load_sarif
from app.store.accounts import for_account
from app.store.jobs import INSERT_JOB, PostgresJobQueue
from app.triage.run import load_run, run_triage
from app.worker import Worker, queue_scan_triage
from tests.test_api_findings import TOKEN
from tests.test_api_reviews import UI, decide
from tests.test_reports_postgres import reply
from tests.test_triage_run import COMMIT, FIXTURE, MANIFEST, Judge, catalog


class ScanEnded:
    """The scan service of a scan whose plug-in runs are already stored: it ends as
    completed."""

    store = None

    def run_scan(self, scan_id: str) -> str:
        return "completed"


class Sieve:
    """One scan of the fixture under a repository URL of its own, the worker that runs its
    jobs with scripted models, and the API a reviewer's browser talks to. login is what the
    worker and the API connect with, if it isn't the owner of the tables."""

    def __init__(self, database, tmp_path, login=None):
        self.login = login or database
        self.data = tmp_path / "data"
        self.exports = tmp_path / "exports"
        tag = uuid.uuid4().hex[:8]
        # Models of the test's own, since llm_calls is also the response cache.
        self.models = (f"first-{tag}", f"second-{tag}")
        self.catalog = catalog(*self.models)
        self.scan_id = load_sarif(
            database,
            self.data,
            MANIFEST,
            FIXTURE / "semgrep-pygoat.sarif",
            FIXTURE / "pygoat",
            f"https://github.com/example/pygoat-{tag}",
            COMMIT,
        ).scan_id
        settings = Settings(
            token=TOKEN, database_url=self.login, data_dir=self.data, exports_dir=self.exports
        )
        self.client = TestClient(
            create_app(settings),
            base_url="http://localhost",
            headers={"Authorization": f"Bearer {TOKEN}"},
        )
        self.drafts = FakeProvider(replies=[])
        with psycopg.connect(database) as conn:
            # Jobs that other tests left queued would be taken first.
            conn.execute("UPDATE jobs SET status = 'failed' WHERE status IN ('queued', 'running')")
            conn.execute(INSERT_JOB, ("scan", Jsonb({"scan_id": self.scan_id})))

    def worker(self) -> Worker:
        def database(job):
            return for_account(self.login, job.account_id)

        def triage(job):
            run = load_run(database(job), str(job.payload["triage_run_id"]))
            result = run_triage(
                database(job),
                run,
                data_dir=self.data,
                providers={"fake": Judge()},
                catalog=self.catalog,
                job_id=job.id,
            )
            return result.run.status

        def draft(job):
            return run_draft_job(
                database(job),
                job.id,
                job.payload,
                data_dir=self.data,
                exports_dir=self.exports,
                providers={"fake": self.drafts},
                catalog=self.catalog,
            )

        def after_scan(job):
            queue_scan_triage(database(job), job.payload["scan_id"], self.models)

        return Worker(
            PostgresJobQueue(self.login),
            lambda job: ScanEnded(),
            None,
            triage,
            after_scan=after_scan,
            draft=draft,
        )

    def work(self, *draft_replies: str) -> None:
        """Runs every queued job, and the ones they queue, with the worker."""
        self.drafts._replies = list(draft_replies)
        worker = self.worker()
        while worker.run_next():
            pass

    def findings(self) -> list[dict]:
        page = self.client.get(f"/scans/{self.scan_id}/findings", params={"limit": 100})
        assert page.status_code == 200, page.text
        return page.json()["items"]

    def single(self, rule_part: str) -> str:
        """A finding of no duplicate group, so its report covers it alone."""
        matches = [
            item["id"]
            for item in self.findings()
            if rule_part in item["rule_id"] and item["group_id"] is None
        ]
        assert matches, rule_part
        return matches[0]

    def post(self, path, body):
        return self.client.post(path, json=body, headers=UI)

    def report_of(self, finding_id) -> dict:
        found = self.client.get(f"/findings/{finding_id}/report")
        assert found.status_code == 200, found.text
        return found.json()

    def files(self) -> list[str]:
        return sorted(p.name for p in self.exports.iterdir()) if self.exports.exists() else []


@pytest.fixture(params=["database", "app_database"])
def sieve(request, database, tmp_path) -> Sieve:
    return Sieve(database, tmp_path, request.getfixturevalue(request.param))


def triaged(sieve: Sieve) -> None:
    """Runs the scan job, which queues the triage, and the triage job."""
    sieve.work()
    scan = sieve.client.get(f"/scans/{sieve.scan_id}").json()
    assert scan["triage_run"]["status"] == "finished", scan["triage_run"]
    assert scan["triage_run"]["model"] == sieve.models[0]


def test_a_scan_goes_on_its_own_from_triage_to_an_exported_report(sieve):
    triaged(sieve)
    scan = sieve.client.get(f"/scans/{sieve.scan_id}").json()
    # US$0.20 for each finding, set when the worker queued the run after the scan (N1).
    findings = sum(scan["state_counts"].values())
    assert float(scan["triage_run"]["budget_usd"]) == pytest.approx(0.2 * findings)
    assert 0 < float(scan["triage_run"]["cost_usd"]) <= float(scan["triage_run"]["budget_usd"])

    # Every finding reached the review queue with its verdict and severity (N7, test 1).
    queue = sieve.findings()
    assert queue and all(item["state"] == "triaged" for item in queue)
    target = sieve.single("debug-enabled")
    detail = sieve.client.get(f"/findings/{target}").json()
    assert detail["verdict"]["verdict"] == "true_positive"
    assert detail["verdict"]["cvss_v4_score"] == 9.3
    assert len(detail["verdict"]["cvss_v4_justifications"]) == 11

    # Nothing to draft before the review.
    assert sieve.report_of(target) == {"report": None, "draft_job": None}
    assert decide(sieve.client, target, "approve").status_code == 201

    queued = sieve.post("/reports", {"finding_id": target})
    assert queued.status_code == 202, queued.text
    assert sieve.report_of(target)["draft_job"]["status"] == "queued"
    sieve.work(reply())
    report = sieve.report_of(target)["report"]
    assert report["draft_job"]["status"] == "succeeded"
    assert report["refusals"] == ["current report text is not approved"]

    # A reviewer's edit is a new version, and it needs its own approval.
    edited = sieve.client.patch(
        f"/reports/{report['id']}",
        json={"editor": "Furkan", "version": 1, "title": "Flask debugger left on in the lab"},
        headers=UI,
    )
    assert edited.status_code == 200, edited.text
    assert (
        sieve.post(
            f"/reports/{report['id']}/approve", {"approver": "Furkan", "version": 1}
        ).status_code
        == 409
    )
    approved = sieve.post(f"/reports/{report['id']}/approve", {"approver": "Furkan", "version": 2})
    assert approved.status_code == 200, approved.text
    assert approved.json()["refusals"] == []

    exported = sieve.post(f"/reports/{report['id']}/export", {"exported_by": "Furkan"})
    assert exported.status_code == 200, exported.text
    assert sieve.files() == [f"{report['id']}.md"]
    written = (sieve.exports / f"{report['id']}.md").read_text(encoding="utf-8")
    assert written.startswith("# Flask debugger left on in the lab")
    assert "Severity: Critical (CVSS 4.0 score 9.3)" in written
    assert sieve.client.get(f"/findings/{target}").json()["state"] == "reported"

    # Someone on another machine can't reach the exports folder, so the page offers the file.
    file = sieve.client.get(f"/reports/{report['id']}/exports/markdown")
    assert (file.status_code, file.text) == (200, written)
    name = f'filename="sieve-report-{report["id"][:8]}.md"'
    assert file.headers["content-disposition"] == f"attachment; {name}"
    assert sieve.client.get(f"/reports/{report['id']}/exports/hackerone").status_code == 404
    (sieve.exports / f"{report['id']}.md").unlink()
    gone = sieve.client.get(f"/reports/{report['id']}/exports/markdown")
    assert (gone.status_code, gone.json()["detail"]) == (404, "the exported file is gone")


def test_no_file_is_written_without_an_approval_that_still_holds(sieve):
    """F5, test 1, after a real triage run: exporting the report of an unreviewed finding, of a
    rejected one, and of one approved and later rejected each fails, and no file is written."""
    triaged(sieve)
    unreviewed = sieve.single("debug-enabled")
    rejected = sieve.single("avoid_app_run_with_bad_host")
    later = sieve.single("hardcoded_config_SECRET_KEY")

    assert sieve.post("/reports", {"finding_id": unreviewed}).status_code == 409
    assert (
        decide(sieve.client, rejected, "reject", comment="Only the lab binds there.").status_code
        == 201
    )
    assert sieve.post("/reports", {"finding_id": rejected}).status_code == 409

    assert decide(sieve.client, later, "approve").status_code == 201
    assert sieve.post("/reports", {"finding_id": later}).status_code == 202
    sieve.work(reply())
    report = sieve.report_of(later)["report"]
    assert (
        sieve.post(
            f"/reports/{report['id']}/approve", {"approver": "Furkan", "version": 1}
        ).status_code
        == 200
    )
    assert (
        decide(sieve.client, later, "reject", comment="The key is a placeholder.").status_code
        == 201
    )

    refused = sieve.post(f"/reports/{report['id']}/export", {"exported_by": "Furkan"})
    assert refused.status_code == 409, refused.text
    assert sieve.report_of(later)["report"]["refusals"]
    assert sieve.files() == []
    assert sieve.report_of(unreviewed) == {"report": None, "draft_job": None}
    assert sieve.report_of(rejected) == {"report": None, "draft_job": None}
