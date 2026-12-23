"""The report endpoints on the Semgrep fixture of PyGoat: the F5 acceptance tests through the
REST API (docs/requirements.md). Findings are reviewed through the API, drafts run as the
worker runs them, with a fake provider, and the verdicts are written into the database, since a
triage run would need a model. Skipped without SIEVE_TEST_DATABASE_URL."""

import uuid
from decimal import Decimal

import psycopg
import pytest
from fastapi.testclient import TestClient

from app.api.deps import Settings
from app.llm.catalog import Catalog, ModelInfo, Price
from app.llm.fake import FakeProvider
from app.main import create_app
from app.reports.jobs import run_draft_job
from app.store.jobs import PostgresJobQueue
from app.worker import Worker
from tests.test_api_findings import SQL_RULE, TOKEN, finding_id, load
from tests.test_api_reviews import CURSOR_RULE, UI, add_verdict, decide, edit
from tests.test_reports_postgres import CWE_89, group, reply


def catalog(model: str) -> Catalog:
    price = Price(
        input=Decimal("1.00"),
        output=Decimal("2.00"),
        cache_read=Decimal("0.10"),
        cache_write=Decimal("1.25"),
    )
    return Catalog({model: ModelInfo(model, "fake", price, temperature=False)}, checked_on="test")


class Api:
    """A scan of its own, its client, a finished triage run and the exports folder."""

    def __init__(self, database, tmp_path, budget="1"):
        self.database = database
        # A model of its own. The tests share llm_calls, which is also the response cache, and
        # the same finding gives the same prompt in every test.
        self.model = f"fake-{uuid.uuid4().hex}"
        self.data = tmp_path
        self.exports = tmp_path / "exports"
        repo = f"https://github.com/example/pygoat-{uuid.uuid4().hex[:12]}"
        self.scan_id = load(database, tmp_path, repo=repo)
        settings = Settings(
            token=TOKEN, database_url=database, data_dir=tmp_path, exports_dir=self.exports
        )
        self.client = TestClient(
            create_app(settings),
            base_url="http://localhost",
            headers={"Authorization": f"Bearer {TOKEN}"},
        )
        with psycopg.connect(database) as conn:
            self.run_id = str(
                conn.execute(
                    "INSERT INTO triage_runs (scan_id, model, budget_usd, status, grouped_at)"
                    " VALUES (%s, %s, %s, 'finished', now()) RETURNING id",
                    (self.scan_id, self.model, Decimal(budget)),
                ).fetchone()[0]
            )
            conn.execute("UPDATE jobs SET status = 'failed' WHERE status IN ('queued', 'running')")

    def finding(self, rule=SQL_RULE, line=57, verdict=True) -> str:
        target = finding_id(self.client, self.scan_id, rule, line)
        if verdict:
            add_verdict(self.database, self.run_id, finding=target)
        return target

    def work(self, *replies) -> FakeProvider:
        """Runs the queued jobs with the worker, whose model gives these replies."""
        provider = FakeProvider(replies=replies)

        def draft(job):
            return run_draft_job(
                self.database,
                job.id,
                job.payload,
                data_dir=self.data,
                exports_dir=self.exports,
                providers={"fake": provider},
                catalog=catalog(self.model),
            )

        worker = Worker(PostgresJobQueue(self.database), None, None, draft=draft)
        while worker.run_next():
            pass
        return provider

    def post(self, path, body):
        return self.client.post(path, json=body, headers=UI)

    def draft(self, target) -> dict:
        """Asks for the finding's report, runs the job and returns the report."""
        queued = self.post("/reports", {"finding_id": target})
        assert queued.status_code == 202, queued.text
        self.work(reply())
        found = self.client.get(f"/findings/{target}/report").json()
        assert found["report"] is not None, found["draft_job"]
        return found["report"]

    def approve_text(self, report_id, version):
        return self.post(f"/reports/{report_id}/approve", {"approver": "Ayse", "version": version})

    def export(self, report_id, format=None):
        body = {"exported_by": "Ayse"} | ({} if format is None else {"format": format})
        return self.post(f"/reports/{report_id}/export", body)

    def files(self) -> list[str]:
        return sorted(p.name for p in self.exports.iterdir()) if self.exports.exists() else []


@pytest.fixture
def api(database, tmp_path) -> Api:
    return Api(database, tmp_path)


def test_a_report_goes_from_draft_to_markdown(api):
    target = api.finding()
    assert decide(api.client, target, "approve").status_code == 201
    report = api.draft(target)
    assert report["status"] == "draft" and report["text"]["version"] == 1
    assert report["refusals"] == ["current report text is not approved"]
    assert CWE_89 in report["text"]["references"]
    assert report["draft_job"]["status"] == "succeeded"

    approved = api.approve_text(report["id"], 1)
    assert approved.status_code == 200, approved.text
    assert approved.json()["refusals"] == []
    exported = api.export(report["id"])
    assert exported.status_code == 200, exported.text
    assert api.files() == [f"{report['id']}.md"]
    written = (api.exports / f"{report['id']}.md").read_text(encoding="utf-8")
    assert exported.json()["markdown"] == written
    assert written.startswith("# SQL injection in the login form")
    saved = api.client.get(f"/reports/{report['id']}").json()
    assert (saved["status"], saved["exported_by"]) == ("exported", "Ayse")
    assert saved["export_path"] == exported.json()["path"]
    assert api.export(report["id"]).status_code == 409


def test_a_report_is_exported_once_in_each_format(api):
    """S2: the same approved report goes to HackerOne and to Bugcrowd, and keeps its Markdown."""
    target = api.finding()
    decide(api.client, target, "approve")
    report_id = api.draft(target)["id"]
    api.approve_text(report_id, 1)

    unknown = api.export(report_id, "pdf")
    assert unknown.status_code == 422 and api.files() == []

    hackerone = api.export(report_id, "hackerone")
    assert hackerone.status_code == 200, hackerone.text
    assert hackerone.json()["format"] == "hackerone"
    assert hackerone.json()["markdown"].startswith("## Title\n\nSQL injection in the login form")
    bugcrowd = api.export(report_id, "bugcrowd")
    assert bugcrowd.status_code == 200, bugcrowd.text
    assert (
        "VRT category: Server-Side Injection > SQL Injection (CWE-89)"
        in bugcrowd.json()["markdown"]
    )
    assert api.export(report_id).status_code == 200
    assert api.files() == [
        f"{report_id}.bugcrowd.md",
        f"{report_id}.hackerone.md",
        f"{report_id}.md",
    ]
    names = [
        api.client.get(f"/reports/{report_id}/exports/{format}").headers["content-disposition"]
        for format in ("bugcrowd", "hackerone", "markdown")
    ]
    start = f'attachment; filename="sieve-report-{report_id[:8]}'
    assert names == [f'{start}.bugcrowd.md"', f'{start}.hackerone.md"', f'{start}.md"']

    saved = api.client.get(f"/reports/{report_id}").json()
    assert saved["status"] == "exported"
    assert sorted(done["format"] for done in saved["exports"]) == [
        "bugcrowd",
        "hackerone",
        "markdown",
    ]
    for format in ("hackerone", "bugcrowd", "markdown"):
        again = api.export(report_id, format)
        assert again.status_code == 409
        assert again.json()["detail"] == f"report is already exported as {format}"


def test_the_platform_formats_need_the_approvals_that_markdown_needs(api):
    """F5, tests 1 and 2, for both platform formats."""
    target = api.finding()
    decide(api.client, target, "approve")
    report_id = api.draft(target)["id"]
    for format in ("hackerone", "bugcrowd"):
        refused = api.export(report_id, format)
        assert refused.status_code == 409
        assert refused.json()["detail"] == "current report text is not approved"

    api.approve_text(report_id, 1)
    assert decide(api.client, target, "reject").status_code == 201
    for format in ("hackerone", "bugcrowd"):
        assert api.export(report_id, format).status_code == 409
    assert api.files() == []


def test_an_unreviewed_or_rejected_finding_gets_no_report(api):
    """F5, test 1: nothing to export, and no file."""
    unreviewed = api.finding()
    rejected = api.finding(CURSOR_RULE, 46)
    decide(api.client, rejected, "reject")
    for target, state in ((unreviewed, "triaged"), (rejected, "rejected")):
        response = api.post("/reports", {"finding_id": target})
        assert response.status_code == 409
        assert response.json()["detail"] == f"finding {target} is {state}, not approved"
        assert api.client.get(f"/findings/{target}/report").json() == {
            "report": None,
            "draft_job": None,
        }
    assert api.export(str(uuid.uuid4())).status_code == 404
    assert api.files() == []


def test_a_finding_rejected_after_its_approval_cant_be_exported(api):
    """F5, test 1, also with the text already approved."""
    target = api.finding()
    decide(api.client, target, "approve")
    report = api.draft(target)
    api.approve_text(report["id"], 1)
    decide(api.client, target, "reject")
    response = api.export(report["id"])
    assert response.status_code == 409
    assert "no approved finding" in response.json()["detail"]
    assert api.files() == []


def test_a_finding_rejected_before_its_draft_runs_gets_no_report(api):
    target = api.finding()
    decide(api.client, target, "approve")
    assert api.post("/reports", {"finding_id": target}).status_code == 202
    decide(api.client, target, "reject")
    assert api.work(reply()).requests == []
    found = api.client.get(f"/findings/{target}/report").json()
    assert found["report"] is None
    assert found["draft_job"]["status"] == "failed"
    assert "not approved" in found["draft_job"]["error"]


def test_only_approved_text_is_exported(api):
    """F5, test 2: not before the text is approved, nor after an edit or a new draft until
    it is approved again."""
    target = api.finding()
    decide(api.client, target, "approve")
    report_id = api.draft(target)["id"]
    assert api.export(report_id).status_code == 409

    api.approve_text(report_id, 1)
    edited = api.client.patch(
        f"/reports/{report_id}",
        json={"editor": "Ayse", "version": 1, "title": "SQL injection in /lab"},
        headers=UI,
    )
    assert edited.status_code == 200, edited.text
    assert edited.json()["text"]["version"] == 2
    assert api.export(report_id).json()["detail"] == "current report text is not approved"

    api.approve_text(report_id, 2)
    assert api.post(f"/reports/{report_id}/redraft", {}).status_code == 202
    api.work(reply(title="SQL injection, drafted again"))
    assert api.client.get(f"/reports/{report_id}").json()["text"]["version"] == 3
    assert api.export(report_id).status_code == 409
    assert api.files() == []

    assert api.approve_text(report_id, 2).status_code == 409
    api.approve_text(report_id, 3)
    assert api.export(report_id).status_code == 200


def test_a_groups_report_waits_for_every_member_and_leaves_rejected_ones_out(api):
    """F5, test 3."""
    first = api.finding(verdict=False)
    second = api.finding(CURSOR_RULE, 46, verdict=False)
    group_id = group(api.database, api.scan_id, first, second)
    add_verdict(api.database, api.run_id, group=group_id)
    decide(api.client, first, "approve")
    report = api.draft(first)
    assert report["finding_ids"] == [first]
    api.approve_text(report["id"], 1)

    waiting = api.export(report["id"])
    assert waiting.status_code == 409 and second in waiting.json()["detail"]
    assert api.files() == []
    # Asking through the other member finds the same report and queues nothing.
    assert api.client.get(f"/findings/{second}/report").json()["report"]["id"] == report["id"]

    decide(api.client, second, "reject")
    exported = api.export(report["id"])
    assert exported.status_code == 200, exported.text
    assert api.client.get(f"/reports/{report['id']}").json()["finding_ids"] == [first]


def test_an_export_links_to_its_reviews_and_keeps_both_texts(api):
    """F5, test 4."""
    target = api.finding()
    assert edit(api.client, target, reasoning="Confirmed by hand.").status_code == 201
    review_id = decide(api.client, target, "approve").json()["id"]
    report_id = api.draft(target)["id"]
    api.client.patch(
        f"/reports/{report_id}",
        json={"editor": "Ayse", "version": 1, "summary": "The reviewer's summary."},
        headers=UI,
    )
    api.approve_text(report_id, 2)
    assert api.export(report_id).status_code == 200

    report = api.client.get(f"/reports/{report_id}").json()
    assert [text["source"] for text in report["versions"]] == ["llm_draft", "reviewer_edit"]
    assert report["versions"][0]["summary"] != "The reviewer's summary."
    assert report["versions"][1]["approved_by"] == "Ayse"
    assert report["versions"][1]["approved_at"] is not None
    with psycopg.connect(api.database) as conn:
        links = conn.execute(
            "SELECT rf.review_id::text, r.reviewer, r.created_at IS NOT NULL"
            " FROM report_findings rf JOIN reviews r ON r.id = rf.review_id"
            " WHERE rf.report_id = %s",
            (report_id,),
        ).fetchall()
    assert links == [(review_id, "Furkan", True)]


def test_asking_twice_queues_one_draft(api):
    target = api.finding()
    decide(api.client, target, "approve")
    first = api.post("/reports", {"finding_id": target}).json()
    second = api.post("/reports", {"finding_id": target}).json()
    assert first["draft_job"]["id"] == second["draft_job"]["id"]
    assert len(api.work(reply()).requests) == 1
    again = api.post("/reports", {"finding_id": target})
    assert again.status_code == 200 and again.json()["report_id"] is not None


def test_a_draft_is_charged_to_the_triage_run(api):
    target = api.finding()
    decide(api.client, target, "approve")
    api.draft(target)
    with psycopg.connect(api.database) as conn:
        calls, cost, job_calls = conn.execute(
            "SELECT count(*), sum(cost_usd), count(job_id) FROM llm_calls WHERE triage_run_id = %s",
            (api.run_id,),
        ).fetchone()
        (run_cost,) = conn.execute(
            "SELECT cost_usd FROM triage_runs WHERE id = %s", (api.run_id,)
        ).fetchone()
    assert calls == job_calls == 1
    assert run_cost == round(cost, 4)


def test_a_draft_over_the_runs_budget_fails_and_keeps_the_approval(database, tmp_path):
    api = Api(database, tmp_path, budget="0.0001")
    target = api.finding()
    decide(api.client, target, "approve")
    api.post("/reports", {"finding_id": target})
    assert api.work(reply()).requests == []
    found = api.client.get(f"/findings/{target}/report").json()
    assert found["report"] is None
    assert found["draft_job"]["error"].startswith("BudgetExceeded")
    assert api.client.get(f"/findings/{target}").json()["state"] == "approved"


def test_an_edit_of_an_old_version_or_to_an_incomplete_text_is_refused(api):
    target = api.finding()
    decide(api.client, target, "approve")
    report_id = api.draft(target)["id"]

    def patch(**body):
        return api.client.patch(f"/reports/{report_id}", json={"editor": "Ayse"} | body, headers=UI)

    assert patch(version=1, summary="").status_code == 422
    assert patch(version=1, summary="Changed.").status_code == 200
    assert patch(version=1, summary="Changed again.").status_code == 409


def test_another_web_page_cant_change_a_report(api):
    target = api.finding()
    response = api.client.post(
        "/reports", json={"finding_id": target}, headers={"Origin": "http://evil.example"}
    )
    assert response.status_code == 403


def test_unknown_ids_are_not_found(api):
    unknown = str(uuid.uuid4())
    assert api.post("/reports", {"finding_id": unknown}).status_code == 404
    assert api.client.get(f"/findings/{unknown}/report").status_code == 404
    assert api.client.get(f"/reports/{unknown}").status_code == 404
    assert api.post(f"/reports/{unknown}/redraft", {}).status_code == 404
