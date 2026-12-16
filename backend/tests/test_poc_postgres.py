"""The PoC service on the findings store, with the real PyGoat finding of the report tests.

The model's answers come from a fake provider and the sandbox is a fake, so these tests need
PostgreSQL but not Docker. Skipped without SIEVE_TEST_DATABASE_URL, like the other store tests.
"""

import json
import uuid
from dataclasses import replace

import psycopg
import pytest
from test_poc_service import POC, FakeSandbox
from test_reports_postgres import (
    FIXTURE,
    FORMATTED_SQL,
    MANIFEST,
    finding,
    make_service,
    reply,
    review,
    triage,
)

from app.poc.models import NoGuide
from app.poc.postgres import PostgresPocStore
from app.poc.service import PocService
from app.poc.targets import load_targets
from app.reports import NotApproved, StaleVersion
from app.reports.postgres import PostgresReportStore
from app.store import load_sarif

COMMIT = "2aa4cc14f251e4a780e94e200aed6b36a5b15c21"
GUIDE = {"steps": ["Send the login form with a UNION SELECT."], "poc": POC}


@pytest.fixture
def report(database, tmp_path):
    """The report of the SQL injection finding on line 57 of PyGoat's lab, triaged, approved and
    drafted, in a scan of a repository URL of its own, which a copy of PyGoat's lab target
    runs."""
    repo_url = f"https://github.com/test-{uuid.uuid4().hex[:12]}/pygoat"
    scan = load_sarif(
        database,
        tmp_path / "data",
        MANIFEST,
        FIXTURE / "semgrep-pygoat.sarif",
        FIXTURE / "pygoat",
        repo_url,
        COMMIT,
    ).scan_id
    finding_id = finding(database, scan, FORMATTED_SQL, 57)
    triage(database, scan, finding_id=finding_id)
    review(database, finding_id)
    reports, _ = make_service(database, tmp_path, [reply(), json.dumps(GUIDE)])
    report_id = reports.draft((finding_id,)).report_id
    targets = [
        replace(target, repo_url=repo_url)
        for target in load_targets()
        if target.name == "pygoat-sql-injection-lab"
    ]
    service = PocService(
        PostgresPocStore(database),
        PostgresReportStore(database),
        targets,
        client=reports.client,
        sandbox=FakeSandbox(),
        model="fake-model",
    )
    reports.proofs = service.proof
    return service, reports, report_id, finding_id


def status_of(database, finding_id) -> str | None:
    with psycopg.connect(database) as conn:
        row = conn.execute(
            "SELECT status FROM poc_status WHERE finding_id = %s", (finding_id,)
        ).fetchone()
    return row and row[0]


def test_a_guide_from_draft_to_a_verified_finding_and_the_export(database, report):
    service, reports, report_id, finding_id = report
    guide = service.draft(report_id)
    assert (guide.version, guide.source, guide.target) == (
        1,
        "llm_draft",
        "pygoat-sql-injection-lab",
    )
    assert guide.poc == POC
    # jsonb sorts keys by length, and the store gives them back in reading order.
    assert list(guide.poc) == ["requests", "success"]
    assert list(guide.poc["requests"][0])[:2] == ["method", "path"]
    with pytest.raises(NotApproved):
        service.check(report_id, uuid.uuid4().hex[:12])
    assert status_of(database, finding_id) is None

    service.approve(report_id, 1, "ali")
    check = service.check(report_id, uuid.uuid4().hex[:12])
    assert (check.status, check.guide_version) == ("verified", 1)
    assert service.checks(report_id) == [check]
    assert status_of(database, finding_id) == "verified"

    reports.approve_text(report_id, 1, "ali")
    markdown = reports.export(report_id, "ali")
    assert "## Proof of concept" in markdown
    assert "1. Send the login form with a UNION SELECT." in markdown


def test_a_new_version_is_not_checked_until_its_own_check(database, report):
    service, _, report_id, finding_id = report
    service.edit(report_id, ["Send it."], POC, "ali", version=0)
    service.approve(report_id, 1, "ali")
    service.check(report_id, uuid.uuid4().hex[:12])
    assert status_of(database, finding_id) == "verified"

    service.edit(report_id, ["Send it again."], POC, "ali", version=1)
    assert status_of(database, finding_id) is None
    with pytest.raises(StaleVersion):
        service.approve(report_id, 1, "ali")
    assert [guide.version for guide in service.versions(report_id)] == [1, 2]


def test_a_check_of_a_report_without_a_guide_is_refused(report):
    service, _, report_id, _ = report
    with pytest.raises(NoGuide):
        service.check(report_id, uuid.uuid4().hex[:12])
