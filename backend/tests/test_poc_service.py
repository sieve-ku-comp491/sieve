"""The PoC service: guides from the model or a reviewer, approval, and the sandbox check."""

import json
from dataclasses import replace
from datetime import UTC, datetime
from decimal import Decimal

import pytest

from app.llm.budget import Budget
from app.llm.cache import InMemoryResponseCache
from app.llm.call_log import InMemoryCallLog
from app.llm.catalog import Catalog, ModelInfo, Price
from app.llm.client import LLMClient
from app.llm.fake import FakeProvider
from app.llm.provider import RequestBlocked
from app.llm.types import CodeBlock
from app.poc.models import NoGuide, PocDraftError, PocInvalid
from app.poc.sandbox import SandboxResult
from app.poc.service import PocService
from app.poc.store import InMemoryPocStore
from app.poc.targets import NoTarget, load_targets
from app.reports import (
    FindingContext,
    InMemoryReportStore,
    Location,
    MarkdownFormat,
    NotApproved,
    ReportService,
    RuleHit,
    Severity,
    StaleVersion,
)

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
JUICE_SHOP = (
    "https://github.com/juice-shop/juice-shop",
    "f189f521266f42c6bd05884468292000cee852ed",
)
PRICE = Price(
    input=Decimal("1.00"),
    output=Decimal("2.00"),
    cache_read=Decimal("0.10"),
    cache_write=Decimal("1.25"),
)
SECRET_LINE = "const key = 'REDACTED'"
REPORT = {
    "title": "SQL injection in the login route",
    "summary": "routes/login.ts formats the email into its SQL string.",
    "impact": "An attacker logs in as any user.",
    "steps_to_reproduce": ["Send POST /rest/user/login with the email ' OR 1=1--."],
    "fix": "Pass the email as a replacement.",
    "references": [],
}
POC = {
    "requests": [
        {"method": "POST", "path": "/rest/user/login", "json": {"email": "' OR 1=1--"}},
    ],
    "success": {"status": 200, "body_contains": '"umail":"admin@juice-sh.op"'},
}
GUIDE = {"steps": ["1. Send the login request.", "The answer has a token for admin."], "poc": POC}


class FakeSandbox:
    def __init__(self, status: str = "verified"):
        self.status = status
        self.runs: list[tuple[str, dict, str]] = []

    def run(self, target, poc, check_id) -> SandboxResult:
        self.runs.append((target.name, poc, check_id))
        return SandboxResult(
            status=self.status,
            reason="the last answer contains the marker",
            log="request 1: POST /rest/user/login",
            target=target.name,
            target_image=target.image,
            target_image_id="sha256:target",
            runner_image="python:3.14-alpine",
            runner_image_id="sha256:runner",
            started_at=NOW,
            finished_at=NOW,
        )


def context(states=None, file="routes/login.ts") -> FindingContext:
    return FindingContext(
        finding_ids=("finding-1",),
        states=states or {"finding-1": "approved"},
        rules=(RuleHit("semgrep", "sequelize-raw-query", "Raw SQL query."),),
        cwes=("CWE-89",),
        locations=(Location(file, 34, 34),),
        code=(CodeBlock(file, 30, 36, f"{SECRET_LINE}\nmodels.sequelize.query(`...${{email}}`)"),),
        reasoning="req.body.email reaches the query.",
        cited_lines=(Location(file, 34, 34),),
        severity=Severity(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", 9.3, "critical"
        ),
        justifications={},
    )


def make(tmp_path, replies=(), sandbox=None, scan=JUICE_SHOP, finding=None):
    finding = finding or context()
    provider = FakeProvider(replies=[json.dumps(REPORT), *replies])
    client = LLMClient(
        providers={"fake": provider},
        catalog=Catalog(
            {"fake-model": ModelInfo("fake-model", "fake", PRICE, temperature=False)},
            checked_on="test",
        ),
        budget=Budget("1.00"),
        call_log=InMemoryCallLog(),
        cache=InMemoryResponseCache(),
    )
    reports = InMemoryReportStore([finding])
    report_service = ReportService(
        reports, client, tmp_path / "exports", model="fake-model", now=lambda: NOW
    )
    report_id = report_service.draft(("finding-1",)).report_id
    service = PocService(
        InMemoryPocStore({"finding-1": scan}),
        reports,
        load_targets(),
        client=client,
        sandbox=sandbox or FakeSandbox(),
        model="fake-model",
        now=lambda: NOW,
    )
    report_service.proofs = service.proof
    return service, report_service, report_id, provider


def test_a_guide_from_the_model_is_saved_as_version_1(tmp_path):
    service, _, report_id, provider = make(tmp_path, replies=[json.dumps(GUIDE)])
    guide = service.draft(report_id)
    assert guide.version == 1
    assert guide.source == "llm_draft"
    assert guide.target == "juice-shop"
    assert guide.steps == ("Send the login request.", "The answer has a token for admin.")
    assert guide.poc == POC
    assert guide.llm_call_id is not None
    assert not guide.approved
    request = provider.requests[-1]
    data = request.messages[-1].content
    assert '"base_url": "http://target:3000"' in data
    assert "SQL injection in the login route" in data
    assert SECRET_LINE in data


def test_an_answer_that_is_not_a_guide_is_asked_for_again_with_what_was_wrong(tmp_path):
    bad = {"steps": ["x"], "poc": {"requests": [{"method": "GET", "path": "http://x/"}]}}
    service, _, report_id, provider = make(tmp_path, replies=[json.dumps(bad), json.dumps(GUIDE)])
    assert service.draft(report_id).version == 1
    retry = provider.requests[-1].messages[-1].content
    assert '"retry": 1' in retry
    assert "path is not a path on the target" in retry


def test_two_answers_that_are_not_guides_save_nothing(tmp_path):
    service, _, report_id, _ = make(tmp_path, replies=["not json", "{}"])
    with pytest.raises(PocDraftError, match="not an object with steps and poc"):
        service.draft(report_id)
    assert service.versions(report_id) == []


def test_a_guide_that_the_api_blocks_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr("app.llm.client.BLOCKED_WAITS", (0, 0))
    service, _, report_id, provider = make(tmp_path)
    provider.error = RequestBlocked("OpenAI API error 400: Request blocked.")
    with pytest.raises(PocDraftError, match="the API blocked the request each time"):
        service.draft(report_id)
    assert service.versions(report_id) == []


def test_a_finding_that_no_local_copy_runs_gets_no_guide(tmp_path):
    service, _, report_id, provider = make(tmp_path, finding=context(file="lib/insecurity.ts"))
    service.targets = [replace(t, paths=("routes/",)) for t in service.targets]
    with pytest.raises(NoTarget, match="no local copy"):
        service.draft(report_id)
    assert len(provider.requests) == 1


def test_a_report_whose_finding_was_rejected_since_gets_no_guide(tmp_path):
    service, _, report_id, _ = make(tmp_path, replies=[json.dumps(GUIDE)])
    service.reports.set_state("finding-1", "rejected")
    with pytest.raises(NotApproved):
        service.draft(report_id)


def test_a_finding_rejected_after_its_guide_was_written_stops_the_guide(tmp_path):
    """The guide is written while the finding is approved. Once it is rejected, the guide
    can't change, be approved or run, so the finding can't be marked verified."""
    sandbox = FakeSandbox()
    service, _, report_id, _ = make(tmp_path, sandbox=sandbox)
    service.edit(report_id, ["Send it."], POC, "ali", version=0)
    service.reports.set_state("finding-1", "rejected")
    with pytest.raises(NotApproved, match="no approved finding in the report"):
        service.edit(report_id, ["Send it again."], POC, "ali", version=1)
    with pytest.raises(NotApproved, match="no approved finding in the report"):
        service.approve(report_id, 1, "riad")

    service.reports.set_state("finding-1", "approved")
    service.approve(report_id, 1, "riad")
    service.reports.set_state("finding-1", "rejected")
    with pytest.raises(NotApproved, match="no approved finding in the report"):
        service.check(report_id, "c1")
    assert sandbox.runs == []
    assert [guide.version for guide in service.versions(report_id)] == [1]


def test_a_hand_written_guide_is_a_new_version_and_is_checked_like_the_models(tmp_path):
    service, _, report_id, _ = make(tmp_path, replies=[json.dumps(GUIDE)])
    service.draft(report_id)
    guide = service.edit(report_id, ["Send it."], POC, "ali", version=1)
    assert (guide.version, guide.source, guide.author) == (2, "reviewer_edit", "ali")
    with pytest.raises(StaleVersion):
        service.edit(report_id, ["Send it."], POC, "ali", version=1)
    with pytest.raises(PocInvalid, match="success.body_contains"):
        service.edit(report_id, ["Send it."], {"requests": POC["requests"], "success": {}}, "ali")


def test_only_an_approved_guide_runs_in_the_sandbox(tmp_path):
    sandbox = FakeSandbox()
    service, _, report_id, _ = make(tmp_path, sandbox=sandbox)
    with pytest.raises(NoGuide):
        service.check(report_id, "c1")
    service.edit(report_id, ["Send it."], POC, "ali", version=0)
    with pytest.raises(NotApproved, match="version 1 is not approved"):
        service.check(report_id, "c1")
    service.approve(report_id, 1, "riad")
    check = service.check(report_id, "c1")
    assert (check.status, check.guide_version, check.target) == ("verified", 1, "juice-shop")
    assert sandbox.runs == [("juice-shop", POC, "c1")]
    assert service.checks(report_id) == [check]


def test_an_older_version_cant_be_approved(tmp_path):
    service, _, report_id, _ = make(tmp_path)
    service.edit(report_id, ["Send it."], POC, "ali", version=0)
    service.edit(report_id, ["Send it again."], POC, "ali", version=1)
    with pytest.raises(StaleVersion):
        service.approve(report_id, 1, "riad")


def test_the_export_has_the_approved_guide_and_its_check(tmp_path):
    service, reports, report_id, _ = make(tmp_path)
    service.edit(report_id, ["Send it."], POC, "ali", version=0)
    reports.approve_text(report_id, 1, "riad")
    assert service.proof(report_id) is None

    service.approve(report_id, 1, "riad")
    service.check(report_id, "c1")
    markdown = reports.export(report_id, "riad")
    assert "## Proof of concept" in markdown
    assert "1. Send it." in markdown
    assert "on 2026-12-02 12:00 UTC against a local copy (sha256:target): verified." in markdown
    assert '"body_contains": "\\"umail\\":\\"admin@juice-sh.op\\""' in markdown
    assert markdown.index("## Steps to reproduce") < markdown.index("## Proof of concept")
    assert markdown.index("## Proof of concept") < markdown.index("## Fix")


def test_a_poc_with_backticks_keeps_its_fence_closed(tmp_path):
    service, reports, report_id, _ = make(tmp_path)
    poc = POC | {"success": {"body_contains": "````"}}
    service.edit(report_id, ["Send it."], poc, "ali", version=0)
    service.approve(report_id, 1, "riad")
    report = reports.get(report_id)
    markdown = MarkdownFormat().render(replace(report, proof=service.proof(report_id)))
    assert "\n`````json\n" in markdown
