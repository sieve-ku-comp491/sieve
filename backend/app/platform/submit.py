"""Submitting an exported report to the mock platform server (requirement S4, docs/platform.md).

Sieve has no code that submits to a real bug bounty program. A submission goes only to the mock
platform server of app.platform.mock_server, at SIEVE_PLATFORM_URL, http://mock-platform:8090/v1
by default, and the address is checked before anything else: any host other than the mock's
Compose service or this machine is refused before a request is made.

A report is submitted only when it was exported, which needs a person's approval of every
finding in it and of its text (requirement F5), and only to a program whose imported scope has
the report's repository in it (S3). The body is the Hacker API's report: the title, the
exported Markdown as vulnerability_information, the impact, the CVSS v4.0 level as
severity_rating and the asset's ID as structured_scope_id. The request goes straight to the
mock server, never through a proxy from the environment. Each submission is recorded in
submissions, and a report goes to each program once.
"""

import json
import urllib.parse
from dataclasses import dataclass
from datetime import datetime

import psycopg
from psycopg.rows import dict_row

from app.platform.hackerone import MOCK_CREDENTIALS, Request, Transport, direct_transport
from app.platform.scope import check_report, load_scope
from app.reports.formats import MarkdownFormat
from app.reports.models import Report
from app.reports.postgres import PostgresReportStore

PLATFORM = "hackerone"
MOCK_PLATFORM_URL = "http://mock-platform:8090/v1"
PLATFORM_URL_VARIABLE = "SIEVE_PLATFORM_URL"
# The mock's Compose service, and this machine for tests and a mock started by hand.
MOCK_HOSTS = ("mock-platform", "localhost", "127.0.0.1", "[::1]")


class SubmissionRefused(Exception):
    """A submission that Sieve doesn't send. The message says why."""


@dataclass(frozen=True)
class Submission:
    report_id: str
    handle: str
    asset_remote_id: str
    platform_url: str
    remote_id: str
    submitted_by: str
    submitted_at: datetime


def check_platform_url(url: str) -> str:
    """The URL, when it is the mock platform server's. Raises SubmissionRefused for any other,
    such as https://api.hackerone.com/v1, so no request ever goes to a real platform."""
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError, AttributeError:
        raise SubmissionRefused(f"{url!r} is not a URL") from None
    host = parts.netloc.rsplit("@", 1)[-1]
    if port is not None:
        host = host.rsplit(":", 1)[0]
    if parts.scheme != "http" or "@" in parts.netloc or host.lower() not in MOCK_HOSTS:
        raise SubmissionRefused(
            f"Sieve submits only to the mock platform server, not to {parts.netloc or url} "
            f"(requirement S4): set {PLATFORM_URL_VARIABLE} to {MOCK_PLATFORM_URL}"
        )
    return url.rstrip("/")


def submission_body(report: Report, handle: str, structured_scope_id: str) -> dict:
    """The Hacker API's request body for the report on one program and asset."""
    attributes = {
        "team_handle": handle,
        "title": " ".join(report.title.split()),
        "vulnerability_information": MarkdownFormat().render(report),
        "impact": report.impact.strip(),
        "severity_rating": report.severity.level,
    }
    if structured_scope_id.isdigit():
        attributes["structured_scope_id"] = int(structured_scope_id)
    return {"data": {"type": "report", "attributes": attributes}}


def exported_report(conninfo: str, report_id: str) -> Report:
    """The report as it was exported. Raises SubmissionRefused, with the export check's
    reasons, for a report that hasn't been exported, and LookupError for one that doesn't
    exist."""
    store = PostgresReportStore(conninfo)
    try:
        stored = store.get_report(report_id)
    except LookupError, ValueError, psycopg.errors.InvalidTextRepresentation:
        raise LookupError(f"there is no report {report_id}") from None
    if stored.status != "exported":
        reasons = store.export_refusals(report_id) or ["it is approved but not exported yet"]
        raise SubmissionRefused(
            f"report {report_id} can't be submitted before it is exported: " + "; ".join(reasons)
        )
    text = next(t for t in store.texts(report_id) if t.version == stored.exported_text_version)
    return Report.of(report_id, stored.finding_ids, text, stored.status, stored.exported_at)


def submit_report(
    conninfo: str,
    report_id: str,
    handle: str,
    submitted_by: str,
    platform_url: str = MOCK_PLATFORM_URL,
    transport: Transport = direct_transport,
) -> Submission:
    """Sends the exported report to the mock platform server as a report on the program, and
    records it. Raises SubmissionRefused when the URL isn't the mock's, the report isn't
    exported, or it was submitted to the program before, NoProgramScope or OutsideProgramScope
    from the scope check, and LookupError for a report that doesn't exist. Nothing is sent
    when it raises before the request."""
    base = check_platform_url(platform_url)
    if not submitted_by or not submitted_by.strip():
        raise SubmissionRefused("say who submits the report")
    report = exported_report(conninfo, report_id)
    asset = check_report(conninfo, report_id, PLATFORM, handle)
    scope = load_scope(conninfo, PLATFORM, handle)
    assert scope is not None
    with psycopg.connect(conninfo, row_factory=dict_row) as conn:
        # One submission of a report to a program, also when two are started at once.
        conn.execute(
            "SELECT pg_advisory_xact_lock(hashtext(%s))", (f"submission:{report_id}:{handle}",)
        )
        earlier = conn.execute(
            """SELECT s.remote_id FROM submissions s JOIN program_scopes p ON p.id = s.scope_id
               WHERE s.report_id = %s AND p.platform = %s AND p.handle = %s""",
            (report_id, PLATFORM, handle),
        ).fetchone()
        if earlier is not None:
            raise SubmissionRefused(
                f"report {report_id} was submitted to {handle} before, as report "
                f"{earlier['remote_id']}"
            )
        body = json.dumps(submission_body(report, handle, asset.remote_id)).encode()
        answer = transport(
            Request(
                "POST",
                f"{base}/hackers/reports",
                {
                    "Authorization": MOCK_CREDENTIALS.header(),
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                },
                body,
            )
        )
        remote_id = _remote_id(answer.status, answer.body)
        row = conn.execute(
            """INSERT INTO submissions (report_id, scope_id, asset_remote_id, platform_url,
                   remote_id, submitted_by)
               SELECT %s, id, %s, %s, %s, %s FROM program_scopes
               WHERE platform = %s AND handle = %s
               RETURNING submitted_at""",
            (report_id, asset.remote_id, base, remote_id, submitted_by, PLATFORM, handle),
        ).fetchone()
    return Submission(
        report_id, handle, asset.remote_id, base, remote_id, submitted_by, row["submitted_at"]
    )


def _remote_id(status: int, body: bytes) -> str:
    try:
        answer = json.loads(body)
    except ValueError, UnicodeDecodeError:
        answer = None
    if status != 201:
        details = []
        if isinstance(answer, dict):
            details = [
                str(error.get("detail") or error.get("title"))
                for error in answer.get("errors") or []
                if isinstance(error, dict)
            ]
        raise SubmissionRefused(
            f"the mock platform server answered HTTP {status}"
            + (f": {'; '.join(details)}" if details else "")
        )
    data = answer.get("data") if isinstance(answer, dict) else None
    remote_id = data.get("id") if isinstance(data, dict) else None
    if not isinstance(remote_id, str) or not remote_id:
        raise SubmissionRefused("the mock platform server's answer has no report ID")
    return remote_id
