"""Submission of exported reports to the mock platform server (requirement S4, docs/platform.md).

The reports are real PyGoat findings of tests/adapter_fixture, drafted by a fake model, approved
and exported as in test_reports_postgres.py. The program's scope is the saved Hacker API answer
of tests/platform_fixture, and the mock server runs on 127.0.0.1. No request goes to a real
platform. Skipped without SIEVE_TEST_DATABASE_URL.
"""

import json
import uuid

import psycopg
import pytest

from app.platform import (
    NoProgramScope,
    OutsideProgramScope,
    SubmissionRefused,
    check_platform_url,
    save_scope,
    submit_report,
)
from app.platform.__main__ import main
from app.platform.hackerone import Request, Response, direct_transport, urllib_transport
from app.store import load_sarif
from tests.test_platform_scope import fixture_assets
from tests.test_reports_postgres import (
    FIXTURE,
    FORMATTED_SQL,
    MANIFEST,
    finding,
    make_service,
    reply,
    review,
    triage,
)


class Recording:
    """A transport that records every request and sends it on, if it is given where to."""

    def __init__(self, send=None):
        self.sent: list[Request] = []
        self.send = send

    def __call__(self, request: Request) -> Response:
        self.sent.append(request)
        if self.send is None:
            raise AssertionError(f"a request was made to {request.url}")
        return self.send(request)


@pytest.fixture
def handle(database) -> str:
    handle = f"example-org-{uuid.uuid4().hex[:8]}"
    save_scope(database, "hackerone", handle, fixture_assets())
    return handle


def scan_of(database, tmp_path, repository: str) -> str:
    return load_sarif(
        database,
        tmp_path / "data",
        MANIFEST,
        FIXTURE / "semgrep-pygoat.sarif",
        FIXTURE / "pygoat",
        repository,
        "2aa4cc14f251e4a780e94e200aed6b36a5b15c21",
    ).scan_id


def own_repository() -> str:
    """A repository under the saved scope's wildcard, of its own for each test, so the matching
    of repeated scans doesn't carry reviews from test to test."""
    return f"https://github.com/example-org/shop-{uuid.uuid4().hex[:8]}"


def drafted_report(database, tmp_path, repository: str | None = None):
    """The SQL injection finding on line 57, triaged and approved, with a drafted report."""
    scan = scan_of(database, tmp_path, repository or own_repository())
    finding_id = finding(database, scan, FORMATTED_SQL, 57)
    triage(database, scan, finding_id=finding_id)
    review(database, finding_id)
    service, _ = make_service(database, tmp_path, [reply()])
    return service, service.draft((finding_id,)).report_id, finding_id


def exported(database, tmp_path, repository: str | None = None) -> str:
    service, report_id, _ = drafted_report(database, tmp_path, repository)
    service.approve_text(report_id, 1, "ayse")
    service.export(report_id, exported_by="ayse")
    return report_id


def submissions_of(database, report_id) -> list[dict]:
    with psycopg.connect(database) as conn:
        rows = conn.execute(
            """SELECT p.handle, s.asset_remote_id, s.remote_id, s.submitted_by
               FROM submissions s JOIN program_scopes p ON p.id = s.scope_id
               WHERE s.report_id = %s""",
            (report_id,),
        ).fetchall()
    return [dict(zip(("handle", "asset", "remote_id", "by"), row, strict=True)) for row in rows]


def test_a_test_submission_reaches_the_mock_server(database, tmp_path, handle, mock_platform):
    url, received = mock_platform
    report_id = exported(database, tmp_path)

    submission = submit_report(database, report_id, handle, "ayse", platform_url=f"{url}/v1")

    assert submission.remote_id == "1" and submission.asset_remote_id == "1004"
    (report,) = received.all()
    attributes = report["attributes"]
    assert attributes["team_handle"] == handle
    assert attributes["title"] == "SQL injection in the login form of the SQL injection lab"
    assert attributes["vulnerability_information"].startswith(
        "# SQL injection in the login form of the SQL injection lab\n\n"
        "Severity: Critical (CVSS 4.0 score 9.3)\n"
    )
    assert attributes["impact"] == json.loads(reply())["impact"]
    assert attributes["severity_rating"] == "critical"
    assert attributes["structured_scope_id"] == 1004
    assert submissions_of(database, report_id) == [
        {"handle": handle, "asset": "1004", "remote_id": "1", "by": "ayse"}
    ]


def test_the_body_is_the_exported_markdown_file(database, tmp_path, handle, mock_platform):
    url, received = mock_platform
    report_id = exported(database, tmp_path)

    submit_report(database, report_id, handle, "ayse", platform_url=f"{url}/v1")

    exported_file = tmp_path / "exports" / f"{report_id}.md"
    (report,) = received.all()
    assert report["attributes"]["vulnerability_information"] == exported_file.read_text()


def test_a_report_whose_text_is_not_approved_is_refused(database, tmp_path, handle):
    _, report_id, _ = drafted_report(database, tmp_path)
    transport = Recording()

    with pytest.raises(SubmissionRefused) as raised:
        submit_report(database, report_id, handle, "ayse", "http://127.0.0.1:9/v1", transport)

    assert "can't be submitted before it is exported" in str(raised.value)
    assert "current report text is not approved" in str(raised.value)
    assert transport.sent == [] and submissions_of(database, report_id) == []


def test_a_report_whose_finding_was_rejected_after_approval_is_refused(database, tmp_path, handle):
    service, report_id, finding_id = drafted_report(database, tmp_path)
    service.approve_text(report_id, 1, "ayse")
    review(database, finding_id, "reject")
    transport = Recording()

    with pytest.raises(SubmissionRefused) as raised:
        submit_report(database, report_id, handle, "ayse", "http://127.0.0.1:9/v1", transport)

    assert "no approved finding in the report" in str(raised.value)
    assert transport.sent == []


def test_a_report_approved_but_not_exported_is_refused(database, tmp_path, handle):
    service, report_id, _ = drafted_report(database, tmp_path)
    service.approve_text(report_id, 1, "ayse")

    with pytest.raises(SubmissionRefused, match="approved but not exported yet"):
        submit_report(database, report_id, handle, "ayse", "http://127.0.0.1:9/v1", Recording())


def test_a_report_outside_the_program_scope_is_refused_naming_the_asset(database, tmp_path, handle):
    report_id = exported(database, tmp_path, "https://github.com/example-org/legacy-admin")
    transport = Recording()

    with pytest.raises(OutsideProgramScope) as raised:
        submit_report(database, report_id, handle, "ayse", "http://127.0.0.1:9/v1", transport)

    assert str(raised.value).startswith("https://github.com/example-org/legacy-admin is listed")
    assert transport.sent == [] and submissions_of(database, report_id) == []


def test_a_program_whose_scope_was_not_imported_is_refused(database, tmp_path):
    report_id = exported(database, tmp_path)
    with pytest.raises(NoProgramScope):
        submit_report(database, report_id, "never-imported", "ayse", "http://127.0.0.1:9/v1")


def test_a_report_goes_to_a_program_once(database, tmp_path, handle, mock_platform):
    url, received = mock_platform
    report_id = exported(database, tmp_path)
    submit_report(database, report_id, handle, "ayse", platform_url=f"{url}/v1")

    with pytest.raises(SubmissionRefused, match=f"submitted to {handle} before, as report 1"):
        submit_report(database, report_id, handle, "ayse", platform_url=f"{url}/v1")

    assert len(received.all()) == 1


@pytest.mark.parametrize(
    "platform_url",
    [
        "https://api.hackerone.com/v1",
        "http://api.hackerone.com/v1",
        "https://mock-platform:8090/v1",
        "http://mock-platform.evil.example/v1",
        "http://localhost@api.hackerone.com/v1",
        "http://api.bugcrowd.com/v1",
        "not a url",
    ],
)
def test_no_request_goes_to_a_real_platform(database, tmp_path, handle, platform_url):
    report_id = exported(database, tmp_path)
    transport = Recording()

    with pytest.raises(SubmissionRefused, match="only to the mock platform server|not a URL"):
        submit_report(database, report_id, handle, "ayse", platform_url, transport)

    assert transport.sent == [] and submissions_of(database, report_id) == []


@pytest.mark.parametrize(
    "platform_url",
    [
        "http://mock-platform:8090/v1",
        "http://127.0.0.1:8090/v1/",
        "http://localhost:8090/v1",
        "http://[::1]:8090/v1",
    ],
)
def test_the_mock_server_addresses_are_allowed(platform_url):
    assert check_platform_url(platform_url) == platform_url.rstrip("/")


def test_a_refusal_by_the_mock_server_records_nothing(database, tmp_path, handle):
    report_id = exported(database, tmp_path)
    errors = {"errors": [{"status": 422, "detail": "title can't be blank"}]}
    transport = Recording(lambda request: Response(422, json.dumps(errors).encode()))

    with pytest.raises(SubmissionRefused, match="HTTP 422: title can't be blank"):
        submit_report(database, report_id, handle, "ayse", "http://127.0.0.1:9/v1", transport)

    assert len(transport.sent) == 1 and submissions_of(database, report_id) == []


def test_the_request_uses_the_mock_credentials_not_the_hackerone_token(database, tmp_path, handle):
    report_id = exported(database, tmp_path)
    created = {"data": {"id": "5", "type": "report", "attributes": {}}}
    transport = Recording(lambda request: Response(201, json.dumps(created).encode()))

    code = main(
        ["submit", report_id, "--program", handle, "--by", "ayse"],
        env={
            "DATABASE_URL": database,
            "SIEVE_PLATFORM_URL": "http://127.0.0.1:9/v1",
            "HACKERONE_API_USERNAME": "sieve-researcher",
            "HACKERONE_API_TOKEN": "h1-secret-token-123",
        },
        transport=transport,
    )

    assert code == 0
    (request,) = transport.sent
    assert request.method == "POST" and request.url == "http://127.0.0.1:9/v1/hackers/reports"
    sent = json.dumps(dict(request.headers)) + request.body.decode()
    assert "h1-secret-token-123" not in sent and "sieve-researcher" not in sent


def test_the_submit_command_says_where_the_report_went(
    database, tmp_path, handle, mock_platform, capsys
):
    url, received = mock_platform
    report_id = exported(database, tmp_path)

    code = main(
        ["submit", report_id, "--program", handle, "--by", "ayse"],
        env={"DATABASE_URL": database, "SIEVE_PLATFORM_URL": f"{url}/v1"},
    )

    out, err = capsys.readouterr()
    assert code == 0 and err == ""
    assert out.strip() == (
        f"report {report_id} submitted to hackerone program {handle} on the mock platform "
        f"server {url}/v1, as report 1, on asset 1004"
    )
    assert len(received.all()) == 1


def test_the_submit_command_refuses_a_real_platform(database, tmp_path, handle, capsys):
    report_id = exported(database, tmp_path)
    transport = Recording()

    code = main(
        ["submit", report_id, "--program", handle, "--by", "ayse"],
        env={"DATABASE_URL": database, "SIEVE_PLATFORM_URL": "https://api.hackerone.com/v1"},
        transport=transport,
    )

    _, err = capsys.readouterr()
    assert code == 1 and "only to the mock platform server" in err and transport.sent == []


@pytest.fixture
def proxy():
    """A listener posing as an HTTP proxy, which records each request it gets and answers 502."""
    import http.server
    import threading

    received = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def _record(self):
            length = int(self.headers.get("Content-Length", "0") or 0)
            received.append((self.command, self.path, self.rfile.read(length)))
            self.send_response(502)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_POST = do_CONNECT = _record

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", received
    server.shutdown()
    server.server_close()


def test_a_submission_ignores_a_proxy_in_the_environment(
    database, tmp_path, handle, mock_platform, proxy, monkeypatch
):
    url, received = mock_platform
    proxy_url, proxied = proxy
    for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, proxy_url)
    for name in ("no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    report_id = exported(database, tmp_path)

    submit_report(database, report_id, handle, "ayse", platform_url=f"{url}/v1")

    assert proxied == [] and len(received.all()) == 1


def test_the_proxy_fixture_would_have_caught_it(proxy, monkeypatch):
    """The environment's proxy is used by urllib_transport, so the test above shows that
    direct_transport is what keeps the report away from it."""
    proxy_url, proxied = proxy
    monkeypatch.setenv("http_proxy", proxy_url)
    for name in ("no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    request = Request("POST", "http://mock-platform:8090/v1/hackers/reports", {}, b"{}")

    assert urllib_transport(request).status == 502
    assert [(method, path) for method, path, _ in proxied] == [
        ("POST", "http://mock-platform:8090/v1/hackers/reports")
    ]
    assert direct_transport is not urllib_transport
