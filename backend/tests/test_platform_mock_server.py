"""The mock platform server (requirement S4, docs/platform.md), over real HTTP on 127.0.0.1."""

import json
import urllib.error
import urllib.request

import pytest

from app.platform.hackerone import MOCK_CREDENTIALS, Credentials
from app.platform.mock_server import problems

REPORT = {
    "data": {
        "type": "report",
        "attributes": {
            "team_handle": "example-org",
            "title": "SQL injection in the login form",
            "vulnerability_information": "# SQL injection in the login form\n",
            "impact": "An attacker logs in as any user.",
            "severity_rating": "critical",
            "structured_scope_id": 1001,
        },
    }
}


def call(url, method="GET", body=None, credentials=MOCK_CREDENTIALS, content_type=None):
    headers = {"Accept": "application/json"}
    if credentials is not None:
        headers["Authorization"] = credentials.header()
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        headers["Content-Type"] = content_type or "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=10) as answer:
            return answer.status, json.loads(answer.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def test_a_report_is_kept_and_read_back(mock_platform):
    url, submissions = mock_platform

    status, answer = call(f"{url}/v1/hackers/reports", "POST", REPORT)

    assert status == 201
    report = answer["data"]
    assert report["id"] == "1" and report["type"] == "report"
    assert report["attributes"]["state"] == "new"
    assert report["attributes"]["title"] == "SQL injection in the login form"
    assert report["attributes"]["structured_scope_id"] == 1001
    assert call(f"{url}/v1/hackers/reports/1") == (200, {"data": report})
    assert call(f"{url}/submissions") == (200, {"data": [report]})
    assert submissions.all() == [report]


def test_reports_get_ids_in_order(mock_platform):
    url, _ = mock_platform
    ids = [call(f"{url}/v1/hackers/reports", "POST", REPORT)[1]["data"]["id"] for _ in range(3)]
    assert ids == ["1", "2", "3"]


@pytest.mark.parametrize(
    "credentials", [None, Credentials("sieve", "wrong"), Credentials("someone", "mock-platform")]
)
def test_the_report_endpoints_need_the_mock_credentials(mock_platform, credentials):
    url, submissions = mock_platform

    status, answer = call(f"{url}/v1/hackers/reports", "POST", REPORT, credentials=credentials)

    assert status == 401 and answer["errors"][0]["status"] == 401
    assert call(f"{url}/v1/hackers/reports/1", credentials=credentials)[0] == 401
    assert submissions.all() == []


def test_a_report_missing_a_required_attribute_is_refused(mock_platform):
    url, submissions = mock_platform
    body = json.loads(json.dumps(REPORT))
    del body["data"]["attributes"]["impact"]
    body["data"]["attributes"]["title"] = "  "

    status, answer = call(f"{url}/v1/hackers/reports", "POST", body)

    assert status == 422
    assert answer["errors"][0]["detail"] == "title can't be blank; impact can't be blank"
    assert submissions.all() == []


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"severity_rating": "urgent"}, "severity_rating must be one of"),
        ({"structured_scope_id": "1001"}, "structured_scope_id must be an integer"),
        ({"weakness_id": True}, "weakness_id must be an integer"),
        ({"reporter": "x"}, "reporter is not a report attribute"),
    ],
)
def test_attributes_are_checked_as_the_hacker_api_does(change, problem):
    body = json.loads(json.dumps(REPORT))
    body["data"]["attributes"].update(change)
    assert any(found.startswith(problem) for found in problems(body))


@pytest.mark.parametrize("body", [{}, {"data": []}, {"data": {"type": "issue"}}, []])
def test_a_body_that_is_not_a_report_is_refused(body):
    assert problems(body)


def test_a_body_that_is_not_json_is_refused(mock_platform):
    url, _ = mock_platform
    assert call(f"{url}/v1/hackers/reports", "POST", b"title=x")[0] == 400
    assert call(f"{url}/v1/hackers/reports", "POST", b"{}", content_type="text/plain")[0] == 415


def test_unknown_paths_and_reports_answer_404(mock_platform):
    url, _ = mock_platform
    assert call(f"{url}/v1/hackers/programs/example-org")[0] == 404
    assert call(f"{url}/v1/hackers/reports/7")[0] == 404
    assert call(f"{url}/health") == (200, {"status": "ok"})
