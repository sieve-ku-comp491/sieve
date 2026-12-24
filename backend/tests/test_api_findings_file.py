"""GET /scans/{scan_id}/findings.md, the findings that match the filters as one Markdown file, on
the fixtures and helpers of test_api_findings.py."""

import uuid
from datetime import UTC, datetime

import psycopg
import pytest
from test_api_findings import (
    AUTH,
    DJANGO_RULE,
    FIXTURE,
    FLASK_RULE,
    LAB,
    PYGOAT,
    SQL_RULE,
    finding_id,
    findings,
    insert_triage_run,
    insert_verdict,
    load,
    load_gitleaks,
    make_client,
)

from app.api import scans
from app.reports.findings import file_name, render_finding, render_head
from app.store.queries import FindingFilter, FindingsReader

HEADING = "## Overview"


def download(client, scan_id, **params):
    response = client.get(f"/scans/{scan_id}/findings.md", params=params)
    assert response.status_code == 200, response.text
    return response


def sections(text):
    """The text of each finding, without the head of the file."""
    return [f"## {part}" for part in text.split("\n## ")[1:] if part[0].isdigit()]


@pytest.fixture
def scan(database, tmp_path):
    """A scan of its own with a true positive on line 57. The two findings on line 50 are a group,
    also a true positive, whose Flask member Furkan edited to a false positive."""
    scan_id = load(database, tmp_path, repo=f"https://example.test/{uuid.uuid4().hex}")
    client = make_client(database, tmp_path)
    ids = {
        rule: finding_id(client, scan_id, rule, line)
        for rule, line in [(SQL_RULE, 57), (DJANGO_RULE, 50), (FLASK_RULE, 50)]
    }
    with psycopg.connect(database) as conn:
        run_id = insert_triage_run(conn, scan_id)
        insert_verdict(conn, run_id, finding=ids[SQL_RULE])
        group_id = conn.execute(
            "INSERT INTO duplicate_groups (scan_id, representative_finding_id, method, rule,"
            " reason) VALUES (%s, %s, 'rule', 'nearby_lines_related_cwe', 'same line, CWE-89')"
            " RETURNING id",
            (scan_id, ids[DJANGO_RULE]),
        ).fetchone()[0]
        conn.execute(
            "UPDATE findings SET group_id = %s WHERE id IN (%s, %s)",
            (group_id, ids[DJANGO_RULE], ids[FLASK_RULE]),
        )
        verdict_id = insert_verdict(conn, run_id, group=group_id)
        edit_id = conn.execute(
            "INSERT INTO finding_edits (finding_id, verdict_id, editor, verdict, reasoning, note)"
            " VALUES (%s, %s, 'Furkan', 'false_positive', 'The value is a constant.', 'see line 3')"
            " RETURNING id",
            (ids[FLASK_RULE], verdict_id),
        ).fetchone()[0]
        conn.execute(
            "INSERT INTO reviews (finding_id, decision, reviewer, comment, verdict_id,"
            " finding_edit_id) VALUES (%s, 'reject', 'Ali', 'agreed', %s, %s)",
            (ids[FLASK_RULE], verdict_id, edit_id),
        )
    return client, scan_id, ids


def test_only_the_findings_that_match_the_filters_are_in_the_file(scan):
    """The reviewer's edit counts, as in the review queue: the Flask finding isn't a true positive
    any more."""
    client, scan_id, ids = scan
    response = download(client, scan_id, verdict="true_positive")
    assert response.headers["content-type"] == "text/markdown; charset=utf-8"
    disposition = response.headers["content-disposition"]
    assert disposition.startswith("attachment; filename=")
    assert disposition.endswith('-2aa4cc1-true-positive-findings.md"')

    text = response.text
    assert "- Filters: verdict true positive\n- Findings: 2 of 9\n" in text
    order = [item["id"] for item in findings(client, scan_id, verdict="true_positive")["items"]]
    assert set(order) == {ids[SQL_RULE], ids[DJANGO_RULE]}
    parts = sections(text)
    assert [part.split("Finding ID: ")[1].split("\n")[0] for part in parts] == order
    assert ids[FLASK_RULE] not in text

    (rejected,) = sections(download(client, scan_id, status="rejected").text)
    assert ids[FLASK_RULE] in rejected


def test_a_finding_comes_with_everything_that_is_known_about_it(scan):
    client, scan_id, ids = scan
    text = download(client, scan_id).text
    assert "- Filters: none\n- Findings: 9 of 9\n" in text
    parts = sections(text)
    assert len(parts) == 9
    (part,) = [part for part in parts if ids[FLASK_RULE] in part]
    source = (FIXTURE / "pygoat" / LAB).read_text(encoding="utf-8").splitlines()
    (django,) = [
        number for number, other in enumerate(parts, 1) if f"ID: {ids[DJANGO_RULE]}" in other
    ]
    detail = client.get(f"/findings/{ids[FLASK_RULE]}").json()
    for expected in (
        "- Severity: Critical 9.3\n",
        "- CVSS 4.0 vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N\n",
        "- Verdict: false positive, changed by Furkan from the model's true positive\n",
        "- State: rejected\n",
        f"- Location: `{LAB}`, lines 50 to 52\n",
        f"- Weakness: {', '.join(detail['cwe'])}\n",
        f"- Rule: `{FLASK_RULE}` of semgrep {detail['tool_version']}\n",
        f"- Fingerprint: {detail['fingerprint']}\n",
        f"  49 | {source[48]}".rstrip() + "\n",
        f"> 50 | {source[49]}\n",
        f"> 52 | {source[51]}\n",
        f"  53 | {source[52]}".rstrip() + "\n",
        "By Furkan:\n\n> The value is a constant.\n\nBy the model:\n\n> f-string query\n",
        "The model cites lines 50 to 57.\n",
        "- AV:N why\n",
        f"- `{DJANGO_RULE}` of semgrep, `{LAB}`, lines 50 to 52, triaged, number {django} here\n",
        "Why they are grouped:\n\n> same line, CWE-89\n",
        ": found by semgrep\n",
        ": triaged by m-1, 0 calls, $0.000\n",
        ": edited by Furkan (see line 3)\n",
        ": rejected by Ali (agreed)\n",
    ):
        assert expected in part, expected


def test_a_finding_without_a_verdict_says_so(scan):
    client, scan_id, _ = scan
    parts = sections(download(client, scan_id, status="grouped").text)
    assert len(parts) == 6
    for part in parts:
        assert "- Severity: not triaged\n" in part and "- Verdict: not triaged\n" in part
        assert "### Reasoning" not in part and "### Score" not in part


def test_every_batch_is_in_the_file(scan, monkeypatch):
    client, scan_id, _ = scan
    whole = sections(download(client, scan_id).text)
    monkeypatch.setattr(scans, "FILE_BATCH", 2)
    assert sections(download(client, scan_id).text) == whole
    assert [part.split(".")[0] for part in whole] == [f"## {number}" for number in range(1, 10)]


def test_a_finding_triaged_while_the_file_is_written(scan, database, monkeypatch):
    """The table was written when the finding had no verdict, and its section has the new one."""
    client, scan_id, _ = scan
    target = findings(client, scan_id, status="grouped")["items"][-1]["id"]
    every_finding = FindingsReader.every_finding

    def then_triage(reader, *args):
        rows = every_finding(reader, *args)
        with psycopg.connect(database) as conn:
            insert_verdict(conn, insert_triage_run(conn, scan_id), finding=target)
        return rows

    monkeypatch.setattr(FindingsReader, "every_finding", then_triage)
    parts = sections(download(client, scan_id).text)
    assert len(parts) == 9 and target in parts[-1]
    assert "- Verdict: true positive\n- State: triaged\n" in parts[-1]


def test_an_edited_vector_gives_the_severity(scan, database):
    client, scan_id, ids = scan
    low = "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
    detail = client.get(f"/findings/{ids[SQL_RULE]}").json()
    with psycopg.connect(database) as conn:
        conn.execute(
            "INSERT INTO finding_edits (finding_id, verdict_id, editor, cvss_v4_vector,"
            " cvss_v4_score, cvss_v4_level) VALUES (%s, %s, 'Riad', %s, 1.0, 'low')",
            (ids[SQL_RULE], detail["verdict"]["id"], low),
        )
    (part,) = sections(download(client, scan_id, severity="low").text)
    assert "- Severity: Low 1.0, changed by Riad from the model's Critical 9.3\n" in part
    assert f"- CVSS 4.0 vector: {low}\n- Verdict: true positive\n- State: edited\n" in part
    assert f"The model's vector was {detail['verdict']['cvss_v4_vector']} (9.3)" in part


def test_no_finding_matches(scan):
    client, scan_id, _ = scan
    text = download(client, scan_id, verdict="unsure").text
    assert "- Findings: 0 of 9\n" in text and HEADING not in text and not sections(text)


def test_an_unknown_scan_and_a_filter_that_isnt_allowed_are_refused(scan):
    client, scan_id, _ = scan
    assert client.get(f"/scans/{uuid.uuid4()}/findings.md").status_code == 404
    answer = client.get(f"/scans/{scan_id}/findings.md", params={"verdict": "maybe"})
    assert answer.status_code == 422


@pytest.mark.parametrize("checkout", [True, False])
def test_a_secret_that_gitleaks_found_is_not_in_the_file(database, tmp_path, checkout):
    """Another analyzer's finding on the line of a secret, whose message and snippet quote it.
    Without the checkout there is no code window, and the snippet would take its place."""
    scan_id = load_gitleaks(database, tmp_path)
    client = make_client(database, tmp_path if checkout else tmp_path / "gone")
    source = (FIXTURE / "pygoat" / AUTH).read_text(encoding="utf-8").splitlines()
    secret = source[52].split('"')[3]
    assert len(secret) > 20
    other = finding_id(client, scan_id, "generic-api-key", 59)
    with psycopg.connect(database) as conn:
        conn.execute(
            "UPDATE findings SET tool = 'bandit', rule_id = 'B105', rule_description = NULL,"
            " start_line = 53, end_line = 53, message = %s, snippet = %s WHERE id = %s",
            (f"Possible hardcoded password: '{secret}'", source[52], other),
        )
        conn.execute(
            "INSERT INTO locations (finding_id, kind, position, file, start_line, end_line,"
            " message) VALUES (%s, 'related', 1, %s, 53, 53, %s)",
            (other, AUTH, source[52].strip()),
        )
    text = download(client, scan_id).text
    assert secret not in text
    (part,) = [part for part in sections(text) if f"ID: {other}" in part]
    assert part.split(". ", 1)[1].startswith("`B105`\n")
    assert "> Not shown, because it can quote a masked line." in part
    assert f"### Related places\n\n- `{AUTH}`, line 53\n" in part
    assert ("> 53 | REDACTED\n" in part) == checkout


def test_findings_that_an_earlier_review_decided_are_counted(database, tmp_path):
    repo = f"https://example.test/{uuid.uuid4().hex}"
    first = load(database, tmp_path / "first", repo=repo)
    client = make_client(database, tmp_path / "second")
    with psycopg.connect(database) as conn:
        conn.execute(
            "INSERT INTO reviews (finding_id, decision, reviewer, comment)"
            " VALUES (%s, 'reject', 'Ali', 'the query is a constant')",
            (finding_id(client, first, SQL_RULE, 57),),
        )
    second = load(database, tmp_path / "second", repo=repo)
    text = download(client, second).text
    assert "- Findings: 8 of 8\n" in text
    assert "1 more is left out, because the decision of an earlier review applies." in text
    text = download(client, second, include_hidden=True).text
    assert "- Findings: 9 of 9\n" in text and "left out" not in text
    said = "rejected by Ali in an earlier scan, which applies here too (the query is a constant)"
    assert said in text


SCAN = {
    "repo_url": PYGOAT,
    "commit_sha": "2aa4cc14f251e4a780e94e200aed6b36a5b15c21",
    "requested_ref": None,
    "created_at": datetime(2026, 12, 22, 9, 5, tzinfo=UTC),
    "finding_count": 9,
    "hidden_count": 0,
    "runs": [{"plugin": "semgrep", "tool_version": "1.183.0"}],
    "triage_run": {"model": "cheap", "second_model": "strong"},
}
ROW = {
    "severity": None,
    "score": None,
    "verdict": None,
    "tool_severity": "error",
    "state": "new",
    "rule_id": "a|b",
    "file": "app/__init__.py",
    "start_line": 3,
    "end_line": 4,
}
FINDING = {
    "id": uuid.UUID(int=1),
    "tool": "semgrep",
    "tool_version": "1.183.0",
    "tool_severity": "error",
    "tool_confidence": None,
    "rule_id": "a|b",
    "rule_description": None,
    "rule_help_uri": None,
    "cwe": [],
    "message": "One",
    "file": "app/__init__.py",
    "start_line": 3,
    "end_line": 4,
    "snippet": None,
    "state": "new",
    "poc_status": None,
    "fingerprint": "v1:0",
    "hidden": False,
    "verdict": None,
    "latest_edit": None,
    "edits": [],
    "reviews": [],
    "carried_review": None,
    "group": None,
    "data_flow": [],
    "related_locations": [],
    "created_at": SCAN["created_at"],
}


class Lines:
    """Code whose window is these lines, from line 3 on, with nothing masked."""

    def __init__(self, *lines):
        self.lines = list(lines)

    def window(self, finding):
        return {"start_line": 3, "end_line": 2 + len(self.lines), "lines": self.lines}

    def hides(self, file, start, end):
        return False


def render(code=None, **changes):
    return render_finding(1, FINDING | changes, code or Lines("x = 1"), {})


def test_the_head_names_the_scan_and_the_filters():
    filters = FindingFilter(verdicts=["true_positive"], severities=["critical", "high"], search="a")
    text = render_head(SCAN, filters, [ROW], datetime(2026, 12, 24, 13, 0, tzinfo=UTC))
    assert text.startswith("# Findings in adeyosemanputra/pygoat\n")
    for line in (
        "- Scanned: 22 Dec 2026, 09:05 UTC",
        "- Analyzers: semgrep 1.183.0",
        "- Triaged by: cheap, then strong",
        "- Filters: verdict true positive, severity critical or high, file or rule `a`",
        "- Findings: 1 of 9",
        "- Written: 24 Dec 2026, 13:00 UTC",
        "| 1 | tool: error | not triaged | new | `a\\|b` | `app/__init__.py:3-4` |",
    ):
        assert f"{line}\n" in f"{text}\n", line
    assert (
        file_name(SCAN, filters) == "pygoat-2aa4cc1-true-positive-critical-high-search-findings.md"
    )


def test_the_file_name_holds_only_plain_characters():
    scan = SCAN | {"repo_url": 'https://example.test/a"\r\nb/', "commit_sha": None}
    name = file_name(scan, FindingFilter(tools=["x" * 300, "../é"]))
    assert name.startswith("a-b-xxx") and name.endswith("x-findings.md") and len(name) <= 132


def test_a_text_from_outside_cant_start_a_section_or_lose_a_part():
    text = render(message="Use `<b>` or <script>\n## 2. Not a finding\nsee ![x](http://a.test/x)")
    assert (
        "> Use `<b>` or \\<script>\n> ## 2. Not a finding\n> see \\!\\[x](http://a.test/x)" in text
    )
    assert text.startswith("## 1. Use `<b>` or \\<script>\n")


def test_code_with_a_fence_in_it_stays_inside_its_own():
    text = render(Lines("```", "## no heading"))
    assert "````text\n> 3 | ```\n> 4 | ## no heading\n````\n" in text


def test_a_minified_line_is_cut():
    text = render(Lines("a" * 2000))
    assert f"> 3 | {'a' * 500}… [cut]\n" in text and "a" * 501 not in text


def test_only_a_web_address_is_a_link():
    assert "About the rule: https://a.test/r\n" in render(rule_help_uri="https://a.test/r")
    assert "About the rule" not in render(rule_help_uri="javascript:alert(1)")
