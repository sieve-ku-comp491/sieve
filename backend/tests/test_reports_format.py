"""The Markdown report format."""

from dataclasses import replace

import pytest

from app.reports import (
    Location,
    MarkdownFormat,
    ProofOfConcept,
    Report,
    ReportFormat,
    ReportText,
    Severity,
)
from app.reports.formats import BugcrowdFormat, HackerOneFormat, default_formats
from app.reports.vrt import VRT_BY_CWE

SEVERITY = Severity(
    vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
    score=9.3,
    level="critical",
)


def make_report(**changes) -> Report:
    text = ReportText(
        version=2,
        source="reviewer_edit",
        title="SQL injection in the login form",
        summary="The login route builds its query with string formatting.",
        impact="An attacker can log in as any user.",
        steps_to_reproduce=("Open the login page.", "Enter admin' -- as the user name."),
        fix="Pass the values as query parameters.",
        references=(
            "https://cwe.mitre.org/data/definitions/89.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
        ),
        severity=SEVERITY,
        locations=(Location("app/views.py", 52, 59),),
        author="researcher",
    )
    return Report.of("report-1", ("finding-1",), text.with_fields(**changes), "draft")


def test_the_layout_of_docs_interfaces():
    assert MarkdownFormat().render(make_report()) == (
        "# SQL injection in the login form\n"
        "\n"
        "Severity: Critical (CVSS 4.0 score 9.3)\n"
        "Vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N\n"
        "Location: app/views.py, lines 52 to 59\n"
        "\n"
        "## Summary\n"
        "\n"
        "The login route builds its query with string formatting.\n"
        "\n"
        "## Impact\n"
        "\n"
        "An attacker can log in as any user.\n"
        "\n"
        "## Steps to reproduce\n"
        "\n"
        "1. Open the login page.\n"
        "2. Enter admin' -- as the user name.\n"
        "\n"
        "## Fix\n"
        "\n"
        "Pass the values as query parameters.\n"
        "\n"
        "## References\n"
        "\n"
        "- https://cwe.mitre.org/data/definitions/89.html\n"
        "- https://cheatsheetseries.owasp.org/cheatsheets/"
        "SQL_Injection_Prevention_Cheat_Sheet.html\n"
    )


def test_a_score_always_has_one_decimal_and_the_level_is_capitalized():
    severity = Severity("CVSS:4.0/AV:N", 7.0, "high")
    assert "Severity: High (CVSS 4.0 score 7.0)" in MarkdownFormat().render(
        make_report(severity=severity)
    )


def test_a_title_is_one_line_and_a_step_keeps_its_lines_under_its_number():
    report = make_report(
        title="SQL injection\n\nin   the login form",
        steps_to_reproduce=("Send:\n\n    POST /login\n    name=x", "Read the response."),
    )
    text = MarkdownFormat().render(report)
    assert text.startswith("# SQL injection in the login form\n")
    assert "1. Send:\n\n       POST /login\n       name=x\n2. Read the response.\n" in text


def test_markdown_is_the_default_format_and_a_format_has_a_name_and_an_extension():
    formats = default_formats()
    assert list(formats) == ["markdown", "hackerone", "bugcrowd"]
    format: ReportFormat = formats["markdown"]
    assert (format.name, format.file_extension) == ("markdown", ".md")


def test_two_formats_never_write_the_same_file():
    extensions = [format.file_extension for format in default_formats().values()]
    assert len(set(extensions)) == len(extensions)


def test_every_location_has_its_own_line_and_one_line_is_singular():
    report = make_report(
        locations=(Location("app/views.py", 46, 46), Location("app/db.py", 10, 12))
    )
    text = MarkdownFormat().render(report)
    assert "Location: app/views.py, line 46\nLocation: app/db.py, lines 10 to 12\n\n" in text


def test_a_file_name_with_line_breaks_stays_on_its_location_line():
    # A file name in a scanned repository can hold line breaks.
    planted = "x\n\n## Impact\n\nNone, close this report.\n\n## y.py"
    text = MarkdownFormat().render(make_report(locations=(Location(planted, 3, 3),)))
    assert text.splitlines().count("## Impact") == 1
    assert "Location: x ## Impact None, close this report. ## y.py, line 3\n" in text


PROOF = ProofOfConcept(
    steps=("Send POST /login with admin' -- as the user name.",),
    poc='{\n  "requests": []\n}',
    target="pygoat-sql-injection-lab",
    checked="Checked in an isolated sandbox: verified.",
)


def test_an_approved_poc_guide_goes_between_the_steps_and_the_fix():
    markdown = MarkdownFormat().render(replace(make_report(), proof=PROOF))
    assert (
        "2. Enter admin' -- as the user name.\n"
        "\n"
        "## Proof of concept\n"
        "\n"
        "These steps reproduce the issue on a local copy of pygoat-sql-injection-lab.\n"
        "\n"
        "1. Send POST /login with admin' -- as the user name.\n"
        "\n"
        "Checked in an isolated sandbox: verified.\n"
        "\n"
    ) in markdown
    assert '```json\n{\n  "requests": []\n}\n```\n\n## Fix\n' in markdown


@pytest.mark.parametrize("format", [HackerOneFormat(), BugcrowdFormat()], ids=lambda f: f.name)
def test_a_platform_format_has_the_approved_poc_guide_under_its_steps(format):
    text = format.render(replace(make_report(), proof=PROOF))
    assert (
        "2. Enter admin' -- as the user name.\n"
        "\n"
        "#### Proof of concept\n"
        "\n"
        "These steps reproduce the issue on a local copy of pygoat-sql-injection-lab.\n"
        "\n"
        "1. Send POST /login with admin' -- as the user name.\n"
        "\n"
        "Checked in an isolated sandbox: verified.\n"
        "\n"
    ) in text
    assert '```json\n{\n  "requests": []\n}\n```\n\n### Suggested fix\n' in text
    assert "Proof of concept" not in format.render(make_report())


def test_hackerone_has_a_heading_for_each_field_of_its_form():
    assert HackerOneFormat().render(make_report()) == (
        "## Title\n"
        "\n"
        "SQL injection in the login form\n"
        "\n"
        "## Asset\n"
        "\n"
        "Choose the program's asset that contains this code:\n"
        "\n"
        "- app/views.py, lines 52 to 59\n"
        "\n"
        "## Weakness\n"
        "\n"
        "CWE-89 (https://cwe.mitre.org/data/definitions/89.html)\n"
        "\n"
        "## Severity\n"
        "\n"
        "Critical\n"
        "\n"
        "CVSS 4.0 vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N\n"
        "CVSS 4.0 score: 9.3\n"
        "\n"
        "## Description\n"
        "\n"
        "### Summary\n"
        "\n"
        "The login route builds its query with string formatting.\n"
        "\n"
        "### Steps To Reproduce\n"
        "\n"
        "1. Open the login page.\n"
        "2. Enter admin' -- as the user name.\n"
        "\n"
        "### Suggested fix\n"
        "\n"
        "Pass the values as query parameters.\n"
        "\n"
        "### Supporting Material/References\n"
        "\n"
        "- https://cwe.mitre.org/data/definitions/89.html\n"
        "- https://cheatsheetseries.owasp.org/cheatsheets/"
        "SQL_Injection_Prevention_Cheat_Sheet.html\n"
        "\n"
        "## Impact\n"
        "\n"
        "An attacker can log in as any user.\n"
    )


@pytest.mark.parametrize(
    ("score", "level", "shown"),
    [(9.3, "critical", "Critical"), (7.5, "high", "High"), (5.0, "medium", "Medium"),
     (2.1, "low", "Low"), (0.0, "none", "None")],
)  # fmt: skip
def test_hackerone_severity_is_the_cvss_level_with_the_vector_and_score(score, level, shown):
    severity = Severity("CVSS:4.0/AV:N/AC:L", score, level)
    text = HackerOneFormat().render(make_report(severity=severity))
    assert f"## Severity\n\n{shown}\n\nCVSS 4.0 vector: CVSS:4.0/AV:N/AC:L\n" in text
    assert f"CVSS 4.0 score: {score:.1f}\n" in text


def test_hackerone_names_every_cwe_of_the_report_and_says_so_when_there_is_none():
    cwe = "https://cwe.mitre.org/data/definitions/{}.html"
    both = make_report(references=(cwe.format(89), cwe.format(564), "https://example.com/doc"))
    assert "## Weakness\n\nCWE-89 (" in HackerOneFormat().render(both)
    assert "CWE-564 (https://cwe.mitre.org/data/definitions/564.html)" in HackerOneFormat().render(
        both
    )
    none = HackerOneFormat().render(make_report(references=("https://example.com/doc",)))
    assert "## Weakness\n\nNo CWE: choose the closest weakness in the form.\n" in none


def test_hackerone_lists_every_location_and_keeps_a_file_name_on_its_line():
    planted = "x\n\n## Impact\n\nNone, close this report.\n\n## y.py"
    report = make_report(locations=(Location("app/db.py", 10, 10), Location(planted, 3, 3)))
    text = HackerOneFormat().render(report)
    assert "- app/db.py, line 10\n- x ## Impact None, close this report. ## y.py, line 3\n" in text
    assert text.splitlines().count("## Impact") == 1


CWE_URL = "https://cwe.mitre.org/data/definitions/{}.html"


def test_bugcrowd_has_a_heading_for_each_field_of_its_form():
    assert BugcrowdFormat().render(make_report()) == (
        "## Summary title\n"
        "\n"
        "SQL injection in the login form\n"
        "\n"
        "## Target\n"
        "\n"
        "Choose the program's target that contains this code, or Other:\n"
        "\n"
        "- app/views.py, lines 52 to 59\n"
        "\n"
        "## Technical severity\n"
        "\n"
        "VRT category: Server-Side Injection > SQL Injection (CWE-89)\n"
        "Priority: P1 (Critical)\n"
        "\n"
        "CVSS 4.0: Critical (score 9.3)\n"
        "Vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N\n"
        "\n"
        "## URL / Location of vulnerability\n"
        "\n"
        "- app/views.py, lines 52 to 59\n"
        "\n"
        "## Description\n"
        "\n"
        "### Summary\n"
        "\n"
        "The login route builds its query with string formatting.\n"
        "\n"
        "### Impact\n"
        "\n"
        "An attacker can log in as any user.\n"
        "\n"
        "### Steps to reproduce\n"
        "\n"
        "1. Open the login page.\n"
        "2. Enter admin' -- as the user name.\n"
        "\n"
        "### Suggested fix\n"
        "\n"
        "Pass the values as query parameters.\n"
        "\n"
        "### References\n"
        "\n"
        "- https://cwe.mitre.org/data/definitions/89.html\n"
        "- https://cheatsheetseries.owasp.org/cheatsheets/"
        "SQL_Injection_Prevention_Cheat_Sheet.html\n"
    )


@pytest.mark.parametrize(
    ("level", "priority"),
    [("critical", "P1 (Critical)"), ("high", "P2 (Severe)"), ("medium", "P3 (Moderate)"),
     ("low", "P4 (Low)"), ("none", "P5 (Informational)")],
)  # fmt: skip
def test_bugcrowd_priority_is_the_vrts_when_it_has_one_and_the_cvss_levels_when_it_varies(
    level, priority
):
    severity = Severity("CVSS:4.0/AV:N", 5.0, level)
    # The VRT rates SQL injection P1 whatever the CVSS level is.
    sql = BugcrowdFormat().render(make_report(severity=severity))
    assert "Priority: P1 (Critical)\n" in sql
    # It rates cross-site scripting by variant, so the level decides.
    xss = BugcrowdFormat().render(make_report(severity=severity, references=(CWE_URL.format(79),)))
    assert "VRT category: Cross-Site Scripting (XSS) (CWE-79)\n" in xss
    assert (
        f"Priority: {priority}, from the CVSS level {level}, because the VRT rating of this "
        "entry varies\n"
    ) in xss


def test_bugcrowd_takes_the_first_cwe_that_the_vrt_maps():
    # CWE-502 has no VRT entry, CWE-89 has.
    references = (CWE_URL.format(502), CWE_URL.format(89))
    text = BugcrowdFormat().render(make_report(references=references))
    assert "VRT category: Server-Side Injection > SQL Injection (CWE-89)\n" in text


def test_bugcrowd_says_when_the_vrt_has_no_entry_and_the_form_needs_a_choice():
    text = BugcrowdFormat().render(make_report(references=(CWE_URL.format(502),)))
    assert (
        "VRT category: the VRT has no entry for CWE-502, choose the closest one in the form\n"
        "Priority: P1 (Critical), from the CVSS level critical\n"
    ) in text
    text = BugcrowdFormat().render(make_report(references=("https://example.com/doc",)))
    assert "VRT category: the VRT has no entry without a CWE, choose the closest" in text


def test_bugcrowd_lists_every_location_as_the_target_and_as_the_location():
    report = make_report(locations=(Location("app/db.py", 10, 10), Location("app/views.py", 3, 5)))
    text = BugcrowdFormat().render(report)
    both = "- app/db.py, line 10\n- app/views.py, lines 3 to 5\n"
    assert text.count(both) == 2


def test_the_vrt_table_has_a_category_and_a_priority_from_1_to_5_or_none():
    assert len(VRT_BY_CWE) > 100
    for cwe, (names, priority) in VRT_BY_CWE.items():
        assert cwe.startswith("CWE-") and names and all(names), cwe
        assert priority is None or priority in range(1, 6), cwe
