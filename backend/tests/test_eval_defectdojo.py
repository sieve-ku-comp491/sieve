"""DefectDojo's duplicates as groups of Sieve findings (T6.4, #100). findings.json in
defectdojo_fixture is a page of DefectDojo 3.5.400's API with four findings of the Juice Shop
import: a Semgrep finding that nothing duplicates, and an ESLint finding in dat.gui.min.js with
two of its duplicates."""

import csv
import io
import json
from pathlib import Path

import pytest

from app.eval import defectdojo
from app.eval.__main__ import main
from app.eval.metrics import read_groups

FIXTURE = Path(__file__).parent / "defectdojo_fixture" / "findings.json"
SEMGREP = "5e0f73d8-046b-4b00-9d6b-b60301d6db50"
ESLINT = [
    "0639d499-b0af-49f0-b9d6-77453513d0db",
    "f7fbba6b-ddab-4131-b8dd-c72bfa81c311",
    "d973627d-40b7-4b4d-bd9d-31fc30b68677",
]


def page():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def result(rule, line, message="m", snippet="s"):
    region = {"startLine": line, "snippet": {"text": snippet}}
    where = {"artifactLocation": {"uri": "a.py"}, "region": region}
    return {
        "ruleId": rule,
        "message": {"text": message},
        "locations": [{"physicalLocation": where}],
    }


def test_a_duplicate_joins_the_group_of_the_finding_it_duplicates():
    found = defectdojo.groups(page()["results"])

    assert found == {SEMGREP: "", ESLINT[0]: "dd4626", ESLINT[1]: "dd4626", ESLINT[2]: "dd4626"}


def test_a_duplicate_of_a_duplicate_joins_the_first_group():
    findings = page()["results"]
    findings[3]["duplicate_finding"] = findings[2]["id"]
    findings[2]["duplicate"] = True

    assert set(defectdojo.groups(findings).values()) == {"", "dd4626"}


def test_a_finding_without_its_original_or_its_tag_is_refused():
    findings = page()["results"]
    with pytest.raises(defectdojo.DefectDojoError, match="original"):
        defectdojo.groups(findings[2:])
    findings[0]["tags"] = ["security"]
    with pytest.raises(defectdojo.DefectDojoError, match="tags"):
        defectdojo.groups(findings)


def test_a_tag_on_two_findings_is_refused():
    """As DefectDojo would have it for a result with two locations."""
    findings = page()["results"]
    findings[3]["tags"] = findings[2]["tags"]

    with pytest.raises(defectdojo.DefectDojoError, match=f"tag of an earlier one, {ESLINT[1]}"):
        defectdojo.groups(findings)


def test_each_result_is_tagged_with_its_finding():
    sarif = {"runs": [{"results": [result("r1", 3), result("r1", 3), result("r2", 9, "secret")]}]}
    # Sieve masks the secret of a Gitleaks finding, so the stored message differs.
    stored = [("f1", result("r1", 3)), ("f2", result("r1", 3)), ("f3", result("r2", 9, "s***"))]

    assert defectdojo.tag_sarif(sarif, stored) == 3

    tags = [r["properties"]["tags"] for r in sarif["runs"][0]["results"]]
    assert tags == [["sieve-f1"], ["sieve-f2"], ["sieve-f3"]]


def test_a_result_or_finding_left_over_is_refused():
    with pytest.raises(defectdojo.DefectDojoError, match="no finding"):
        defectdojo.tag_sarif({"runs": [{"results": [result("r1", 3)]}]}, [])
    with pytest.raises(defectdojo.DefectDojoError, match="1 findings"):
        defectdojo.tag_sarif({"runs": [{"results": []}]}, [("f1", result("r1", 3))])


def test_each_tagged_result_gets_its_findings_path_and_lines():
    found = result("B105", 18)
    found["locations"][0]["physicalLocation"]["artifactLocation"] = {
        "uri": "file:///src/app.py",
        "uriBaseId": "%SRCROOT%",
    }
    found["properties"] = {"tags": ["security", "sieve-f1"]}
    sarif = {"runs": [{"results": [found]}]}

    assert defectdojo.locate(sarif, {"f1": ("labs/app.py", 20, 21)}) == 1

    physical = found["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"] == {"uri": "labs/app.py"}
    assert (physical["region"]["startLine"], physical["region"]["endLine"]) == (20, 21)
    assert physical["region"]["snippet"] == {"text": "s"}


def test_locate_refuses_an_untagged_result_or_several_locations():
    untagged = {"runs": [{"results": [result("r1", 3)]}]}
    with pytest.raises(defectdojo.DefectDojoError, match="tags"):
        defectdojo.locate(untagged, {})
    twice = result("r1", 3)
    twice["locations"] *= 2
    twice["properties"] = {"tags": ["sieve-f1"]}
    with pytest.raises(defectdojo.DefectDojoError, match="2 locations"):
        defectdojo.locate({"runs": [{"results": [twice]}]}, {"f1": ("a.py", 3, 3)})


def test_groups_command_reads_the_product_through_the_api(tmp_path, monkeypatch, capsys):
    asked = []

    def urlopen(request, timeout):
        asked.append((request.full_url, request.get_header("Authorization")))
        if "/products/" in request.full_url:
            body = {"results": [{"id": 3, "name": "juice-shop"}]}
        else:
            body = page()
        return io.BytesIO(json.dumps(body).encode("utf-8"))

    monkeypatch.setattr(defectdojo.urllib.request, "urlopen", urlopen)
    monkeypatch.setenv("DD_API_TOKEN", "t0ken")
    out = tmp_path / "groups.csv"

    args = ["defectdojo", "groups", "--url", "http://dd", "--product", "juice-shop"]
    assert main([*args, "--out", str(out)]) == 0

    assert asked[1][0].startswith("http://dd/api/v2/findings/?test__engagement__product=3")
    assert {header for _, header in asked} == {"Token t0ken"}
    assert read_groups(out)[ESLINT[1]] == "dd4626"
    assert len(list(csv.DictReader(out.open()))) == 4
    assert "4 findings, 3 of them in groups" in capsys.readouterr().out


def test_commands_need_their_secret(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("DD_API_TOKEN", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)

    out = str(tmp_path / "x")
    assert main(["defectdojo", "groups", "--url", "u", "--product", "p", "--out", out]) == 2
    assert main(["defectdojo", "tag", "x.sarif", "--run-id", "r", "--out", out]) == 2
    assert capsys.readouterr().err.splitlines() == [
        "DD_API_TOKEN is not set",
        "DATABASE_URL is not set",
    ]
