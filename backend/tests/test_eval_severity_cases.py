"""The cases of the severity baseline: the analyzers' own severity at a CVE's location."""

import csv
import json
from pathlib import Path

import pytest

from app.eval import metrics, severity_cases
from app.eval.__main__ import main
from app.eval.findings import SarifError
from app.eval.severity_cases import (
    Case,
    Item,
    case,
    cases,
    read_items,
    read_scans,
    trim_scans,
)

FILE = "src/main/java/org/x/Files.java"
RESULT_COLUMNS = ["case_id", "cwe", "published_score", "file", "methods"]


def write_results(path, *rows):
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(RESULT_COLUMNS)
        writer.writerows(rows)


def write_sarif(path, *results):
    """A SARIF file with results given as (rule, CWE, level, file, first line, last line)."""
    rules = {
        rule: {"id": rule, "properties": {"tags": [f"external/cwe/{cwe.lower()}"]}}
        for rule, cwe, *_ in results
    }
    listed = [
        {
            "ruleId": rule,
            "level": level,
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f"/src/{file}"},
                        "region": {"startLine": first, "endLine": last},
                    }
                }
            ],
        }
        for rule, _cwe, level, file, first, last in results
    ]
    run = {
        "tool": {"driver": {"name": "semgrep", "rules": list(rules.values())}},
        "results": listed,
    }
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"runs": [run]}), encoding="utf-8")


def test_items_are_the_file_and_method_lines_of_each_scored_cve(tmp_path):
    results = tmp_path / "results.csv"
    write_results(
        results,
        ["CVE-1", "CWE-22", "7.5", FILE, "read@4-6;check@12-15"],
        ["CVE-2", "CWE-79", "6.1", "", ""],
        ["CVE-3", "CWE-78", "9.8", "a/Run.java", "@30-30"],
    )
    assert read_items(results) == [
        Item("CVE-1", "CWE-22", "7.5", FILE, ((4, 6), (12, 15))),
        Item("CVE-3", "CWE-78", "9.8", "a/Run.java", ((30, 30),)),
    ]


def test_the_case_takes_the_most_severe_finding_at_the_location_with_a_related_cwe(tmp_path):
    item = Item("CVE-1", "CWE-22", "7.5", FILE, ((4, 6), (12, 15)))
    write_sarif(
        tmp_path / "CVE-1/semgrep/results.sarif",
        ("path-join", "CWE-23", "warning", FILE, 5, 5),  # a related CWE, inside read
        ("file-open", "CWE-22", "error", FILE, 15, 18),  # overlaps the last line of check
        ("sql", "CWE-89", "error", FILE, 5, 5),  # another weakness at the location
        ("path-other", "CWE-22", "error", FILE, 8, 9),  # between the two methods
        ("path-elsewhere", "CWE-22", "error", "src/main/java/org/x/Other.java", 5, 5),
    )
    made = case(item, read_scans(tmp_path)["CVE-1"])
    # The finding of another weakness is counted apart, with its CWE and severity.
    assert made == Case("CVE-1", "CWE-22", "7.5", "error", "semgrep", 2, 1, ("CWE-89",), "error", 4)


def test_a_scanned_cve_without_a_finding_there_has_an_empty_severity(tmp_path):
    items = [
        Item("CVE-1", "CWE-22", "7.5", FILE, ((4, 6),)),
        Item("CVE-2", "CWE-79", "6.1", FILE, ((4, 6),)),
        Item("CVE-3", "CWE-78", "9.8", FILE, ((4, 6),)),
    ]
    write_sarif(tmp_path / "CVE-1/semgrep/results.sarif", ("sql", "CWE-89", "error", FILE, 5, 5))
    write_sarif(tmp_path / "CVE-2/semgrep/results.sarif")
    made, not_scanned = cases(items, read_scans(tmp_path))
    assert [
        (row.case_id, row.tool_severity, row.at_location, row.others, row.other_cwes)
        for row in made
    ] == [
        ("CVE-1", "", 0, 1, ("CWE-89",)),
        ("CVE-2", "", 0, 0, ()),
    ]
    assert not_scanned == ["CVE-3"]


def test_a_scan_that_cannot_be_read_is_not_taken_for_one_without_findings(tmp_path, capsys):
    broken = tmp_path / "scans/CVE-1/semgrep/results.sarif"
    broken.parent.mkdir(parents=True)
    broken.write_text("{broken", encoding="utf-8")
    with pytest.raises(SarifError):
        read_scans(tmp_path / "scans")
    results, out = tmp_path / "results.csv", tmp_path / "cases.csv"
    write_results(results, ["CVE-1", "CWE-22", "7.5", FILE, "read@4-6"])
    args = ["baseline-cases", "--results", str(results), "--scans", str(tmp_path / "scans")]
    assert main([*args, "--out", str(out)]) == 1
    assert "results.sarif" in capsys.readouterr().err
    assert not out.exists()


def test_a_cut_down_scan_gives_the_same_case(tmp_path):
    item = Item("CVE-1", "CWE-22", "7.5", FILE, ((4, 6), (12, 15)))
    write_sarif(
        tmp_path / "scans/CVE-1/semgrep/results.sarif",
        ("path-join", "CWE-23", "warning", FILE, 5, 5),
        ("sql", "CWE-89", "error", FILE, 5, 5),
        ("path-other", "CWE-22", "error", FILE, 8, 9),
        ("path-elsewhere", "CWE-22", "error", "src/main/java/org/x/Other.java", 5, 5),
        ("xss-elsewhere", "CWE-79", "error", "src/main/java/org/x/Page.java", 9, 9),
    )
    # A CVE without an item is not a case, so its scan isn't kept.
    write_sarif(
        tmp_path / "scans/CVE-9/semgrep/results.sarif", ("sql", "CWE-89", "error", FILE, 1, 1)
    )
    assert trim_scans([item], tmp_path / "scans", tmp_path / "kept") == 1

    kept = json.loads((tmp_path / "kept/CVE-1/semgrep/results.sarif").read_text(encoding="utf-8"))
    (run,) = kept["runs"]
    assert [result["ruleId"] for result in run["results"]] == ["path-join", "sql", "path-other"]
    assert [rule["id"] for rule in run["tool"]["driver"]["rules"]] == [
        "path-join",
        "sql",
        "path-other",
    ]
    assert not (tmp_path / "kept/CVE-9").exists()
    whole = case(item, read_scans(tmp_path / "scans")["CVE-1"])
    assert case(item, read_scans(tmp_path / "kept")["CVE-1"]) == whole
    assert (whole.tool_severity, whole.at_location, whole.other_cwes, whole.in_file) == (
        "warning",
        1,
        ("CWE-89",),
        3,
    )


def test_a_cut_down_scan_keeps_the_rule_of_a_result_that_names_it_by_index(tmp_path):
    item = Item("CVE-1", "CWE-22", "7.5", FILE, ((4, 6),))

    def rule(name, cwe):
        return {"id": name, "properties": {"tags": [f"external/cwe/{cwe}"]}}

    def result(file, **named):
        region = {"startLine": 5, "endLine": 5}
        place = {"artifactLocation": {"uri": f"/src/{file}"}, "region": region}
        return {"level": "error", "locations": [{"physicalLocation": place}], **named}

    rules = [rule("sql", "cwe-89"), rule("xss", "cwe-79"), rule("path", "cwe-22")]
    results = [
        result("src/main/java/org/x/Page.java", ruleId="xss", ruleIndex=1),
        result(FILE, ruleIndex=2),  # no ruleId: the index alone names the rule
        result(FILE, ruleId="sql/concat"),  # a hierarchical ID of the rule sql
    ]
    run = {"tool": {"driver": {"name": "tool", "rules": rules}}, "results": results}
    scan = tmp_path / "scans/CVE-1/tool/results.sarif"
    scan.parent.mkdir(parents=True)
    scan.write_text(json.dumps({"runs": [run]}), encoding="utf-8")
    whole = case(item, read_scans(tmp_path / "scans")["CVE-1"])
    assert (whole.tool_severity, whole.at_location, whole.other_cwes) == ("error", 1, ("CWE-89",))

    assert trim_scans([item], tmp_path / "scans", tmp_path / "kept") == 1
    kept = json.loads((tmp_path / "kept/CVE-1/tool/results.sarif").read_text(encoding="utf-8"))
    assert [r["id"] for r in kept["runs"][0]["tool"]["driver"]["rules"]] == ["sql", "path"]
    assert [r.get("ruleIndex") for r in kept["runs"][0]["results"]] == [1, None]
    assert case(item, read_scans(tmp_path / "kept")["CVE-1"]) == whole


@pytest.mark.parametrize("name", ["cwe-bench-java", "advisory-cves", "recent-cves"])
def test_the_committed_scans_give_the_committed_cases(name, tmp_path):
    data = Path(severity_cases.__file__).with_name("data") / "severity"
    out = tmp_path / "cases.csv"
    args = ["baseline-cases", "--results", str(data / name / "gpt-6-luna.csv")]
    args += ["--scans", str(data / "baseline" / "scans" / name), "--out", str(out)]
    assert main(args) == 0
    committed = (data / "baseline" / f"{name}.csv").read_text(encoding="utf-8")
    assert out.read_text(encoding="utf-8").splitlines() == committed.splitlines()


def test_the_command_writes_cases_that_the_baseline_metric_reads(tmp_path, capsys):
    first, second = tmp_path / "one.csv", tmp_path / "two.csv"
    write_results(first, ["CVE-1", "CWE-22", "7.5", FILE, "read@4-6"])
    # The item of a CVE comes from the first results file that has it.
    write_results(
        second,
        ["CVE-1", "CWE-22", "7.5", "another/File.java", "x@1-2"],
        ["CVE-2", "CWE-79", "6.1", FILE, "show@20-30"],
        ["CVE-3", "CWE-78", "9.8", FILE, "run@40-50"],
    )
    scans = tmp_path / "scans"
    write_sarif(scans / "CVE-1/semgrep/results.sarif", ("path", "CWE-22", "error", FILE, 5, 5))
    write_sarif(scans / "CVE-2/semgrep/results.sarif", ("xss", "CWE-79", "note", FILE, 9, 9))
    out = tmp_path / "cases.csv"
    args = ["baseline-cases", "--results", str(first), "--results", str(second)]
    args += ["--keep", str(tmp_path / "kept")]
    assert main([*args, "--scans", str(scans), "--out", str(out)]) == 0
    assert capsys.readouterr().out == (
        f"2 cases in {out}, 1 with a finding at the location, 1 CVEs not scanned\n"
    )
    result = metrics.severity_baseline(metrics.read_severity_baseline(out))
    # CVE-1 is published as high and the tool says error, which maps to high.
    assert (result["cases"], result["no_finding"], result["level_agreement"]) == (2, 1, 1.0)
    # The cut-down scans are written for the two cases, and give the same cases again.
    again = tmp_path / "again.csv"
    assert main([*args[:5], "--scans", str(tmp_path / "kept"), "--out", str(again)]) == 0
    assert again.read_text(encoding="utf-8") == out.read_text(encoding="utf-8")
