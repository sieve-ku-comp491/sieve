"""The labeled Juice Shop sample: drawing it, and the committed labels."""

import json
import random
from collections import Counter

import pytest

from app.eval import labeled_sample, metrics, sources
from app.eval.__main__ import main


def finding(tool, number):
    return {
        "finding_id": f"id-{tool}-{number}",
        "fingerprint": f"v1:{tool}{number:02d}",
        "tool": tool,
        "rule_id": "r",
        "cwe": ["CWE-79"],
        "file": "a.ts",
        "start_line": number,
        "end_line": number,
    }


FINDINGS = (
    [finding("eslint", n) for n in range(5)]
    + [finding("gitleaks", 0)]
    + [finding("semgrep", n) for n in range(3)]
    + [finding("bandit", 0)]
)
MANIFEST = {
    "scan_id": "s1",
    "commit": "c" * 40,
    "runs": [
        {"plugin": tool, "tool_version": f"{tool} 1", "rules_version": f"{tool} rules"}
        for tool in ("bandit", "eslint", "gitleaks", "semgrep")
    ],
}
TOOLS = ["semgrep", "eslint", "gitleaks"]


def test_the_draw_takes_each_tool_in_turn():
    # Rounds visit eslint, gitleaks, semgrep. Gitleaks has one finding, so after the first
    # round only eslint and semgrep give findings: 3 + 1 + 2 = 6. Bandit isn't asked for.
    chosen = labeled_sample.draw(FINDINGS, TOOLS, 6, random.Random(7))
    assert [f["tool"] for f in chosen[:3]] == ["eslint", "gitleaks", "semgrep"]
    assert Counter(f["tool"] for f in chosen) == {"eslint": 3, "gitleaks": 1, "semgrep": 2}
    assert len({f["fingerprint"] for f in chosen}) == 6


def test_the_draw_depends_on_the_seed_and_the_fingerprints_only():
    first = labeled_sample.draw(FINDINGS, TOOLS, 6, random.Random(7))
    # Another scan of the same commit: the same fingerprints with new IDs, in another order.
    rescan = [{**f, "finding_id": f"new-{f['finding_id']}"} for f in reversed(FINDINGS)]
    again = labeled_sample.draw(rescan, list(reversed(TOOLS)), 6, random.Random(7))
    assert [f["fingerprint"] for f in again] == [f["fingerprint"] for f in first]


def test_a_sample_larger_than_the_tools_takes_all_of_them():
    chosen = labeled_sample.draw(FINDINGS, TOOLS, 50, random.Random(1))
    assert len(chosen) == 9


def test_draw_command_writes_rows_with_versions(tmp_path, capsys):
    findings, manifest, out = tmp_path / "f.json", tmp_path / "m.json", tmp_path / "s.csv"
    findings.write_text(json.dumps(FINDINGS))
    manifest.write_text(json.dumps(MANIFEST))
    args = ["draw", "--findings", str(findings), "--manifest", str(manifest), "--size", "4"]
    args += ["--seed", "7", "--out", str(out)]
    for tool in TOOLS:
        args += ["--tool", tool]
    assert main(args) == 0
    assert "eslint: 2 of 5 findings" in capsys.readouterr().out
    rows = labeled_sample.read_rows(out)
    assert len(rows) == 4
    eslint = next(row for row in rows if row.tool == "eslint")
    assert eslint.tool_version == "eslint 1" and eslint.rules_version == "eslint rules"
    assert eslint.tool_findings == 5 and eslint.commit == "c" * 40
    assert eslint.label == "" and eslint.cwe == "CWE-79"


def test_the_committed_labels_are_complete():
    rows = labeled_sample.read_rows(labeled_sample.LABELS_FILE)
    (juice_shop,) = [s for s in sources.load_sources() if s.name == "juice-shop"]
    assert len(rows) == 100
    assert len({row.fingerprint for row in rows}) == 100
    assert all(row.label in metrics.LABELS and row.reason.strip() for row in rows)
    assert {row.commit for row in rows} == {juice_shop.commit}
    assert Counter(row.tool for row in rows) == {"eslint": 34, "gitleaks": 33, "semgrep": 33}
    sizes = {(row.tool, row.tool_findings) for row in rows}
    assert sizes == {("eslint", 1540), ("gitleaks", 69), ("semgrep", 72)}
    assert all(row.tool_version and row.rules_version for row in rows)
    # The table in docs/evaluation.md, "What counts as a true positive".
    assert Counter((row.tool, row.label) for row in rows) == {
        ("eslint", "false_positive"): 34,
        ("gitleaks", "true_positive"): 19,
        ("gitleaks", "false_positive"): 14,
        ("semgrep", "true_positive"): 9,
        ("semgrep", "false_positive"): 24,
    }
    # The metric reads the same file.
    assert len(metrics.read_labels(labeled_sample.LABELS_FILE)) == 100


@pytest.mark.parametrize(
    "name, counts",
    [
        ("webgoat", {"true_positive": 10, "false_positive": 14}),
        ("pygoat", {"true_positive": 3, "false_positive": 6, "unclear": 1}),
    ],
)
def test_the_committed_secret_labels_cover_the_whole_gitleaks_scan(name, counts):
    file = labeled_sample.LABELS_FILE.with_name(f"{name}-secret-labels.csv")
    rows = labeled_sample.read_rows(file)
    (source,) = [s for s in sources.load_sources() if s.name == name]
    assert {row.tool for row in rows} == {"gitleaks"}
    assert {row.tool_findings for row in rows} == {len(rows)}
    assert {row.commit for row in rows} == {source.commit}
    assert all(row.reason.strip() for row in rows)
    # The counts in docs/evaluation.md, "Secrets of WebGoat and PyGoat".
    assert Counter(row.label for row in rows) == counts
    # The metric reads the same file.
    assert len(metrics.read_labels(file)) == len(rows)
