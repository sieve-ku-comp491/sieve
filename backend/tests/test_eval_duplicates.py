"""The sample for the duplicate labels of T6.3, and the committed labels themselves."""

import json
import random

import pytest

from app.eval import duplicates
from app.eval.__main__ import main
from app.eval.metrics import merge_precision_recall, read_groups


def finding(finding_id, tool, file, line, fingerprint=None, ambiguous=False):
    return {
        "finding_id": finding_id,
        "fingerprint": fingerprint or f"v1:{finding_id}",
        "fingerprint_ambiguous": ambiguous,
        "tool": tool,
        "rule_id": f"{tool}-rule",
        "cwe": ["CWE-89", "CWE-564"] if tool == "semgrep" else [],
        "file": file,
        "start_line": line,
        "end_line": line,
        "snippet": "x",
    }


# a.py has two tools, so it is multi. b.py, c.py and d.py have one each. e.js is only ESLint's,
# which isn't one of PyGoat's tools, so it is dropped.
EXPORT = [
    finding("f1", "semgrep", "a.py", 9),
    finding("f2", "bandit", "a.py", 3, ambiguous=True),
    finding("f3", "semgrep", "b.py", 1),
    finding("f4", "bandit", "c.py", 2),
    finding("f5", "gitleaks", "d.py", 4),
    finding("f6", "eslint", "e.js", 1),
]
MANIFEST = {
    "scan_id": "scan-1",
    "repo_url": "https://example.org/pygoat",
    "commit": "c" * 40,
    "runs": [
        {
            "plugin": tool,
            "tool_version": f"{tool}-1",
            "rules_version": "r",
            "image": "i",
            "image_digest": "sha256:d",
            "status": "succeeded",
        }
        for tool in ("semgrep", "bandit", "gitleaks", "eslint")
    ],
}


def scan_dir(tmp_path, export=EXPORT, manifest=MANIFEST):
    folder = tmp_path / "scan"
    folder.mkdir()
    (folder / "findings.json").write_text(json.dumps(export))
    (folder / "manifest.json").write_text(json.dumps(manifest))
    return folder


def test_strata_and_files():
    kept = [f for f in EXPORT if f["tool"] in duplicates.APPS["pygoat"]]
    strata = duplicates.file_strata(kept)
    assert strata == {"a.py": "multi", "b.py": "single", "c.py": "single", "d.py": "single"}
    chosen = duplicates.choose_files(strata, 0.5, seed=7)
    # Every multi file, and half of the three single files rounded up: two.
    assert chosen["a.py"] == "multi"
    assert sorted(chosen.values()) == ["multi", "single", "single"]
    # The draw depends only on the seed, not on the order of the export.
    shuffled = dict(random.Random(1).sample(list(strata.items()), len(strata)))
    assert duplicates.choose_files(shuffled, 0.5, seed=7) == chosen
    assert duplicates.choose_files(strata, 1.0, seed=7).keys() == strata.keys()
    with pytest.raises(duplicates.SampleError):
        duplicates.choose_files(strata, 0, seed=7)


def test_template_rows():
    rows = duplicates.template_rows(EXPORT[:3], {"a.py": "multi"})
    assert [r["finding_id"] for r in rows] == ["f2", "f1"]
    assert rows[0]["fingerprint_ambiguous"] == "true" and rows[1]["cwe"] == "CWE-89;CWE-564"
    assert rows[0]["group"] == rows[0]["reason"] == "" and list(rows[0]) == duplicates.COLUMNS


def test_write_sample(tmp_path):
    out = tmp_path / "labels"
    record = duplicates.write_sample("pygoat", scan_dir(tmp_path), out, share=1.0, seed=1)
    assert record["files"] == {"multi": 1, "single": 3}
    assert record["sampled_findings"] == {"multi": 2, "single": 3}
    assert sorted(record["plugins"]) == ["bandit", "gitleaks", "semgrep"]
    assert record["plugins"]["bandit"]["tool_version"] == "bandit-1"
    assert json.loads((out / "pygoat.json").read_text()) == record
    assert read_groups(out / "pygoat.csv") == {f"f{n}": "" for n in range(1, 6)}
    with pytest.raises(duplicates.SampleError, match="may hold labels"):
        duplicates.write_sample("pygoat", tmp_path / "scan", out)


def test_export_must_have_unique_fingerprints(tmp_path):
    export = [
        finding("f1", "semgrep", "a.py", 1, "v1:x"),
        finding("f2", "bandit", "a.py", 1, "v1:x"),
    ]
    with pytest.raises(duplicates.SampleError, match="repeated"):
        duplicates.write_sample("pygoat", scan_dir(tmp_path, export), tmp_path / "out")


def test_duplicates_command(tmp_path, capsys):
    out = tmp_path / "labels"
    args = ["duplicates", "pygoat", "--scan", str(scan_dir(tmp_path)), "--out", str(out)]
    assert main([*args, "--share", "1"]) == 0
    assert "5 findings to label" in capsys.readouterr().out
    assert main(args) == 1
    assert "may hold labels" in capsys.readouterr().err


def label(finding_id, group, stratum, tool="semgrep", file="a.py", reason="r"):
    row = dict.fromkeys(duplicates.COLUMNS, "")
    row.update(finding_id=finding_id, group=group, stratum=stratum, tool=tool, file=file)
    row["reason"] = reason
    return row


def test_check_labels():
    rows = [
        label("f1", "g1", "multi"),
        label("f2", "g2", "multi"),
        label("f3", "", "single", reason=" "),
        label("f3", "", "single"),
    ]
    assert duplicates.check_labels(rows) == [
        "f3: listed twice",
        "f3: no reason",
        "group g1: one member, leave the group empty instead",
        "group g2: one member, leave the group empty instead",
    ]


def test_pair_counts():
    # g1 has three findings in a.py from two tools: pairs f1-f2 and f1-f3 cross tools, f2-f3
    # doesn't. g2 spans a.py and b.py, both single.
    rows = [
        label("f1", "g1", "multi", tool="bandit"),
        label("f2", "g1", "multi"),
        label("f3", "g1", "multi"),
        label("f4", "g2", "single"),
        label("f5", "g2", "single", file="b.py"),
        label("f6", "", "single"),
    ]
    counts = duplicates.pair_counts(rows)
    assert counts["multi"] == {
        "findings": 3,
        "groups": 1,
        "pairs": 3,
        "cross_tool": 2,
        "cross_file": 0,
    }
    assert counts["single"] == {
        "findings": 3,
        "groups": 1,
        "pairs": 1,
        "cross_tool": 0,
        "cross_file": 1,
    }
    assert counts["both"]["pairs"] == 0


@pytest.mark.parametrize("app", sorted(duplicates.APPS))
def test_committed_labels(app):
    """Each committed labels file is complete, matches its scan record, and the dedup metric
    reads it: the labels scored against themselves give precision and recall 1."""
    path = duplicates.LABELS_DIR / f"{app}.csv"
    rows = duplicates.read_labels(path)
    record = json.loads(path.with_suffix(".json").read_text(encoding="utf-8"))
    assert duplicates.check_labels(rows) == []
    assert record["app"] == app and len(record["commit"]) == 40
    assert sorted(record["plugins"]) == sorted(duplicates.APPS[app])
    for stratum in duplicates.STRATA:
        assert sum(r["stratum"] == stratum for r in rows) == record["sampled_findings"][stratum]
    assert {r["tool"] for r in rows} <= set(duplicates.APPS[app])
    assert {r["fingerprint_ambiguous"] for r in rows} <= {"true", "false"}
    assert len({r["fingerprint"] for r in rows}) == len(rows)
    labels = read_groups(path)
    result = merge_precision_recall(labels, labels, sample=True)
    assert result["labeled_pairs"] > 0
    assert (result["precision"], result["recall"]) == (1.0, 1.0)
