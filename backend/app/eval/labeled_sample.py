"""The labeled Juice Shop sample of T6.3 (docs/evaluation.md, "Labeled Juice Shop sample").

The sample is drawn from one scan's findings, stratified by tool: each tool's findings are
sorted by fingerprint and shuffled with a fixed seed, and the tools are visited in turn, one
finding each per round, until the sample has its size. Fingerprints stay the same in a new scan
of the same commit, so the same seed draws the same findings from any scan of that commit with
the same plug-in versions, whatever their IDs and order.
"""

import csv
import json
import random
from dataclasses import asdict, dataclass, fields
from pathlib import Path

LABELS_FILE = Path(__file__).parent / "data" / "juice-shop-labels.csv"


@dataclass(frozen=True)
class LabeledFinding:
    """One drawn finding, with its label once it has one. tool_findings is the number of
    findings of its tool in the scan, the stratum it was drawn from."""

    fingerprint: str
    finding_id: str
    tool: str
    tool_version: str
    rules_version: str
    rule_id: str
    cwe: str
    file: str
    start_line: int
    end_line: int
    label: str
    reason: str
    commit: str
    tool_findings: int


COLUMNS = [f.name for f in fields(LabeledFinding)]


def read_scan(findings_path: Path, manifest_path: Path) -> tuple[list[dict], dict]:
    """A scan's findings, as a JSON list of objects with the columns of the findings table, and
    its manifest, with the commit and each plug-in run's versions."""
    findings = json.loads(findings_path.read_text(encoding="utf-8"))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    return findings, manifest


def draw(findings: list[dict], tools: list[str], size: int, rng: random.Random) -> list[dict]:
    """size findings of the given tools, taken from each tool in turn, in the order of their
    names. A tool with fewer findings than its share gives all of them."""
    by_tool: dict[str, list[dict]] = {tool: [] for tool in sorted(set(tools))}
    for finding in findings:
        if finding["tool"] in by_tool:
            by_tool[finding["tool"]].append(finding)
    for tool, items in by_tool.items():
        fingerprints = [item["fingerprint"] for item in items]
        if len(set(fingerprints)) != len(fingerprints):
            raise ValueError(f"{tool}: two findings share a fingerprint")
        items.sort(key=lambda item: item["fingerprint"])
        rng.shuffle(items)
    chosen: list[dict] = []
    while len(chosen) < size and any(by_tool.values()):
        for items in by_tool.values():
            if items and len(chosen) < size:
                chosen.append(items.pop())
    return chosen


def to_rows(chosen: list[dict], findings: list[dict], manifest: dict) -> list[LabeledFinding]:
    """The drawn findings as rows with empty labels, with the scan's commit and the versions of
    the plug-in run that found each one."""
    runs = {run["plugin"]: run for run in manifest["runs"]}
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding["tool"]] = counts.get(finding["tool"], 0) + 1
    return [
        LabeledFinding(
            fingerprint=finding["fingerprint"],
            finding_id=finding["finding_id"],
            tool=finding["tool"],
            tool_version=runs[finding["tool"]]["tool_version"],
            rules_version=runs[finding["tool"]]["rules_version"],
            rule_id=finding["rule_id"],
            cwe=";".join(finding["cwe"]),
            file=finding["file"],
            start_line=finding["start_line"],
            end_line=finding["end_line"],
            label="",
            reason="",
            commit=manifest["commit"],
            tool_findings=counts[finding["tool"]],
        )
        for finding in chosen
    ]


def write_rows(rows: list[LabeledFinding], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(asdict(row) for row in rows)


def read_rows(path: Path) -> list[LabeledFinding]:
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        missing = [column for column in COLUMNS if column not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"{path}: missing columns {missing}")
        return [
            LabeledFinding(
                **{
                    **{column: row[column] for column in COLUMNS},
                    "start_line": int(row["start_line"]),
                    "end_line": int(row["end_line"]),
                    "tool_findings": int(row["tool_findings"]),
                }
            )
            for row in reader
        ]
