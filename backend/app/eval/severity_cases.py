"""The cases of the severity baseline: the analyzers' own severity at each CVE's vulnerable
location (docs/evaluation.md, Severity baseline).

`severity` scores the item of each CVE: one file of the vulnerable commit and the methods in it
that the fix changed. The baseline looks at the same code. A finding of an analyzer's scan of
that commit is at the location when it is in the item's file, its lines overlap one of the
item's methods, and it has the CVE's CWE or a related one (app.cwe.related). The case gets the
most severe tool severity among those findings, and an empty one when there is none.
`metrics severity-baseline` maps it to a CVSS level and compares it with the published one.

A CVE without an item, or whose commit no analyzer scanned, is not a case: nothing can be
said about it. A SARIF file that can't be read stops the command, so that a broken scan is
never taken for a scan without findings.
"""

import csv
from dataclasses import dataclass
from pathlib import Path

from app.cwe import related
from app.eval.findings import ToolFinding, read_sarif

COLUMNS = [
    "case_id",
    "cwe",
    "published_score",
    "tool_severity",
    "tool",
    "findings_at_location",
    "findings_of_other_cwes",
    "findings_in_file",
]
# From the most severe: the order in which a finding's severity becomes the case's.
ORDER = ("error", "warning", "note", "none")


@dataclass(frozen=True)
class Item:
    """The item of a CVE in a severity run's results: its file and its methods' lines."""

    case_id: str
    cwe: str
    published_score: str
    file: str
    spans: tuple[tuple[int, int], ...]


@dataclass(frozen=True)
class Case:
    case_id: str
    cwe: str
    published_score: str
    tool_severity: str
    tool: str
    at_location: int
    other_cwes: int
    in_file: int


def read_items(results: Path) -> list[Item]:
    """The items of a results.csv of `severity`, for the CVEs that have one."""
    items = []
    with results.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            spans = []
            for method in filter(None, row["methods"].split(";")):
                first, _, last = method.rsplit("@", 1)[1].partition("-")
                spans.append((int(first), int(last or first)))
            if row["file"] and spans:
                items.append(
                    Item(
                        row["case_id"],
                        row["cwe"],
                        row["published_score"],
                        row["file"],
                        tuple(spans),
                    )
                )
    return items


def read_scans(folder: Path) -> dict[str, list[ToolFinding]]:
    """The findings of each CVE's scans: <folder>/<CVE>/<tool>/results.sarif. A CVE without a
    SARIF file was not scanned and has no entry. Raises SarifError for a file that can't be
    read."""
    scans: dict[str, list[ToolFinding]] = {}
    for sarif in sorted(folder.glob("*/*/results.sarif")):
        tool, cve = sarif.parent.name, sarif.parent.parent.name
        findings = read_sarif(tool, sarif).findings
        scans.setdefault(cve, []).extend(findings)
    return scans


def case(item: Item, findings: list[ToolFinding]) -> Case:
    """The case of an item whose commit was scanned, from that scan's findings."""
    in_file = [finding for finding in findings if finding.file == item.file]
    inside = [
        finding
        for finding in in_file
        if finding.start_line is not None
        and any(
            finding.start_line <= last and (finding.end_line or finding.start_line) >= first
            for first, last in item.spans
        )
    ]
    matching = [f for f in inside if any(related(cwe, item.cwe) for cwe in f.cwes)]
    worst = min(
        matching,
        key=lambda f: ORDER.index(f.severity) if f.severity in ORDER else len(ORDER),
        default=None,
    )
    return Case(
        case_id=item.case_id,
        cwe=item.cwe,
        published_score=item.published_score,
        tool_severity=worst.severity if worst else "",
        tool=worst.tool if worst else "",
        at_location=len(matching),
        other_cwes=len(inside) - len(matching),
        in_file=len(in_file),
    )


def cases(items: list[Item], scans: dict[str, list[ToolFinding]]) -> tuple[list[Case], list[str]]:
    """The cases of the scanned items, in the order of their CVE IDs, and the CVEs whose commit
    was not scanned."""
    items = sorted(items, key=lambda item: item.case_id)
    made = [case(item, scans[item.case_id]) for item in items if item.case_id in scans]
    return made, [item.case_id for item in items if item.case_id not in scans]


def write_cases(made: list[Case], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(COLUMNS)
        for row in made:
            writer.writerow(
                [
                    row.case_id,
                    row.cwe,
                    row.published_score,
                    row.tool_severity,
                    row.tool,
                    row.at_location,
                    row.other_cwes,
                    row.in_file,
                ]
            )
