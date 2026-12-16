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

trim_scan cuts a scan down to the results in the item's file and the rules they name. The
whole SARIF files of a few hundred scans are too large to commit, and the cut ones give the
same cases.
"""

import csv
import json
from dataclasses import dataclass
from pathlib import Path

from app.adapters import BaseSarifAdapter
from app.cwe import related
from app.eval.findings import SarifError, ToolFinding, read_sarif

COLUMNS = [
    "case_id",
    "cwe",
    "published_score",
    "tool_severity",
    "tool",
    "findings_at_location",
    "findings_of_other_cwes",
    "other_cwes",
    "other_severity",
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
    others: int
    other_cwes: tuple[str, ...]
    other_severity: str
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
    others = [f for f in inside if f not in matching]
    worst, other = _worst(matching), _worst(others)
    return Case(
        case_id=item.case_id,
        cwe=item.cwe,
        published_score=item.published_score,
        tool_severity=worst.severity if worst else "",
        tool=worst.tool if worst else "",
        at_location=len(matching),
        others=len(others),
        other_cwes=tuple(sorted({cwe for f in others for cwe in f.cwes}, key=_number)),
        other_severity=other.severity if other else "",
        in_file=len(in_file),
    )


def _worst(findings: list[ToolFinding]) -> ToolFinding | None:
    return min(
        findings,
        key=lambda f: ORDER.index(f.severity) if f.severity in ORDER else len(ORDER),
        default=None,
    )


def _number(cwe: str) -> int:
    digits = cwe.removeprefix("CWE-")
    return int(digits) if digits.isdigit() else 0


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
                    row.others,
                    ";".join(row.other_cwes),
                    row.other_severity,
                    row.in_file,
                ]
            )


def trim_scan(item: Item, sarif: Path, out: Path) -> int:
    """Writes the SARIF file with only its results in the item's file and the rules of those
    results, as the adapters find them, and returns how many results it kept. Raises
    SarifError for a file that can't be read."""
    try:
        document = json.loads(sarif.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise SarifError(f"{sarif}: {error}") from None
    adapter = BaseSarifAdapter()
    kept = 0
    for run in document.get("runs") or []:
        bases = run.get("originalUriBaseIds") or {}
        results = []
        for result in run.get("results") or []:
            locations = result.get("locations") or []
            artifact = ((locations[0] if locations else {}).get("physicalLocation") or {}).get(
                "artifactLocation"
            ) or {}
            uri = artifact.get("uri")
            if uri and adapter.normalize_path(uri, artifact.get("uriBaseId"), bases) == item.file:
                results.append(result)
        # The rule of each result, found before the lists of rules get shorter: by its ID, by
        # its index alone, or as the parent of a hierarchical ID.
        found = [(result, adapter.find_rule(run, result)) for result in results]
        kept_rules = {id(rule) for _, rule in found if rule}
        tool = run.get("tool") or {}
        position: dict[int, int] = {}
        for component in [tool.get("driver"), *(tool.get("extensions") or [])]:
            if isinstance(component, dict) and isinstance(component.get("rules"), list):
                component["rules"] = [r for r in component["rules"] if id(r) in kept_rules]
                position.update({id(r): number for number, r in enumerate(component["rules"])})
        for result, rule in found:
            # An index into the full list of rules would name another rule in the short one.
            index = position.get(id(rule), -1) if rule else -1
            if "ruleIndex" in result:
                result["ruleIndex"] = index
            if isinstance(result.get("rule"), dict) and "index" in result["rule"]:
                result["rule"]["index"] = index
        run["results"] = results
        kept += len(results)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(document, sort_keys=True) + "\n", encoding="utf-8")
    return kept


def trim_scans(items: list[Item], folder: Path, out: Path) -> int:
    """Cuts every scan of the items' CVEs in folder down with trim_scan, into the same layout
    under out, and returns how many files it wrote."""
    by_cve = {item.case_id: item for item in items}
    written = 0
    for sarif in sorted(folder.glob("*/*/results.sarif")):
        item = by_cve.get(sarif.parent.parent.name)
        if item is not None:
            trim_scan(item, sarif, out / sarif.relative_to(folder))
            written += 1
    return written
