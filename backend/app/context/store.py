"""A scan's triage items, read from the findings store (T3.3, docs/interfaces.md, Triage item)."""

from collections import defaultdict

import psycopg
from psycopg.rows import dict_row

from app.adapters import Finding, FlowStep, Location
from app.context.items import ContextCollector, Flagged, Repo, TriageItem
from app.dedup.store import GROUPABLE

SCAN = "SELECT commit_sha, status FROM scans WHERE id = %(scan_id)s"

# Every finding of the scan, hidden ones too, for the lines their adapters mask.
FLAGGED = """
SELECT r.adapter, f.file, f.start_line, f.end_line
FROM findings f JOIN analyzer_runs r ON r.id = f.run_id
WHERE f.scan_id = %(scan_id)s
"""

FINDINGS = """
SELECT f.id::text, f.scan_id::text, f.run_id::text, f.group_id::text, f.tool, r.adapter,
    f.tool_version, f.rule_id, f.rule_description, f.rule_help_uri, f.cwe, f.message,
    f.tool_severity, f.tool_score, f.tool_confidence, f.file, f.start_line, f.end_line,
    f.start_column, f.end_column, f.snippet, f.fingerprint, f.fingerprint_ambiguous,
    f.context_hash, f.suppressed, f.tool_fingerprint, f.language, f.raw
FROM findings f JOIN analyzer_runs r ON r.id = f.run_id
WHERE f.scan_id = %(scan_id)s AND NOT f.hidden
ORDER BY f.file, f.start_line, f.end_line, f.tool, f.rule_id, f.id
"""

LOCATIONS = """
SELECT l.finding_id::text, l.kind, l.position, l.file, l.start_line, l.end_line, l.start_column,
    l.end_column, l.snippet, l.message
FROM locations l JOIN findings f ON f.id = l.finding_id
WHERE f.scan_id = %(scan_id)s AND NOT f.hidden
ORDER BY l.finding_id, l.kind, l.position
"""

GROUPS = """
SELECT id::text, representative_finding_id::text FROM duplicate_groups WHERE scan_id = %(scan_id)s
"""


def scan_items(conninfo: str, scan_id: str, collector: ContextCollector) -> list[TriageItem]:
    """The scan's triage items, by the file and line of their first finding: one for each
    duplicate group, with the representative first, and one for each finding in no group. Hidden
    findings are left out, because an earlier review decides them (docs/finding-format.md),
    but the lines their adapters mask stay masked in the other items' code. The scan is grouped
    first (app.dedup.group_scan), or every finding is an item of its own.

    Raises LookupError for a scan that doesn't exist, and ValueError for one that hasn't ended
    as completed or partial, since findings it stores later would never be triaged."""
    params = {"scan_id": scan_id}
    with psycopg.connect(conninfo, row_factory=dict_row) as conn:
        scan = conn.execute(SCAN, params).fetchone()
        if scan is None:
            raise LookupError(f"no scan {scan_id}")
        if scan["status"] not in GROUPABLE:
            raise ValueError(
                f"scan {scan_id} is {scan['status']}, only a completed or partial scan is triaged"
            )
        rows = conn.execute(FINDINGS, params).fetchall()
        locations = conn.execute(LOCATIONS, params).fetchall()
        representatives = {
            row["id"]: row["representative_finding_id"]
            for row in conn.execute(GROUPS, params).fetchall()
        }
        flagged: dict[str, list[Flagged]] = defaultdict(list)
        for adapter, location in _flagged(conn, scan_id):
            flagged[location.file].append((adapter, location))

    related: dict[str, list[Location]] = defaultdict(list)
    flows: dict[str, list[FlowStep]] = defaultdict(list)
    for row in locations:
        where = (row["file"], row["start_line"], row["end_line"], row["start_column"])
        if row["kind"] == "related":
            related[row["finding_id"]].append(Location(*where, row["end_column"], row["snippet"]))
        else:
            flows[row["finding_id"]].append(
                FlowStep(*where, row["end_column"], row["snippet"], row["position"], row["message"])
            )

    members: dict[str, list[Finding]] = {}
    for row in rows:
        finding = _finding(row, related[row["id"]], flows[row["id"]])
        members.setdefault(row["group_id"] or row["id"], []).append(finding)
    repo = Repo(scan_id, scan["commit_sha"])
    items = []
    for item_id, findings in members.items():
        representative = representatives.get(item_id)
        findings.sort(key=lambda finding: finding.finding_id != representative)
        others = flagged[findings[0].location.file]
        items.append(collector.item(item_id, findings, repo, others))
    return items


def scan_flagged(conninfo: str, scan_id: str) -> list[Flagged]:
    """Every finding of the scan, hidden ones too, as its adapter and lines, so the triage
    agent's tools mask what the adapters mask (app.triage.tools)."""
    with psycopg.connect(conninfo, row_factory=dict_row) as conn:
        return _flagged(conn, scan_id)


def _flagged(conn: psycopg.Connection, scan_id: str) -> list[Flagged]:
    return [
        (row["adapter"], Location(row["file"], row["start_line"], row["end_line"]))
        for row in conn.execute(FLAGGED, {"scan_id": scan_id}).fetchall()
    ]


def _finding(row: dict, related: list[Location], data_flow: list[FlowStep]) -> Finding:
    return Finding(
        scan_id=row["scan_id"],
        run_id=row["run_id"],
        tool=row["tool"],
        adapter=row["adapter"],
        tool_version=row["tool_version"],
        rule_id=row["rule_id"],
        message=row["message"],
        tool_severity=row["tool_severity"],
        location=Location(
            row["file"],
            row["start_line"],
            row["end_line"],
            row["start_column"],
            row["end_column"],
            row["snippet"],
        ),
        raw=row["raw"],
        rule_description=row["rule_description"],
        rule_help_uri=row["rule_help_uri"],
        cwe=list(row["cwe"]),
        tool_score=None if row["tool_score"] is None else float(row["tool_score"]),
        tool_confidence=row["tool_confidence"],
        related_locations=related,
        data_flow=data_flow,
        fingerprint=row["fingerprint"],
        fingerprint_ambiguous=row["fingerprint_ambiguous"],
        context_hash=row["context_hash"],
        suppressed=row["suppressed"],
        tool_fingerprint=row["tool_fingerprint"],
        language=row["language"] or "other",
        finding_id=row["id"],
    )
