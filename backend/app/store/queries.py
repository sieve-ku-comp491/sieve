"""What the API reads from the findings store: scans, their findings and one finding's details.

A finding's state comes from the finding_states view (docs/finding-states.md). Its verdict and
severity are those of its triage item's latest verdict, or of the reviewer's latest edit where
the edit changed them, so the queue shows the finding as the reviewer left it. Before triage
both are empty.
"""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

import psycopg
from psycopg.rows import dict_row

STATES = ("new", "grouped", "triaged", "edited", "approved", "rejected", "reported")

SCAN_COLUMNS = """
s.id, s.repo_url, s.commit_sha, s.requested_ref, s.status, s.error, s.languages, s.plugins,
s.created_at, s.started_at, s.finished_at
"""

LIST_SCANS = f"""
SELECT {SCAN_COLUMNS}, (SELECT count(*) FROM findings f WHERE f.scan_id = s.id) AS finding_count
FROM scans s
ORDER BY s.created_at DESC, s.id
LIMIT %(limit)s OFFSET %(offset)s
"""

GET_SCAN = f"""
SELECT {SCAN_COLUMNS}, (SELECT count(*) FROM findings f WHERE f.scan_id = s.id) AS finding_count
FROM scans s WHERE s.id = %(id)s
"""

SCAN_RUNS = """
SELECT id, plugin, image, image_digest, tool_version, rules_version, status, reason, exit_code,
    files_scanned, result_count, dropped_count, started_at, finished_at
FROM analyzer_runs WHERE scan_id = %(id)s ORDER BY plugin
"""

LATEST_TRIAGE_RUN = """
SELECT id, model, second_model, budget_usd, cost_usd, status, error, grouped_at, created_at,
    finished_at
FROM triage_runs WHERE scan_id = %(id)s ORDER BY created_at DESC LIMIT 1
"""

STATE_COUNTS = """
SELECT st.state, count(*) AS count FROM finding_states st JOIN findings f ON f.id = st.finding_id
WHERE st.scan_id = %(id)s AND f.scan_id = %(id)s AND NOT f.hidden
GROUP BY st.state
"""

HIDDEN_COUNT = "SELECT count(*) FROM findings WHERE scan_id = %(id)s AND hidden"

# The latest verdict of the finding's triage item, which is the finding or its group.
LATEST_VERDICT = """
SELECT v.* FROM verdicts v
WHERE v.finding_id = f.id OR (f.group_id IS NOT NULL AND v.group_id = f.group_id)
ORDER BY v.created_at DESC LIMIT 1
"""

LATEST_EDIT = """
SELECT e.* FROM finding_edits e WHERE e.finding_id = f.id ORDER BY e.created_at DESC LIMIT 1
"""

# The result of the latest sandbox check of the PoC of the finding's report (docs/poc.md).
POC_STATUS = """
SELECT ps.status FROM poc_status ps
WHERE ps.finding_id = f.id ORDER BY ps.finished_at DESC LIMIT 1
"""

# The size of the finding's duplicate group and its members' states, counted over the scan's
# findings before any filter, so a row knows its whole group. Members of a group are always of
# the group's scan.
GROUP_STATES = ", ".join(
    f"'{state}', count(*) FILTER (WHERE st.state = '{state}') OVER g" for state in STATES
)

ITEMS = f"""
SELECT
    f.id, f.scan_id, f.run_id, f.group_id, f.tool, f.tool_version, f.rule_id, f.cwe, f.message,
    f.tool_severity, f.tool_confidence, f.file, f.start_line, f.end_line, f.language,
    f.suppressed, f.hidden, f.carried_review_id,
    st.state,
    coalesce(e.verdict, v.verdict) AS verdict,
    coalesce(e.cvss_v4_level, v.cvss_v4_level) AS severity,
    coalesce(e.cvss_v4_score, v.cvss_v4_score) AS score,
    coalesce(v.injection_suspected, false) AS injection_suspected,
    CASE WHEN f.group_id IS NOT NULL THEN count(*) OVER g END AS group_size,
    CASE WHEN f.group_id IS NOT NULL THEN jsonb_build_object({GROUP_STATES}) END AS group_states,
    ({POC_STATUS}) AS poc_status
FROM findings f
JOIN finding_states st ON st.finding_id = f.id
LEFT JOIN LATERAL ({LATEST_VERDICT}) v ON true
LEFT JOIN LATERAL ({LATEST_EDIT}) e ON true
WHERE f.scan_id = %(scan_id)s AND st.scan_id = %(scan_id)s
WINDOW g AS (PARTITION BY f.group_id)
"""

FILTERED = f"""
SELECT * FROM ({ITEMS}) i
WHERE (%(include_hidden)s OR NOT i.hidden)
    AND (%(states)s::text[] IS NULL OR i.state = ANY(%(states)s::text[]))
    AND (%(tools)s::text[] IS NULL OR i.tool = ANY(%(tools)s::text[]))
    AND (%(severities)s::text[] IS NULL OR i.severity = ANY(%(severities)s::text[]))
    AND (%(verdicts)s::text[] IS NULL OR i.verdict = ANY(%(verdicts)s::text[]))
    AND (%(tool_severities)s::text[] IS NULL
        OR i.tool_severity = ANY(%(tool_severities)s::text[]))
    AND (%(pattern)s::text IS NULL
        OR i.file ILIKE %(pattern)s::text OR i.rule_id ILIKE %(pattern)s::text)
"""

EVERY_FINDING = f"""
{FILTERED}
ORDER BY i.score DESC NULLS LAST,
    array_position(ARRAY['error', 'warning', 'note', 'none'], i.tool_severity),
    i.file, i.start_line, i.rule_id, i.id
"""

LIST_FINDINGS = f"{EVERY_FINDING} LIMIT %(limit)s OFFSET %(offset)s"

COUNT_FINDINGS = f"SELECT count(*) FROM ({FILTERED}) c"

# The queries of get_findings take the IDs of several findings. Those that read another table
# name the finding of each row in of_finding.
GET_FINDINGS = f"""
SELECT f.*, st.state, ({POC_STATUS}) AS poc_status
FROM findings f JOIN finding_states st ON st.finding_id = f.id
WHERE f.id = ANY(%(ids)s::uuid[]) AND st.finding_id = ANY(%(ids)s::uuid[])
"""

FINDING_LOCATIONS = """
SELECT finding_id AS of_finding, kind, position, file, start_line, end_line, start_column,
    end_column, snippet, message
FROM locations WHERE finding_id = ANY(%(ids)s::uuid[]) ORDER BY kind, position
"""

FINDING_VERDICTS = f"""
SELECT f.id AS of_finding, v.*,
    (SELECT count(*) FROM verdict_llm_calls l WHERE l.verdict_id = v.id) AS call_count,
    (SELECT coalesce(sum(c.cost_usd), 0) FROM verdict_llm_calls l
        JOIN llm_calls c ON c.id = l.llm_call_id WHERE l.verdict_id = v.id) AS cost_usd
FROM findings f, LATERAL ({LATEST_VERDICT}) v
WHERE f.id = ANY(%(ids)s::uuid[])
"""

FINDING_LATEST_EDITS = f"""
SELECT f.id AS of_finding, e.* FROM findings f, LATERAL ({LATEST_EDIT}) e
WHERE f.id = ANY(%(ids)s::uuid[])
"""

FINDING_EDITS = """
SELECT finding_id AS of_finding, * FROM finding_edits
WHERE finding_id = ANY(%(ids)s::uuid[]) ORDER BY created_at DESC, id
"""

FINDING_REVIEWS = """
SELECT finding_id AS of_finding, id, decision, reviewer, comment, verdict_id, finding_edit_id,
    created_at
FROM reviews WHERE finding_id = ANY(%(ids)s::uuid[]) ORDER BY created_at DESC, id
"""

CARRIED_REVIEWS = """
SELECT f.id AS of_finding, r.id, r.decision, r.reviewer, r.comment, r.verdict_id,
    r.finding_edit_id, r.created_at
FROM findings f JOIN reviews r ON r.id = f.carried_review_id
WHERE f.id = ANY(%(ids)s::uuid[])
"""

GROUPS = """
SELECT id, method, rule, similarity, reason, representative_finding_id, created_at
FROM duplicate_groups WHERE id = ANY(%(group_ids)s::uuid[])
"""

GROUP_MEMBERS = """
SELECT f.group_id AS of_group, f.id, f.tool, f.rule_id, f.message, f.file, f.start_line,
    f.end_line, f.cwe, f.tool_severity, st.state
FROM findings f JOIN finding_states st ON st.finding_id = f.id
WHERE f.group_id = ANY(%(group_ids)s::uuid[]) AND st.group_id = ANY(%(group_ids)s::uuid[])
ORDER BY f.file, f.start_line, f.rule_id, f.id
"""

FLAGGED_LINES = """
SELECT DISTINCT f.file, r.adapter, f.start_line, f.end_line
FROM findings f JOIN analyzer_runs r ON r.id = f.run_id
WHERE f.scan_id = %(scan_id)s AND f.file = ANY(%(files)s::text[])
ORDER BY f.file, r.adapter, f.start_line, f.end_line
"""


@dataclass
class FindingFilter:
    """Each list holds the values to keep. An empty list doesn't filter."""

    states: list[str] = field(default_factory=list)
    tools: list[str] = field(default_factory=list)
    severities: list[str] = field(default_factory=list)
    verdicts: list[str] = field(default_factory=list)
    tool_severities: list[str] = field(default_factory=list)
    search: str | None = None
    include_hidden: bool = False

    def params(self) -> dict[str, Any]:
        pattern = None
        if self.search:
            escaped = self.search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            pattern = f"%{escaped}%"
        return {
            "states": self.states or None,
            "tools": self.tools or None,
            "severities": self.severities or None,
            "verdicts": self.verdicts or None,
            "tool_severities": self.tool_severities or None,
            "pattern": pattern,
            "include_hidden": self.include_hidden,
        }


class FindingsReader:
    def __init__(self, conninfo: str):
        self._conninfo = conninfo

    def _connect(self) -> psycopg.Connection:
        return psycopg.connect(self._conninfo, row_factory=dict_row)

    def list_scans(self, limit: int, offset: int) -> list[dict]:
        with self._connect() as conn:
            return conn.execute(LIST_SCANS, {"limit": limit, "offset": offset}).fetchall()

    def get_scan(self, scan_id: str) -> dict | None:
        """The scan with its plug-in runs, its latest triage run and the number of its findings
        in each state. Hidden findings are counted on their own, not by state, because the
        review queue leaves them out."""
        with self._connect() as conn:
            scan = conn.execute(GET_SCAN, {"id": scan_id}).fetchone()
            if scan is None:
                return None
            scan["runs"] = conn.execute(SCAN_RUNS, {"id": scan_id}).fetchall()
            scan["triage_run"] = conn.execute(LATEST_TRIAGE_RUN, {"id": scan_id}).fetchone()
            counts = dict.fromkeys(STATES, 0)
            for row in conn.execute(STATE_COUNTS, {"id": scan_id}):
                counts[row["state"]] = row["count"]
            scan["state_counts"] = counts
            scan["hidden_count"] = conn.execute(HIDDEN_COUNT, {"id": scan_id}).fetchone()["count"]
        return scan

    def scan_exists(self, scan_id: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM scans WHERE id = %s", (scan_id,)).fetchone()
        return row is not None

    def flagged_lines(self, scan_id: str, *files: str) -> list[dict]:
        """The file, adapter and lines of every finding of the scan in the files, hidden ones
        too, for masking the code around one of them. Two names of one file, such as a link and
        its target, give the findings under either name."""
        with self._connect() as conn:
            params = {"scan_id": scan_id, "files": list(files)}
            return conn.execute(FLAGGED_LINES, params).fetchall()

    def list_findings(
        self, scan_id: str, filters: FindingFilter, limit: int, offset: int
    ) -> tuple[int, list[dict]]:
        """The total that match the filters, and one page of them: highest severity first, then
        the analyzer's own severity, then by file and line."""
        params = filters.params() | {"scan_id": scan_id, "limit": limit, "offset": offset}
        with self._connect() as conn:
            total = conn.execute(COUNT_FINDINGS, params).fetchone()["count"]
            rows = conn.execute(LIST_FINDINGS, params).fetchall()
        return total, rows

    def every_finding(self, scan_id: str, filters: FindingFilter) -> list[dict]:
        """All the findings that match the filters, as rows of list_findings in its order."""
        with self._connect() as conn:
            return conn.execute(EVERY_FINDING, filters.params() | {"scan_id": scan_id}).fetchall()

    def get_finding(self, finding_id: str) -> dict | None:
        """The finding as get_findings gives it, or None when there is none with the ID."""
        return next(iter(self.get_findings([finding_id])), None)

    def get_findings(self, finding_ids: list[str]) -> list[dict]:
        """The findings with these IDs, in the order of the IDs, each with its locations, its
        latest verdict, its edits, its reviews, the review carried over from an earlier scan,
        and its duplicate group with the members. An unknown ID is left out."""
        ids = {"ids": finding_ids}
        with self._connect() as conn:
            found = {row["id"]: row for row in conn.execute(GET_FINDINGS, ids)}
            locations = _by(conn.execute(FINDING_LOCATIONS, ids), "of_finding")
            verdicts = _by(conn.execute(FINDING_VERDICTS, ids), "of_finding")
            latest_edits = _by(conn.execute(FINDING_LATEST_EDITS, ids), "of_finding")
            edits = _by(conn.execute(FINDING_EDITS, ids), "of_finding")
            reviews = _by(conn.execute(FINDING_REVIEWS, ids), "of_finding")
            carried = _by(conn.execute(CARRIED_REVIEWS, ids), "of_finding")
            group_ids = {row["group_id"] for row in found.values() if row["group_id"] is not None}
            groups = {}
            if group_ids:
                params = {"group_ids": list(group_ids)}
                members = _by(conn.execute(GROUP_MEMBERS, params), "of_group")
                for group in conn.execute(GROUPS, params):
                    groups[group["id"]] = group | {"members": members[group["id"]]}
        for key, finding in found.items():
            places = locations[key]
            finding["related_locations"] = [r for r in places if r["kind"] == "related"]
            finding["data_flow"] = [
                r | {"step": r["position"]} for r in places if r["kind"] == "flow_step"
            ]
            finding["verdict"] = next(iter(verdicts[key]), None)
            finding["latest_edit"] = next(iter(latest_edits[key]), None)
            finding["edits"] = edits[key]
            finding["reviews"] = reviews[key]
            finding["carried_review"] = next(iter(carried[key]), None)
            finding["group"] = groups.get(finding["group_id"])
        return [found[key] for key in map(UUID, finding_ids) if key in found]


def _by(rows: Iterable[dict], name: str) -> defaultdict[UUID, list[dict]]:
    """The rows by the ID in this column, which is taken off them, each list in their order."""
    grouped = defaultdict(list)
    for row in rows:
        grouped[row.pop(name)].append(row)
    return grouped
