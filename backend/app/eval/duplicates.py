"""The sample of findings whose duplicate groups T6.3 labels by hand (docs/evaluation.md,
"Duplicate labels").

The sample is drawn by file, and every finding of a chosen file is labeled. Files where two or
more of the app's tools report are always in it, the "multi" stratum, because only they can hold
duplicates from two tools. Of the other files, the "single" stratum, a seeded random share is
drawn. The labels go in the group and reason columns of the CSV that this module writes, which
`python -m app.eval metrics dedup --sample` reads.

The input is an export of a scan's findings without their groups: a JSON list with one object
per finding that has at least the fields in EXPORT_FIELDS, and a manifest with the scan's ID,
commit and plug-in runs.
"""

import csv
import hashlib
import json
import math
import random
from collections import Counter, defaultdict
from pathlib import Path

# The two code analyzers and Gitleaks that T6.3 scans each target app with.
APPS = {
    "pygoat": ("semgrep", "bandit", "gitleaks"),
    "webgoat": ("semgrep", "spotbugs", "gitleaks"),
    "juice-shop": ("semgrep", "eslint", "gitleaks"),
}
SEED = 20261130
SHARE = 0.25
LABELS_DIR = Path(__file__).with_name("data") / "dedup"
STRATA = ("multi", "single")
EXPORT_FIELDS = (
    "finding_id",
    "fingerprint",
    "fingerprint_ambiguous",
    "tool",
    "rule_id",
    "cwe",
    "file",
    "start_line",
    "end_line",
)
COLUMNS = [
    "finding_id",
    "group",
    "fingerprint",
    "fingerprint_ambiguous",
    "stratum",
    "tool",
    "rule_id",
    "cwe",
    "file",
    "start_line",
    "end_line",
    "reason",
]
RUN_FIELDS = ("tool_version", "rules_version", "image", "image_digest", "status")


class SampleError(ValueError):
    """An export or a labels file that can't be used."""


def read_export(path: Path, tools: tuple[str, ...]) -> list[dict]:
    """The exported findings of the given tools. Other tools' findings are dropped."""
    with path.open(encoding="utf-8") as handle:
        every = json.load(handle)
    kept = [finding for finding in every if finding.get("tool") in tools]
    for finding in kept:
        missing = [field for field in EXPORT_FIELDS if field not in finding]
        if missing:
            raise SampleError(f"{finding.get('finding_id')}: missing fields {missing}")
    fingerprints = Counter(finding["fingerprint"] for finding in kept)
    repeated = [fp for fp, count in fingerprints.items() if count > 1]
    if repeated:
        raise SampleError(f"fingerprints repeated within one scan: {repeated[:5]}")
    return kept


def file_strata(findings: list[dict]) -> dict[str, str]:
    """Each file's stratum: multi when two or more tools report in it, else single."""
    tools: dict[str, set[str]] = defaultdict(set)
    for finding in findings:
        tools[finding["file"]].add(finding["tool"])
    return {file: "multi" if len(names) > 1 else "single" for file, names in tools.items()}


def choose_files(strata: dict[str, str], share: float, seed: int) -> dict[str, str]:
    """Every multi file, and a random share of the single files, rounded up.

    The single files are sorted before the draw, so the same seed gives the same files whatever
    order the export lists them in.
    """
    if not 0 < share <= 1:
        raise SampleError(f"share must be above 0 and at most 1, got {share}")
    chosen = {file: stratum for file, stratum in strata.items() if stratum == "multi"}
    single = sorted(file for file, stratum in strata.items() if stratum == "single")
    count = math.ceil(share * len(single))
    for file in random.Random(seed).sample(single, count):
        chosen[file] = "single"
    return chosen


def template_rows(findings: list[dict], chosen: dict[str, str]) -> list[dict[str, str]]:
    """One row per finding in a chosen file, ordered by file and line, with an empty group and
    reason for the labeler to fill in."""
    rows = []
    for finding in findings:
        stratum = chosen.get(finding["file"])
        if stratum is None:
            continue
        rows.append(
            {
                "finding_id": finding["finding_id"],
                "group": "",
                "fingerprint": finding["fingerprint"],
                "fingerprint_ambiguous": "true" if finding["fingerprint_ambiguous"] else "false",
                "stratum": stratum,
                "tool": finding["tool"],
                "rule_id": finding["rule_id"],
                "cwe": ";".join(finding["cwe"] or []),
                "file": finding["file"],
                "start_line": str(finding["start_line"]),
                "end_line": str(finding["end_line"]),
                "reason": "",
            }
        )
    rows.sort(key=lambda r: (r["file"], int(r["start_line"]), r["tool"], r["rule_id"]))
    return rows


def scan_record(
    app: str,
    manifest: dict,
    export: Path,
    rows: list[dict[str, str]],
    strata: dict[str, str],
    share: float,
    seed: int,
) -> dict:
    """What pins the labels: the scan, its commit, each tool's versions and the sample."""
    tools = APPS[app]
    runs = {run["plugin"]: run for run in manifest.get("runs", [])}
    missing = [tool for tool in tools if tool not in runs]
    if missing:
        raise SampleError(f"{app}: the manifest has no run of {missing}")
    files = Counter(strata.values())
    sampled = Counter(row["stratum"] for row in rows)
    sampled_files = Counter(stratum for _, stratum in {(r["file"], r["stratum"]) for r in rows})
    return {
        "app": app,
        "scan_id": manifest["scan_id"],
        "repo_url": manifest["repo_url"],
        "commit": manifest["commit"],
        "export_sha256": hashlib.sha256(export.read_bytes()).hexdigest(),
        "plugins": {tool: {f: runs[tool].get(f) for f in RUN_FIELDS} for tool in tools},
        "seed": seed,
        "share": share,
        "files": {stratum: files[stratum] for stratum in STRATA},
        "sampled_files": {stratum: sampled_files[stratum] for stratum in STRATA},
        "sampled_findings": {stratum: sampled[stratum] for stratum in STRATA},
    }


def write_sample(
    app: str, scan_dir: Path, out_dir: Path, share: float = SHARE, seed: int = SEED
) -> dict:
    """Write <app>.csv, the rows to label, and <app>.json, the scan record, to out_dir.

    Refuses to overwrite an existing CSV, which may hold labels.
    """
    if app not in APPS:
        raise SampleError(f"unknown app {app!r}, known: {sorted(APPS)}")
    csv_path, record_path = out_dir / f"{app}.csv", out_dir / f"{app}.json"
    if csv_path.exists():
        raise SampleError(f"{csv_path} exists and may hold labels, write to another --out")
    export = scan_dir / "findings.json"
    manifest = json.loads((scan_dir / "manifest.json").read_text(encoding="utf-8"))
    findings = read_export(export, APPS[app])
    strata = file_strata(findings)
    rows = template_rows(findings, choose_files(strata, share, seed))
    record = scan_record(app, manifest, export, rows, strata, share, seed)
    out_dir.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    record_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return record


def read_labels(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != COLUMNS:
            raise SampleError(f"{path}: columns must be {COLUMNS}")
        return list(reader)


def check_labels(rows: list[dict[str, str]]) -> list[str]:
    """What's wrong with a filled-in labels file: a finding without a reason, a group with one
    member, or a repeated finding."""
    problems = []
    ids = Counter(row["finding_id"] for row in rows)
    problems += [f"{finding_id}: listed twice" for finding_id, n in ids.items() if n > 1]
    members: dict[str, list[dict[str, str]]] = defaultdict(list)
    for row in rows:
        if not row["reason"].strip():
            problems.append(f"{row['finding_id']}: no reason")
        if row["stratum"] not in STRATA:
            problems.append(f"{row['finding_id']}: unknown stratum {row['stratum']!r}")
        if row["group"].strip():
            members[row["group"].strip()].append(row)
    for group, rows_in in members.items():
        if len(rows_in) < 2:
            problems.append(f"group {group}: one member, leave the group empty instead")
    return problems


def pair_counts(rows: list[dict[str, str]]) -> dict[str, dict[str, int]]:
    """Per stratum: findings, groups and labeled pairs, and how many of the pairs span two tools
    or two files. A pair of a multi and a single file counts under "both"."""
    counts = {
        key: {"findings": 0, "groups": 0, "pairs": 0, "cross_tool": 0, "cross_file": 0}
        for key in (*STRATA, "both")
    }
    members: dict[str, list[dict[str, str]]] = defaultdict(list)
    for row in rows:
        counts[row["stratum"]]["findings"] += 1
        if row["group"].strip():
            members[row["group"].strip()].append(row)
    for rows_in in members.values():
        strata = {row["stratum"] for row in rows_in}
        counts[strata.pop() if len(strata) == 1 else "both"]["groups"] += 1
        for i, first in enumerate(rows_in):
            for second in rows_in[i + 1 :]:
                same = first["stratum"] == second["stratum"]
                count = counts[first["stratum"] if same else "both"]
                count["pairs"] += 1
                count["cross_tool"] += first["tool"] != second["tool"]
                count["cross_file"] += first["file"] != second["file"]
    return counts
