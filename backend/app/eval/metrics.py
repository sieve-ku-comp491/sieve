"""The evaluation's metrics, one function each (docs/evaluation.md, "Metrics").

Each function takes plain rows and returns plain numbers, so the same code scores the baseline
run (T6.2) and the full evaluation (T6.4).
"""

import csv
import gzip
import statistics
from collections.abc import Iterable
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from itertools import combinations
from pathlib import Path

from app.cwe import RELATED_CWES as RELATED_CWES
from app.cwe import related
from app.eval.expected import Expected, normalize_cwe

VERDICTS = {"", "true_positive", "false_positive", "unsure"}
# The level of an analyzer's own severity, the baseline of the severity step (Table 5 of the
# proposal). SARIF has four levels, and docs/finding-format.md leaves the mapping to the
# evaluation: error is the tool's most severe class, so it maps to high, and none of our tools
# rates anything as critical.
SEVERITY_LEVELS = {"error": "high", "warning": "medium", "note": "low", "none": "none"}
CVSS_METRICS = {
    "3": ("AV", "AC", "PR", "UI", "S", "C", "I", "A"),
    "4": ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"),
}


class MetricError(ValueError):
    """Input rows that can't be scored."""


@dataclass(frozen=True)
class Finding:
    """One analyzer finding, with the triage verdict when there is one."""

    finding_id: str
    file: str
    cwes: frozenset[str]
    verdict: str = ""


def read_findings(path: Path) -> list[Finding]:
    """CSV columns: finding_id, file, cwe (several separated by ';'), verdict (empty if raw)."""
    findings = []
    for row in _read(path, ["finding_id", "file", "cwe", "verdict"]):
        verdict = row["verdict"].strip()
        if verdict not in VERDICTS:
            raise MetricError(f"{row['finding_id']}: unknown verdict {verdict!r}")
        cwes = frozenset(normalize_cwe(c) for c in row["cwe"].split(";") if c.strip())
        findings.append(Finding(row["finding_id"], row["file"], cwes, verdict))
    return findings


@dataclass(frozen=True)
class Confusion:
    tp: int
    fp: int
    fn: int
    tn: int

    @property
    def tpr(self) -> float | None:
        return _ratio(self.tp, self.tp + self.fn)

    @property
    def fpr(self) -> float | None:
        return _ratio(self.fp, self.fp + self.tn)

    def as_dict(self) -> dict:
        score = None if self.tpr is None or self.fpr is None else self.tpr - self.fpr
        return {
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "tn": self.tn,
            "tpr": _round(self.tpr),
            "fpr": _round(self.fpr),
            "score": _round(score),
        }


def confusion(cases: list[Expected], findings: Iterable[Finding]) -> Confusion:
    """Score each test case as a whole, the way the OWASP Benchmark does.

    A case is flagged when some finding in its file has the case's CWE or a related one.
    """
    by_file: dict[str, set[str]] = {}
    for finding in findings:
        by_file.setdefault(finding.file, set()).update(finding.cwes)
    tp = fp = fn = tn = 0
    for case in cases:
        flagged = any(related(case.cwe, cwe) for cwe in by_file.get(case.file, ()))
        if case.real:
            tp, fn = (tp + 1, fn) if flagged else (tp, fn + 1)
        else:
            fp, tn = (fp + 1, tn) if flagged else (fp, tn + 1)
    return Confusion(tp, fp, fn, tn)


def false_positive_check(cases: list[Expected], findings: list[Finding]) -> dict:
    """The raw analyzer output against the output after triage (requirement F4, test 3).

    Triage removes a finding only when its verdict is false_positive. Unsure findings stay,
    because the review screen still shows them. findings_without_case counts the findings whose
    file is no test case's file: a high number usually means the paths don't match, for example
    a path from another folder than the dataset's root, and the rates are then wrong.
    findings_without_cwe counts the findings with no CWE, which can never flag a case: a high
    number usually means an adapter didn't read the CWE of some rules.
    """
    if len({case.case_id for case in cases}) != len(cases):
        raise MetricError("each test case must appear once")
    kept = [finding for finding in findings if finding.verdict != "false_positive"]
    raw, triaged = confusion(cases, findings), confusion(cases, kept)
    case_files = {case.file for case in cases}
    result = {
        "cases": len(cases),
        "findings_without_case": sum(1 for finding in findings if finding.file not in case_files),
        "findings_without_cwe": sum(1 for finding in findings if not finding.cwes),
        "raw": raw.as_dict(),
        "triaged": triaged.as_dict(),
        "false_positives_removed": _round(_ratio(raw.fp - triaged.fp, raw.fp)),
        "true_positives_kept": _round(_ratio(triaged.tp, raw.tp)),
        "by_cwe": {},
    }
    for cwe in sorted({case.cwe for case in cases}, key=lambda c: int(c.removeprefix("CWE-"))):
        subset = [case for case in cases if case.cwe == cwe]
        result["by_cwe"][cwe] = {
            "raw": confusion(subset, findings).as_dict(),
            "triaged": confusion(subset, kept).as_dict(),
        }
    return result


LABELS = {"true_positive", "false_positive", "unclear"}


@dataclass(frozen=True)
class Label:
    """A finding labeled by hand, from a sample drawn by tool. tool_findings is the number of
    findings of its tool in the scan, the stratum it was drawn from."""

    fingerprint: str
    tool: str
    label: str
    tool_findings: int


def read_labels(path: Path) -> list[Label]:
    """CSV columns: fingerprint, tool, label (true_positive, false_positive or unclear) and
    tool_findings. Other columns, such as the reason, are ignored."""
    labels = []
    for row in _read(path, ["fingerprint", "tool", "label", "tool_findings"]):
        if row["label"] not in LABELS:
            raise MetricError(f"{row['fingerprint']}: unknown label {row['label']!r}")
        labels.append(
            Label(row["fingerprint"], row["tool"], row["label"], int(row["tool_findings"]))
        )
    if len({label.fingerprint for label in labels}) != len(labels):
        raise MetricError("each labeled finding must appear once")
    return labels


def read_verdicts(path: Path) -> dict[str, str]:
    """CSV columns: fingerprint and verdict, one row per finding of a scan of the labeled
    commit. Fingerprints stay the same across scans of one commit, finding IDs don't."""
    verdicts: dict[str, str] = {}
    for row in _read(path, ["fingerprint", "verdict"]):
        verdict = row["verdict"].strip()
        if verdict not in VERDICTS:
            raise MetricError(f"{row['fingerprint']}: unknown verdict {verdict!r}")
        if row["fingerprint"] in verdicts:
            raise MetricError(f"{row['fingerprint']}: appears twice")
        verdicts[row["fingerprint"]] = verdict
    return verdicts


def _shares(rows: list[tuple[str, str]]) -> dict:
    """Counts and shares of (label, verdict) pairs, each finding scored on its own."""
    tp = sum(1 for label, _ in rows if label == "true_positive")
    fp = sum(1 for label, _ in rows if label == "false_positive")
    kept = sum(1 for label, v in rows if label == "true_positive" and v != "false_positive")
    left = sum(1 for label, v in rows if label == "false_positive" and v != "false_positive")
    return {
        "raw": {"tp": tp, "fp": fp, "precision": _round(_ratio(tp, tp + fp))},
        "triaged": {"tp": kept, "fp": left, "precision": _round(_ratio(kept, kept + left))},
        "false_positives_removed": _round(_ratio(fp - left, fp)),
        "true_positives_kept": _round(_ratio(kept, tp)),
    }


def per_finding_check(labels: list[Label], verdicts: dict[str, str]) -> dict:
    """The false-positive check on a labeled sample, each finding scored on its own (F4, test 3).

    A labeled true positive is kept unless its verdict is false_positive, and a labeled false
    positive is removed only when its verdict is false_positive, as in false_positive_check.
    Unclear labels are counted and left out. A labeled finding with no row in the verdicts is
    counted in without_verdict and left out: a high number means the scan isn't one of the
    labeled commit and plug-in versions. by_tool scores each tool on its own, and weighted
    estimates the shares for the whole scan: each finding counts for tool_findings divided by
    the number of scored findings of its tool, so a tool with many findings and few in the
    sample weighs as much as it does in the scan.
    """
    scored = [label for label in labels if label.fingerprint in verdicts]
    pairs = [(label.label, verdicts[label.fingerprint]) for label in scored]
    decided = [(label, verdict) for label, verdict in pairs if label != "unclear"]
    result = {
        "labeled": len(labels),
        "without_verdict": len(labels) - len(scored),
        "unclear": sum(1 for label, _ in pairs if label == "unclear"),
        "unsure": sum(1 for _, verdict in decided if verdict == "unsure"),
        "findings_without_label": len(set(verdicts) - {label.fingerprint for label in labels}),
        **_shares(decided),
        "by_tool": {},
    }
    estimate = {"tp": 0.0, "kept": 0.0, "fp": 0.0, "removed": 0.0}
    for tool in sorted({label.tool for label in scored}):
        rows = [
            (label.label, verdicts[label.fingerprint]) for label in scored if label.tool == tool
        ]
        sizes = {label.tool_findings for label in scored if label.tool == tool}
        if len(sizes) != 1:
            raise MetricError(f"{tool}: tool_findings differs between rows")
        shares = _shares([row for row in rows if row[0] != "unclear"])
        result["by_tool"][tool] = shares
        weight = sizes.pop() / len(rows)
        estimate["tp"] += weight * shares["raw"]["tp"]
        estimate["kept"] += weight * shares["triaged"]["tp"]
        estimate["fp"] += weight * shares["raw"]["fp"]
        estimate["removed"] += weight * (shares["raw"]["fp"] - shares["triaged"]["fp"])
    result["weighted"] = {
        "false_positives_removed": _round(_ratio(estimate["removed"], estimate["fp"])),
        "true_positives_kept": _round(_ratio(estimate["kept"], estimate["tp"])),
    }
    return result


def read_groups(path: Path, stratum: str | None = None) -> dict[str, str]:
    """CSV columns: finding_id, group. An empty group means the finding is on its own. With a
    stratum, only the rows whose stratum column has that value, as in the labels of T6.3."""
    columns = ["finding_id", "group"] + (["stratum"] if stratum else [])
    return {
        row["finding_id"]: row["group"].strip()
        for row in _read(path, columns)
        if stratum is None or row["stratum"] == stratum
    }


def merged_pairs(groups: dict[str, str]) -> set[frozenset[str]]:
    members: dict[str, list[str]] = {}
    for finding_id, group in groups.items():
        if group:
            members.setdefault(group, []).append(finding_id)
    return {frozenset(pair) for ids in members.values() for pair in combinations(sorted(ids), 2)}


def merge_precision_recall(
    labeled: dict[str, str], predicted: dict[str, str], sample: bool = False
) -> dict:
    """Precision and recall of merges, counted over pairs of findings (requirement F3, test 4).

    A pair is merged when both findings are in the same group. Precision is the share of merged
    pairs that the labels also merge, and recall the share of labeled pairs that were merged.

    With sample, the labels cover a sample of the scan's findings and the predicted groups may
    cover the whole scan: only pairs of two labeled findings count, so a merge with a finding
    outside the sample is neither right nor wrong. unlabeled_findings counts the predicted
    findings left out.
    """
    unlabeled = 0
    if sample:
        missing = set(labeled) - set(predicted)
        if missing:
            raise MetricError(f"{len(missing)} labeled findings have no predicted group")
        unlabeled = len(predicted) - len(labeled)
        predicted = {finding_id: predicted[finding_id] for finding_id in labeled}
    if set(labeled) != set(predicted):
        raise MetricError("the labeled and the predicted groups must cover the same findings")
    gold, merged = merged_pairs(labeled), merged_pairs(predicted)
    correct = len(gold & merged)
    extra = {"unlabeled_findings": unlabeled} if sample else {}
    return {
        **extra,
        "findings": len(labeled),
        "labeled_pairs": len(gold),
        "merged_pairs": len(merged),
        "correct_pairs": correct,
        "precision": _round(_ratio(correct, len(merged))),
        "recall": _round(_ratio(correct, len(gold))),
    }


def parse_vector(vector: str) -> tuple[str, dict[str, str]]:
    """'CVSS:3.1/AV:N/...' gives ('3', {'AV': 'N', ...}). 3.0 and 3.1 share one set of metrics."""
    prefix, _, rest = vector.strip().partition("/")
    family = {"CVSS:3.0": "3", "CVSS:3.1": "3", "CVSS:4.0": "4"}.get(prefix)
    if family is None:
        raise MetricError(f"not a CVSS 3 or 4 vector: {vector!r}")
    values = dict(part.split(":", 1) for part in rest.split("/") if ":" in part)
    missing = [name for name in CVSS_METRICS[family] if name not in values]
    if missing:
        raise MetricError(f"{vector!r} is missing base metrics {missing}")
    return family, values


def level(score: float) -> str:
    """The qualitative severity of a CVSS 3.x or 4.0 base score."""
    if not 0.0 <= score <= 10.0:
        raise MetricError(f"score out of range: {score}")
    if score == 0.0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def severity_agreement(rows: list[dict[str, str]]) -> dict:
    """The predicted CVSS against the published one (requirement F4, test 4).

    Rows have case_id, published_vector, published_score, predicted_vector and predicted_score,
    and both vectors in the same CVSS version, as the agent picks metrics in the CVE's version.
    A row with an empty predicted_vector is a CVE the agent gave no answer for: it is counted in
    no_prediction and left out of the averages.
    """
    if not rows:
        raise MetricError("no cases to score")
    answered = [row for row in rows if row["predicted_vector"].strip()]
    if not answered:
        raise MetricError("no case has a predicted vector")
    shares, errors, levels = [], [], []
    for row in answered:
        family, published = parse_vector(row["published_vector"])
        predicted_family, predicted = parse_vector(row["predicted_vector"])
        if family != predicted_family:
            raise MetricError(f"{row['case_id']}: published and predicted CVSS versions differ")
        names = CVSS_METRICS[family]
        shares.append(sum(published[name] == predicted[name] for name in names) / len(names))
        published_score, predicted_score = (
            float(row["published_score"]),
            float(row["predicted_score"]),
        )
        errors.append(abs(published_score - predicted_score))
        levels.append(level(published_score) == level(predicted_score))
    return {
        "cases": len(rows),
        "no_prediction": len(rows) - len(answered),
        "metrics_matched": _round(statistics.mean(shares)),
        "mean_score_error": _round(statistics.mean(errors)),
        "max_score_error": _round(max(errors)),
        "level_agreement": _round(sum(levels) / len(levels)),
    }


def severity_baseline(rows: list[dict[str, str]]) -> dict:
    """The analyzer's own severity against the published CVSS level (Table 5, "Is the severity
    right?"), the baseline that the severity step is compared with.

    Rows have case_id, published_score and tool_severity (error, warning, note or none), one row
    per CVE, with the severity of the most severe finding at the CVE's vulnerable location. An
    empty tool_severity is a CVE the analyzer found nothing for: it is counted in no_finding
    and not in the agreement. by_level counts, for each published level, the levels the tool
    severity mapped to.
    """
    if not rows:
        raise MetricError("no cases to score")
    agreed = answered = 0
    by_level: dict[str, dict[str, int]] = {}
    for row in rows:
        severity = row["tool_severity"].strip()
        if not severity:
            continue
        if severity not in SEVERITY_LEVELS:
            raise MetricError(f"{row['case_id']}: unknown tool severity {severity!r}")
        published, mapped = level(float(row["published_score"])), SEVERITY_LEVELS[severity]
        answered += 1
        agreed += published == mapped
        counts = by_level.setdefault(published, {})
        counts[mapped] = counts.get(mapped, 0) + 1
    return {
        "cases": len(rows),
        "no_finding": len(rows) - answered,
        "level_agreement": _round(_ratio(agreed, answered)),
        "by_level": {published: by_level[published] for published in sorted(by_level)},
    }


def read_severity_baseline(path: Path) -> list[dict[str, str]]:
    return list(_read(path, ["case_id", "published_score", "tool_severity"]))


def read_severity(path: Path) -> list[dict[str, str]]:
    columns = [
        "case_id",
        "published_vector",
        "published_score",
        "predicted_vector",
        "predicted_score",
    ]
    return list(_read(path, columns))


def cost_and_time(rows: list[dict[str, str]]) -> dict:
    """API cost and time per finding (requirements N1 and N2). Rows have finding_id, cost_usd and
    seconds. The same rows from manual triage, with a cost of 0, give the baseline time."""
    if not rows:
        raise MetricError("no findings to measure")
    try:
        costs = [Decimal(row["cost_usd"]) for row in rows]
        seconds = [float(row["seconds"]) for row in rows]
    except (InvalidOperation, ValueError) as error:
        raise MetricError(f"cost_usd and seconds must be numbers: {error}") from None
    return {
        "findings": len(rows),
        "total_cost_usd": str(sum(costs)),
        "mean_cost_usd": str(round(sum(costs) / len(costs), 6)),
        "median_cost_usd": str(statistics.median(costs)),
        "total_seconds": _round(sum(seconds)),
        "mean_seconds": _round(statistics.mean(seconds)),
        "median_seconds": _round(statistics.median(seconds)),
    }


def read_costs(path: Path) -> list[dict[str, str]]:
    return list(_read(path, ["finding_id", "cost_usd", "seconds"]))


def _read(path: Path, columns: list[str]) -> Iterable[dict[str, str]]:
    """The rows of a CSV file, or of a gzipped one when its name ends in .gz, such as the
    committed groups of T6.4."""
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        missing = [column for column in columns if column not in (reader.fieldnames or [])]
        if missing:
            raise MetricError(f"{path}: missing columns {missing}")
        yield from reader


def _ratio(part: float, whole: float) -> float | None:
    return part / whole if whole else None


def _round(value: float | None) -> float | None:
    return None if value is None else round(value, 4)
