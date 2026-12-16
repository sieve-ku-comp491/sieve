"""Grouping the labeled scans of T6.3 again, with one model in the LLM step (T6.4, #100).

A triage run groups a scan only once, and it also checks and scores every item, which the
measure of grouping doesn't need. So this module runs the steps of a triage run's grouping
outside the findings store, in the same order and with the same settings: the rule step and
text similarity with the tree-sitter lookup on the scan's checkout, then the LLM step with one
model and no second one (app.triage.run). Nothing is saved to a database, and the same findings
can be grouped once with each model.

The findings come from <app>-findings.json.gz next to the labels, the scan's findings exported
from the findings store with what the grouping steps read of each, in the order that
app.dedup.store reads them. The checkout comes from `python -m app.eval fetch`, which has the
same files as the worker's checkout of the scan. The groups go to a CSV that `python -m app.eval
metrics dedup` reads, and every LLM call to a JSON Lines file with its prompt, answer, model
version, tokens and cost (N3).
"""

import csv
import gzip
import json
from collections import Counter
from dataclasses import asdict, dataclass
from decimal import Decimal
from pathlib import Path
from typing import TextIO

from app.checkout import CheckoutReader
from app.context.functions import TreeSitterFunctionLookup
from app.dedup.groups import Group, ScanFinding, group_findings
from app.dedup.llm import LLMStep
from app.dedup.rules import RuleStep
from app.dedup.similarity import SimilarityStep
from app.eval.duplicates import LABELS_DIR
from app.llm.cache import ResponseCache
from app.llm.call_log import CallRecord
from app.llm.client import LLMClient
from app.llm.types import Attempt, LLMResponse, StopReason, Usage

FIELDS = [
    "finding_id",
    "fingerprint",
    "tool",
    "rule_id",
    "cwe",
    "message",
    "tool_severity",
    "file",
    "start_line",
    "end_line",
    "rule_description",
    "snippet",
    "language",
]

# The findings that app.dedup.store groups, in its order, with the fingerprint for joining a
# new scan of the same commit.
EXPORT = """
SELECT id::text, fingerprint, tool, rule_id, cwe, message, tool_severity, file, start_line,
    end_line, rule_description, snippet, language
FROM findings WHERE scan_id = %(scan_id)s AND NOT hidden
ORDER BY file, start_line, end_line, tool, rule_id, id
"""

COLUMNS = ["finding_id", "group", "method"]


class GroupingInputError(ValueError):
    """An export that can't be grouped as it is."""


def findings_file(app: str, folder: Path = LABELS_DIR) -> Path:
    return folder / f"{app}-findings.json.gz"


def export_findings(conninfo: str, scan_id: str, path: Path) -> int:
    """Writes the scan's findings that grouping reads to a gzipped JSON list. The file is the
    same for the same findings: keys are sorted and gzip records no time. Returns the count."""
    import psycopg

    with psycopg.connect(conninfo) as conn:
        rows = conn.execute(EXPORT, {"scan_id": scan_id}).fetchall()
    findings = [dict(zip(FIELDS, row, strict=True)) for row in rows]
    data = json.dumps(findings, sort_keys=True, ensure_ascii=False).encode("utf-8")
    path.write_bytes(gzip.compress(data, mtime=0))
    return len(findings)


def read_findings(path: Path) -> list[ScanFinding]:
    """The exported findings as the grouping steps see them."""
    rows = json.loads(gzip.decompress(path.read_bytes()))
    findings = []
    for row in rows:
        missing = [field for field in FIELDS if field not in row]
        if missing:
            raise GroupingInputError(f"{path}: {row.get('finding_id')} has no {missing}")
        findings.append(
            ScanFinding(
                finding_id=row["finding_id"],
                tool=row["tool"],
                rule_id=row["rule_id"],
                cwe=tuple(row["cwe"]),
                message=row["message"],
                tool_severity=row["tool_severity"],
                file=row["file"],
                start_line=row["start_line"],
                end_line=row["end_line"],
                rule_description=row["rule_description"],
                snippet=row["snippet"],
                language=row["language"],
            )
        )
    ids = Counter(finding.finding_id for finding in findings)
    repeated = [finding_id for finding_id, count in ids.items() if count > 1]
    if repeated:
        raise GroupingInputError(f"{path}: findings listed twice: {repeated[:5]}")
    return findings


def group(
    findings: list[ScanFinding], checkout: Path, client: LLMClient | None, model: str | None
) -> tuple[list[Group], LLMStep | None]:
    """The groups of a triage run's grouping: the rules, text similarity and, with a client
    and a model, the LLM step. Also returns the LLM step, which says how many questions it
    asked and why it stopped, if it did."""
    lookup = TreeSitterFunctionLookup(CheckoutReader(checkout))
    steps = [RuleStep(lookup), SimilarityStep(lookup)]
    ask = None
    if client is not None and model is not None:
        ask = LLMStep(client, model, None, lookup)
        steps.append(ask)
    return group_findings(findings, steps), ask


def write_groups(findings: list[ScanFinding], groups: list[Group], out: Path) -> None:
    """Every finding with its group, as python -m app.eval metrics dedup reads it, and the step
    that formed the group. Groups are numbered in the order of their first member."""
    of: dict[str, tuple[str, str]] = {}
    ordered = sorted(groups, key=lambda g: min(_order(m) for m in g.members))
    for number, found in enumerate(ordered, start=1):
        for member in found.members:
            of[member.finding_id] = (f"g{number:04d}", found.method)
    with out.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(COLUMNS)
        for finding in findings:
            writer.writerow([finding.finding_id, *of.get(finding.finding_id, ("", ""))])


def _order(finding: ScanFinding) -> tuple:
    return (finding.file, finding.start_line, finding.end_line, finding.tool, finding.rule_id)


class JsonLinesCallLog:
    """The call log in a JSON Lines file, one call per line, for runs without the findings
    store. The lines have the columns of llm_calls."""

    def __init__(self, handle: TextIO):
        self._handle = handle
        self.records: list[CallRecord] = []

    def record(self, record: CallRecord) -> None:
        self.records.append(record)
        usage = record.usage
        line = {
            "id": record.id,
            "created_at": record.created_at.isoformat(),
            "provider": record.provider,
            "model": record.model,
            "model_version": record.model_version,
            "template_name": record.template_name,
            "template_version": record.template_version,
            "messages": [{"role": m.role, "content": m.content} for m in record.messages],
            "response_text": record.response_text,
            "stop_reason": record.stop_reason,
            "raw_stop_reason": record.raw_stop_reason,
            "input_tokens": usage.input_tokens,
            "output_tokens": usage.output_tokens,
            "cache_read_tokens": usage.cache_read_tokens,
            "cache_write_tokens": usage.cache_write_tokens,
            "cost_usd": str(record.cost_usd),
            "duration_ms": record.duration_ms,
            "cached": record.cached,
            "cache_key": record.cache_key,
            "temperature": record.temperature,
            "effort": record.effort,
            "max_tokens": record.max_tokens,
            "request_id": record.request_id,
            "error": record.error,
        }
        self._handle.write(json.dumps(line, ensure_ascii=False) + "\n")
        self._handle.flush()


def replay(path: Path, cache: ResponseCache) -> int:
    """Puts the answers of a call log that JsonLinesCallLog wrote into the cache, so that a run
    asks a model only what the logged run didn't, and returns how many it put.

    As in PostgresCallStore, only complete answers with text are put. Of two with the same key,
    from two calls made at the same time, the later one is put, as the logged run's own cache
    kept it. Answers that came from the cache in the logged run are put too, because the call
    they repeat can be in another log. The tokens of each answer are those of its call, in one
    attempt of the model version that answered.
    """
    answers: dict[str, LLMResponse] = {}
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            call = json.loads(line)
            text = call["response_text"] or ""
            if call["error"] or call["stop_reason"] != "complete" or not text.strip():
                continue
            version = call["model_version"] or call["model"]
            usage = Usage(
                call["input_tokens"],
                call["output_tokens"],
                call["cache_read_tokens"],
                call["cache_write_tokens"],
            )
            answers[call["cache_key"]] = LLMResponse(
                text=text,
                model_version=version,
                stop_reason=StopReason.COMPLETE,
                raw_stop_reason=call["raw_stop_reason"],
                attempts=(Attempt(version, usage),),
                request_id=call["request_id"],
            )
    for key, response in answers.items():
        cache.put(key, response)
    return len(answers)


@dataclass
class Summary:
    """What one app's grouping did and cost."""

    app: str
    model: str | None
    findings: int
    groups: dict[str, int]
    findings_in_groups: int
    questions: int
    stopped: str | None
    calls: int
    cost_usd: str
    cost_per_finding_usd: str

    def as_dict(self) -> dict:
        return asdict(self)


def summarize(
    app: str,
    model: str | None,
    findings: list[ScanFinding],
    groups: list[Group],
    ask: LLMStep | None,
    calls: list[CallRecord],
) -> Summary:
    cost = sum((record.cost_usd for record in calls), Decimal(0))
    per_finding = cost / len(findings) if findings else Decimal(0)
    return Summary(
        app=app,
        model=model,
        findings=len(findings),
        groups=dict(sorted(Counter(g.method for g in groups).items())),
        findings_in_groups=sum(len(g.members) for g in groups),
        questions=ask.questions if ask else 0,
        stopped=ask.stopped if ask else None,
        calls=len(calls),
        cost_usd=str(cost),
        cost_per_finding_usd=f"{per_finding:.8f}",
    )
