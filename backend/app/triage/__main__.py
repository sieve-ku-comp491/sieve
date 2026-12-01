"""python -m app.triage <scan ID>: a triage run of one scan from the command line (see --help).

It connects to DATABASE_URL and reads the scan's checkout from SIEVE_DATA_DIR/scans/<scan ID>/src
(/data by default), where the worker keeps it. The API keys come from the environment, as in
docs/llm-provider.md. The budget is US$0.02 for each finding of the scan that isn't hidden,
unless --budget gives another one. Each verdict is printed as it is decided, with its
severity, and saved with it. --workers triages that many items at a time, 32 by default and
at most 32, which takes less time for the same calls, since an item mostly waits for the API.
Each item in flight sets aside the worst case of its call in the budget, so a small --budget
fits fewer of them. On Ctrl+C the run waits for the items in flight, and says how many there
are, so their verdicts are saved. --out writes one row per
finding of the items this run decided, with the columns that python -m app.eval metrics
false-positives reads, and the fingerprint, which stays the same in a new scan of the same
commit (N6, test 2).
"""

import argparse
import csv
import os
import sys
import uuid
from decimal import Decimal, InvalidOperation
from pathlib import Path

from app.context.items import TriageItem
from app.llm.catalog import UnknownModel, load_catalog
from app.triage.check import Verdict
from app.triage.run import (
    DEFAULT_WORKERS,
    MAX_WORKERS,
    MIN_BUDGET,
    TriageResult,
    scan_budget,
    triage_scan,
)
from app.triage.severity import Severity

COLUMNS = [
    "finding_id",
    "fingerprint",
    "file",
    "cwe",
    "verdict",
    "item_id",
    "model",
    "reasoning",
    "cited_lines",
    "injection_suspected",
    "cvss_v4_vector",
    "cvss_v4_score",
    "cvss_v4_level",
    "llm_calls",
]


def main(argv: list[str] | None = None) -> int:
    catalog = load_catalog()
    parser = argparse.ArgumentParser(prog="python -m app.triage")
    parser.add_argument("scan_id", type=_scan_id)
    parser.add_argument("--budget", type=_usd, help="the run's limit in US$")
    parser.add_argument(
        "--model", default=catalog.default_model, help="the model that checks every item"
    )
    parser.add_argument("--second-model", help="the model for the items the first is unsure of")
    parser.add_argument("--effort", help="the effort every call asks for, if the model takes one")
    parser.add_argument(
        "--cvss-v31", action="store_true", help="also choose CVSS v3.1 metrics, for evaluation"
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        help=f"how many items are triaged at a time, {DEFAULT_WORKERS} by default and at most "
        f"{MAX_WORKERS}",
    )
    parser.add_argument("--out", type=Path, help="a CSV file for the verdicts")
    args = parser.parse_args(argv)

    conninfo = os.environ.get("DATABASE_URL")
    if not conninfo:
        print("DATABASE_URL is not set", file=sys.stderr)
        return 2
    models = [model for model in (args.model, args.second_model) if model]
    budget = args.budget if args.budget is not None else scan_budget(conninfo, args.scan_id)
    try:
        result = triage_scan(
            conninfo,
            args.scan_id,
            budget,
            models,
            data_dir=Path(os.environ.get("SIEVE_DATA_DIR", "/data")),
            catalog=catalog,
            effort=args.effort,
            cvss_v31=args.cvss_v31,
            workers=args.workers,
            progress=_say,
        )
    except (LookupError, ValueError, FileNotFoundError, UnknownModel) as error:
        print(error, file=sys.stderr)
        return 1
    run = result.run
    counts = {
        name: sum(1 for v in result.verdicts.values() if v.verdict == name)
        for name in ("true_positive", "false_positive", "unsure")
    }
    print(
        f"triage run {run.id}: {run.status}, {len(result.severities)} of {len(result.items)} "
        f"items triaged and saved, {len(result.decided_before)} decided before, "
        f"US${run.cost_usd} of US${run.budget_usd}"
    )
    left = len(result.verdicts) - len(result.severities)
    if left:
        unanswered = sum(1 for verdict in result.verdicts.values() if not verdict.answered)
        print(
            f"  {left} checked but not saved, left for the next run: {unanswered} without a "
            f"usable answer, {left - unanswered} without a severity"
        )
    print("  " + ", ".join(f"{name} {count}" for name, count in counts.items()))
    if run.error:
        print(f"  {run.error}", file=sys.stderr)
    if args.out is not None:
        rows = write_verdicts(result, args.out)
        print(f"{rows} findings written to {args.out}")
    return 0 if run.status == "finished" else 1


def write_verdicts(result: TriageResult, path: Path) -> int:
    """One row per finding of each checked item. Returns the number of rows."""
    rows = 0
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, COLUMNS, lineterminator="\n")
        writer.writeheader()
        for item in result.items:
            verdict = result.verdicts.get(item.item_id)
            severity = result.severities.get(item.item_id)
            if verdict is None or severity is None:
                continue
            for finding in item.findings:
                writer.writerow(
                    {
                        "finding_id": finding.finding_id,
                        "fingerprint": finding.fingerprint,
                        "file": finding.location.file,
                        "cwe": ";".join(finding.cwe),
                        "verdict": verdict.verdict,
                        "item_id": item.item_id,
                        "model": verdict.model,
                        "reasoning": verdict.reasoning,
                        "cited_lines": ";".join(
                            f"{c.file}:{c.start_line}-{c.end_line}" for c in verdict.cited_lines
                        ),
                        "injection_suspected": str(verdict.injection_suspected).lower(),
                        "cvss_v4_vector": severity.cvss_v4.vector,
                        "cvss_v4_score": severity.cvss_v4.score,
                        "cvss_v4_level": severity.cvss_v4.level,
                        "llm_calls": ";".join([*verdict.llm_calls, *severity.llm_calls]),
                    }
                )
                rows += 1
    return rows


def _say(item: TriageItem, verdict: Verdict, severity: Severity | None) -> None:
    first = item.findings[0]
    where = f"{first.location.file}:{first.location.start_line}"
    flag = ", instructions to an AI in the code" if verdict.injection_suspected else ""
    scored = f"{severity.cvss_v4.score:4} {severity.cvss_v4.level:8}" if severity else "not scored"
    print(
        f"{verdict.verdict:15} {scored} {where} {first.rule_id} "
        f"({len(item.findings)} findings{flag})",
        flush=True,
    )


def _scan_id(value: str) -> str:
    try:
        return str(uuid.UUID(value))
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a scan ID: {value}") from None


def _usd(value: str) -> Decimal:
    try:
        amount = Decimal(value)
    except InvalidOperation:
        raise argparse.ArgumentTypeError(f"not an amount in US$: {value}") from None
    if not amount.is_finite() or amount < MIN_BUDGET:
        raise argparse.ArgumentTypeError(f"the budget is at least US${MIN_BUDGET}, not {value}")
    return amount


if __name__ == "__main__":
    sys.exit(main())
