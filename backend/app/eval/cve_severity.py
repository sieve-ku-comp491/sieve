"""Scoring the CVEs of CWE-Bench-Java with the triage's own steps (T6.4, #99, requirement F4,
test 4).

No analyzer has to find a CVE for it to be scored: each CVE becomes one triage item, made of
findings of the tool manual with the CVE's CWE as their rule, one at each method the CVE's fix
changed, in one file of the vulnerable commit. The check gives the item a verdict, as in a
triage run, and the score step chooses its CVSS v4.0 metrics, and the v3.1 metrics too when the
published vector is a CVSS 3.0 or 3.1 one. An item that the check gets no usable answer for is
left unscored, as a triage run leaves it. Each model runs alone, with no second model, as in the
triage of the Benchmarks. Nothing goes to a database: the results go to a CSV that `python -m
app.eval metrics severity` reads, and every LLM call to a JSON Lines file (N3). named_cve says
whether the model wrote the CVE's own ID in its reasoning or justifications. The item and its
code don't have the ID, so the model knows the CVE from training, or read the ID in a file it
opened with its tools.

The locations of CWE-Bench-Java are in the fix commit (docs/evaluation.md, Expected results),
so each method is found again by its name in the vulnerable commit, and of several methods with
that name, the one that starts nearest the fix commit's line. Methods in test folders are left
out, and so is a method that the vulnerable commit doesn't have because the fix added it. When
the vulnerable commit has no file at the row's path, as when a package was renamed in between,
the method is looked for in the only file outside tests with the same name, if there is one. A
row without a method keeps its lines, and a row without lines covers the whole file. The
findings of a triage item are in one file (app.context.items), so the item takes the file with
the most methods, the first such file in the dataset's order, and at most MAX_FINDINGS of its
methods.
"""

import csv
import os
import shutil
import threading
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, fields
from decimal import Decimal
from pathlib import Path, PurePosixPath

from app.adapters import AdapterRegistry, Finding, Location
from app.adapters.base import BaseSarifAdapter
from app.checkout import CheckoutReader
from app.context.functions import TreeSitterFunctionLookup, language_of
from app.context.items import ContextCollector, Repo, TriageItem
from app.eval import sources
from app.eval.expected import Expected
from app.eval.metrics import level
from app.eval.nvd import CveRow
from app.llm import BudgetExceeded, CallLog, CallRecord, LLMClient, ProviderError
from app.triage.check import FalsePositiveCheck
from app.triage.severity import SeverityScore
from app.triage.tools import AgentTools

TOOL = "manual"
MAX_FINDINGS = 10
TEST_FOLDERS = {"test", "tests"}
# The CWEs of the severity check and of the recent CVEs: a short name for each finding's message
# and MITRE's name for its rule description. Another CWE gets its ID in both.
CWE_NAMES = {
    "CWE-22": (
        "Path traversal",
        "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
    ),
    "CWE-23": ("Relative path traversal", "Relative Path Traversal"),
    "CWE-73": (
        "External control of a file name or path",
        "External Control of File Name or Path",
    ),
    "CWE-78": (
        "OS command injection",
        "Improper Neutralization of Special Elements used in an OS Command "
        "('OS Command Injection')",
    ),
    "CWE-79": (
        "Cross-site scripting",
        "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    ),
    "CWE-94": ("Code injection", "Improper Control of Generation of Code ('Code Injection')"),
}
NO_METHOD = "no method of the fix outside tests is in the vulnerable commit"
NO_VERDICT = "the check got no usable answer"
NO_SEVERITY = "the score step got no usable answer"


class ManualAdapter(BaseSarifAdapter):
    """The adapter of the CVEs' findings. Nothing in them is a secret, so it masks nothing."""

    tool = TOOL


@dataclass(frozen=True)
class Method:
    """A method that the CVE's fix changed, where the vulnerable commit has it. name is empty
    for a row that gives only lines."""

    file: str
    start_line: int
    end_line: int
    name: str

    def __str__(self) -> str:
        return f"{self.name or self.file.rsplit('/', 1)[-1]}@{self.start_line}-{self.end_line}"


@dataclass
class Result:
    """One CVE scored by one model. The predicted vector is in the published vector's CVSS
    version, as `metrics severity` compares them, and empty when there is none."""

    case_id: str
    cwe: str
    published_version: str
    published_vector: str
    published_score: str
    published_level: str
    predicted_vector: str = ""
    predicted_score: str = ""
    predicted_level: str = ""
    cvss_v4_vector: str = ""
    cvss_v4_score: str = ""
    verdict: str = ""
    file: str = ""
    methods: str = ""
    model_version: str = ""
    named_cve: bool = False
    calls: int = 0
    cost_usd: str = "0"
    seconds: str = "0"
    problem: str = ""


COLUMNS = [field.name for field in fields(Result)]
Fetch = Callable[[CveRow, Path], Path]


def is_test(path: str) -> bool:
    return any(part in TEST_FOLDERS for part in PurePosixPath(path).parts[:-1])


def locate(
    rows: Iterable[Expected], reader: CheckoutReader, lookup: TreeSitterFunctionLookup
) -> list[Method]:
    """Where the vulnerable commit has each row's method, in the rows' order, once each."""
    found: list[Method] = []
    by_name: dict[str, list[str]] | None = None
    for row in rows:
        if is_test(row.file):
            continue
        file, lines = row.file, reader.read_lines(row.file)
        if lines is None and row.method:
            if by_name is None:
                by_name = _files_by_name(reader.root)
            others = by_name.get(PurePosixPath(row.file).name, [])
            if len(others) == 1:
                file, lines = others[0], reader.read_lines(others[0])
        if lines is None:
            continue
        if row.method:
            spans = [
                span
                for span in lookup.functions(file)
                if span.name.rsplit(".", 1)[-1] == row.method
            ]
            if not spans:
                continue
            near = row.start_line or 0
            span = min(spans, key=lambda span: abs(span.start_line - near))
            method = Method(file, span.start_line, span.end_line, row.method)
        elif row.start_line:
            end = min(row.end_line or row.start_line, len(lines))
            if end < row.start_line:
                continue
            method = Method(file, row.start_line, end, "")
        else:
            method = Method(file, 1, max(1, len(lines)), "")
        if method not in found:
            found.append(method)
    return found


def _files_by_name(root: Path) -> dict[str, list[str]]:
    """The checkout's files outside tests and .git, relative to it, by file name."""
    files = defaultdict(list)
    for folder, folders, names in os.walk(root):
        folders[:] = [name for name in folders if name != ".git"]
        for name in names:
            relative = (Path(folder) / name).relative_to(root).as_posix()
            if not is_test(relative):
                files[name].append(relative)
    return files


def choose(methods: Sequence[Method]) -> list[Method]:
    """The item's methods: those in the file with the most of them, the first such file in the
    rows' order, at most MAX_FINDINGS of them in the order of their lines."""
    if not methods:
        return []
    counts = Counter(method.file for method in methods)
    most = max(counts.values())
    file = next(method.file for method in methods if counts[method.file] == most)
    chosen = sorted(
        (method for method in methods if method.file == file),
        key=lambda method: (method.start_line, method.end_line),
    )
    return chosen[:MAX_FINDINGS]


def cve_item(cve: CveRow, methods: Sequence[Method], collector: ContextCollector) -> TriageItem:
    short, name = CWE_NAMES.get(cve.cwe, (cve.cwe, cve.cwe))
    findings = [
        Finding(
            scan_id=cve.cve_id,
            run_id=cve.cve_id,
            tool=TOOL,
            tool_version="",
            rule_id=cve.cwe,
            message=f"{short} in {method.name}" if method.name else short,
            tool_severity="",
            location=Location(method.file, method.start_line, method.end_line),
            raw={},
            rule_description=name,
            cwe=[cve.cwe],
            language=language_of(method.file) or "other",
            finding_id=f"{cve.cve_id}-{number}",
        )
        for number, method in enumerate(methods, 1)
    ]
    return collector.item(cve.cve_id, findings, Repo(cve.cve_id, cve.vulnerable_commit))


def fetch_checkout(cve: CveRow, folder: Path) -> Path:
    """The CVE's repository at its vulnerable commit, without history, in
    folder/sources/<CVE ID>."""
    source = sources.Source(cve.cve_id, "target", cve.repository, "", cve.vulnerable_commit)
    return sources.fetch(source, folder)


class CostLog:
    """The call log of one model, which keeps each call's cost and can be written from several
    threads at once."""

    def __init__(self, log: CallLog):
        self._log = log
        self._lock = threading.Lock()
        self._costs: dict[str, Decimal] = {}

    def record(self, record: CallRecord) -> None:
        with self._lock:
            self._costs[record.id] = record.cost_usd
            self._log.record(record)

    def cost(self, call_ids: Iterable[str]) -> Decimal:
        with self._lock:
            return sum((self._costs.get(call_id, Decimal(0)) for call_id in call_ids), Decimal(0))


@dataclass
class ModelRun:
    """One model's part of a run: its client with its own budget, its call log and the CSV of
    its results, which already holds the CVEs it scored before."""

    model: str
    client: LLMClient
    log: CostLog
    results: Path
    done: set[str]
    stopped: str | None = None


def read_results(path: Path) -> list[Result]:
    if not path.exists():
        return []
    with path.open(encoding="utf-8", newline="") as handle:
        return [
            Result(**{**row, "named_cve": row["named_cve"] == "true", "calls": int(row["calls"])})
            for row in csv.DictReader(handle)
        ]


def score_cves(
    cves: Sequence[CveRow],
    rows: Sequence[Expected],
    runs: Sequence[ModelRun],
    folder: Path,
    workers: int = 1,
    keep: bool = False,
    fetch: Fetch = fetch_checkout,
    progress: Callable[[str], None] | None = None,
    samples: int = 1,
) -> list[str]:
    """Scores each CVE that has a published vector with each model that hasn't scored it yet,
    appending to the models' results. samples is how many answers of the score step each
    model's vector is voted from. A CVE's checkout is removed when the run is done with it,
    unless keep. A model stops at its budget or at a provider's error, and a CVE stays out
    of its results until it is scored, so the next run fetches it again and takes it up.
    Returns the CVEs whose checkout failed."""
    by_cve: dict[str, list[Expected]] = {}
    for row in rows:
        by_cve.setdefault(row.case_id, []).append(row)
    lock = threading.Lock()
    failed: list[str] = []

    def one(cve: CveRow) -> None:
        todo = [run for run in runs if cve.cve_id not in run.done and run.stopped is None]
        if not todo:
            return
        try:
            checkout = fetch(cve, folder)
        except sources.SourceError as error:
            with lock:
                failed.append(cve.cve_id)
            if progress:
                progress(f"{cve.cve_id}: checkout failed: {error}")
            return
        try:
            reader = CheckoutReader(checkout)
            lookup = TreeSitterFunctionLookup(reader)
            methods = choose(locate(by_cve.get(cve.cve_id, []), reader, lookup))
            collector = ContextCollector(
                reader, adapters=AdapterRegistry([ManualAdapter()]), lookup=lookup
            )
            item = cve_item(cve, methods, collector) if methods else None
            tools = AgentTools(reader)
            for run in todo:
                if run.stopped is not None:
                    continue
                result = _score(cve, item, methods, tools, run, samples)
                if result is None:
                    continue
                with lock:
                    _append(run.results, result)
                    run.done.add(cve.cve_id)
                if progress:
                    progress(_describe(run.model, result))
        finally:
            if not keep:
                shutil.rmtree(checkout, ignore_errors=True)

    chosen = [cve for cve in cves if cve.cvss_vector]
    if workers <= 1:
        for cve in chosen:
            one(cve)
    else:
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="cve") as pool:
            for future in [pool.submit(one, cve) for cve in chosen]:
                future.result()
    return failed


def _score(
    cve: CveRow,
    item: TriageItem | None,
    methods: Sequence[Method],
    tools: AgentTools,
    run: ModelRun,
    samples: int = 1,
) -> Result | None:
    """The model's result for the CVE, or None when the model stopped before it was scored."""
    published = float(cve.cvss_score)
    result = Result(
        case_id=cve.cve_id,
        cwe=cve.cwe,
        published_version=cve.cvss_version,
        published_vector=cve.cvss_vector,
        published_score=cve.cvss_score,
        published_level=level(published),
        file=methods[0].file if methods else "",
        methods=";".join(str(method) for method in methods),
    )
    if item is None:
        result.problem = NO_METHOD
        return result
    v31 = cve.cvss_version.startswith("3")
    check = FalsePositiveCheck(run.client, tools, [run.model])
    score = SeverityScore(run.client, tools, [run.model], cvss_v31=v31, samples=samples)
    started = time.monotonic()
    try:
        verdict = check.check(item)
        severity = score.score(item, verdict) if verdict.answered else None
    except BudgetExceeded:
        run.stopped = "budget"
        return None
    except ProviderError as error:
        run.stopped = f"provider error: {error}"
        return None
    calls = list(verdict.llm_calls) + (list(severity.llm_calls) if severity else [])
    result.seconds = f"{time.monotonic() - started:.1f}"
    result.calls = len(calls)
    result.cost_usd = str(run.log.cost(calls))
    result.verdict = verdict.verdict if verdict.answered else ""
    result.model_version = severity.model if severity else verdict.model
    said = [verdict.reasoning]
    if severity:
        for cvss in (severity.cvss_v4, severity.cvss_v31):
            said += cvss.justifications.values() if cvss else []
    result.named_cve = any(cve.cve_id in text for text in said)
    if not verdict.answered:
        result.problem = NO_VERDICT
    elif severity is None:
        result.problem = NO_SEVERITY
    else:
        predicted = severity.cvss_v31 if v31 else severity.cvss_v4
        result.predicted_vector = predicted.vector
        result.predicted_score = str(predicted.score)
        result.predicted_level = predicted.level
        result.cvss_v4_vector = severity.cvss_v4.vector
        result.cvss_v4_score = str(severity.cvss_v4.score)
    return result


def _append(path: Path, result: Result) -> None:
    new = not path.exists() or path.stat().st_size == 0
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        if new:
            writer.writeheader()
        writer.writerow({**asdict(result), "named_cve": str(result.named_cve).lower()})


def _describe(model: str, result: Result) -> str:
    if result.problem:
        return f"{result.case_id} {model}: {result.problem}"
    return (
        f"{result.case_id} {model}: {result.verdict}, {result.predicted_vector} "
        f"{result.predicted_score} {result.predicted_level}, published {result.published_score} "
        f"{result.published_level}, US${result.cost_usd}"
    )


def summarize(model: str, results: Sequence[Result], stopped: str | None) -> dict:
    """What a model's results hold so far, over every run that added to them."""
    return {
        "model": model,
        "cves": len(results),
        "predicted": sum(1 for result in results if result.predicted_vector),
        "problems": dict(sorted(Counter(r.problem for r in results if r.problem).items())),
        "verdicts": dict(sorted(Counter(r.verdict for r in results if r.verdict).items())),
        "named_cve": sum(1 for result in results if result.named_cve),
        "levels_matched": sum(
            1
            for result in results
            if result.predicted_level and result.predicted_level == result.published_level
        ),
        "calls": sum(result.calls for result in results),
        "cost_usd": str(sum((Decimal(result.cost_usd) for result in results), Decimal(0))),
        "stopped": stopped,
    }
