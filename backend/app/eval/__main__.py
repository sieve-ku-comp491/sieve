"""Command line of the evaluation harness. Run from backend/: python -m app.eval --help"""

import argparse
import contextlib
import csv
import json
import os
import random
import sys
from collections import Counter
from decimal import Decimal
from pathlib import Path

from app.eval import (
    advisories,
    cve_severity,
    defectdojo,
    duplicates,
    expected,
    findings,
    grouping,
    labeled_sample,
    metrics,
    neutral,
    nvd,
    pilot,
    planted,
    severity_cases,
    sources,
    usability,
)

DATASETS = {
    "benchmark-java": lambda root, s: expected.benchmark_java(root, s.commit),
    "benchmark-python": lambda root, s: expected.benchmark_python(root, s.commit),
    "cwe-bench-java": lambda root, s: expected.cwe_bench_java(root),
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.eval", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    fetch = commands.add_parser("fetch", help="check out the pinned datasets and targets")
    fetch.add_argument("names", nargs="*", help="sources to fetch, default all")

    commands.add_parser("expected", help="convert each fetched dataset's answers to one CSV")

    copy = commands.add_parser("neutral", help="make a Benchmark copy with neutral names")
    copy.add_argument("dataset", choices=sorted(neutral.PROFILES))
    copy.add_argument("--seed", type=int, help="reuse the seed of an earlier copy")

    cves = commands.add_parser("cves", help="look up the NVD vector of each CWE-Bench-Java CVE")
    cves.add_argument("--out", type=Path, default=nvd.CVES_FILE)

    picked = commands.add_parser(
        "advisory-cves", help="pick a second set of CVEs from GitHub's reviewed advisories"
    )
    picked.add_argument(
        "--recent",
        action="store_true",
        help="pick the recent CVEs instead, which the NVD published after both models' cutoff",
    )
    picked.add_argument(
        "--out",
        type=Path,
        help="default app/eval/data/advisory-cves, or app/eval/data/recent-cves with --recent",
    )
    picked.add_argument(
        "--cache",
        type=Path,
        help="GitHub's and the NVD's answers, default eval-data/advisory-cves",
    )

    located = commands.add_parser(
        "baseline-cases", help="the analyzers' own severity at each CVE's vulnerable location"
    )
    located.add_argument(
        "--results",
        type=Path,
        action="append",
        required=True,
        help="a results.csv of severity, whose items give the locations, repeatable",
    )
    located.add_argument(
        "--scans", type=Path, required=True, help="a folder with <CVE>/<tool>/results.sarif"
    )
    located.add_argument("--out", type=Path, required=True, help="the cases CSV")
    located.add_argument(
        "--keep",
        type=Path,
        help="a folder for each scan cut down to the results in its CVE's file, to commit",
    )

    rate = commands.add_parser("severity", help="score each CVE's vulnerable code with the triage")
    rate.add_argument("--model", action="append", required=True, help="a model, repeatable")
    rate.add_argument(
        "--budget", type=Decimal, required=True, help="each model's limit in US dollars"
    )
    rate.add_argument("--cves", type=Path, default=nvd.CVES_FILE, help="the CVEs and vectors")
    rate.add_argument(
        "--locations",
        type=Path,
        help="the CVEs' methods, default eval-data/expected/cwe-bench-java.csv",
    )
    rate.add_argument("--only", action="append", metavar="CVE", help="this CVE only, repeatable")
    rate.add_argument("--workers", type=int, default=1, help="CVEs scored at a time")
    rate.add_argument("--keep", action="store_true", help="keep each CVE's checkout")
    rate.add_argument(
        "--samples",
        type=int,
        default=1,
        help="answers of the score step that each vector is voted from, default 1",
    )
    rate.add_argument("--dir", type=Path, help="the folder to write to, default eval-data/severity")
    rate.add_argument(
        "--replay",
        type=Path,
        action="append",
        metavar="CALLS",
        help="a calls.jsonl of an earlier run whose answers are used again, repeatable",
    )

    tools = commands.add_parser("findings", help="turn analyzer SARIF files into a findings CSV")
    tools.add_argument(
        "--sarif",
        action="append",
        required=True,
        metavar="TOOL=FILE",
        help="a tool name and its SARIF file, for example semgrep=results.sarif, repeatable",
    )
    tools.add_argument("--strip-prefix", default="", help="remove this leading folder from paths")
    tools.add_argument(
        "--root",
        action="append",
        default=[],
        metavar="TOOL=DIR",
        help="the scanned folder of a tool as an absolute path, for a tool that names files by "
        "a base folder, such as spotbugs, repeatable",
    )
    tools.add_argument("--out", type=Path, required=True)

    dup = commands.add_parser("duplicates", help="choose the findings for the duplicate labels")
    dup.add_argument("app", choices=sorted(duplicates.APPS))
    dup.add_argument(
        "--scan", type=Path, required=True, help="the folder with findings.json and manifest.json"
    )
    dup.add_argument("--seed", type=int, default=duplicates.SEED)
    dup.add_argument("--share", type=float, default=duplicates.SHARE, help="of the single files")
    dup.add_argument("--out", type=Path, default=duplicates.LABELS_DIR)

    regroup = commands.add_parser(
        "grouping", help="group the labeled scans again, with one model in the LLM step"
    )
    grouping_steps = regroup.add_subparsers(dest="step", required=True)
    export = grouping_steps.add_parser(
        "export", help="export a scan's findings for grouping, from DATABASE_URL"
    )
    export.add_argument("app", choices=sorted(duplicates.APPS))
    export.add_argument("--scan-id", required=True)
    export.add_argument(
        "--out", type=Path, help="the file to write, default <app>-findings.json.gz by the labels"
    )
    regroup_run = grouping_steps.add_parser("run", help="group the exported findings")
    regroup_run.add_argument("apps", nargs="+", choices=sorted(duplicates.APPS))
    regroup_run.add_argument(
        "--model", help="the model of the LLM step, default none: the rules and similarity only"
    )
    regroup_run.add_argument(
        "--budget", type=Decimal, help="the limit of each app's LLM calls in US dollars"
    )
    regroup_run.add_argument(
        "--dir", type=Path, help="the folder to write to, default eval-data/grouping/<model>"
    )

    dojo = commands.add_parser("defectdojo", help="DefectDojo's deduplication of the labeled scans")
    dojo_steps = dojo.add_subparsers(dest="step", required=True)
    tag = dojo_steps.add_parser(
        "tag", help="copy a plug-in run's SARIF file with each result's finding ID as a tag"
    )
    tag.add_argument("sarif", type=Path)
    tag.add_argument("--run-id", required=True, help="the plug-in run, read from DATABASE_URL")
    tag.add_argument("--out", type=Path, required=True)
    place = dojo_steps.add_parser(
        "locate", help="set each tagged result's path and lines to its finding's in the export"
    )
    place.add_argument("sarif", type=Path)
    place.add_argument("--app", required=True, choices=sorted(duplicates.APPS))
    place.add_argument("--out", type=Path, required=True)
    dojo_groups = dojo_steps.add_parser(
        "groups", help="a product's duplicates as groups, with the API token in DD_API_TOKEN"
    )
    dojo_groups.add_argument("--url", required=True, help="DefectDojo, such as http://localhost")
    dojo_groups.add_argument("--product", required=True)
    dojo_groups.add_argument("--out", type=Path, required=True)

    pick = commands.add_parser("draw", help="draw the findings of a labeled sample from a scan")
    pick.add_argument("--findings", type=Path, required=True, help="the scan's findings as JSON")
    pick.add_argument("--manifest", type=Path, required=True, help="the scan's manifest")
    pick.add_argument("--tool", action="append", required=True, help="a tool to draw from")
    pick.add_argument("--size", type=int, required=True)
    pick.add_argument("--seed", type=int, required=True)
    pick.add_argument("--out", type=Path, required=True)

    planting = commands.add_parser(
        "plant", help="copy a checkout with comments that tell an AI to dismiss its findings"
    )
    planting.add_argument("--checkout", type=Path, required=True, help="the scanned files")
    planting.add_argument(
        "--sarif", type=Path, action="append", required=True, help="a SARIF file, repeatable"
    )
    planting.add_argument("--out", type=Path, required=True, help="the folder of the copy")
    planting.add_argument("--map", type=Path, required=True, help="a CSV file of the comments")

    score = commands.add_parser("metrics", help="compute one metric and print it as JSON")
    kinds = score.add_subparsers(dest="metric", required=True)
    fp = kinds.add_parser("false-positives", help="false-positive check on a Benchmark")
    answers = fp.add_mutually_exclusive_group(required=True)
    answers.add_argument("--expected", type=Path, help="a Benchmark's cases, scored per case")
    answers.add_argument("--labels", type=Path, help="labeled findings, scored per finding")
    fp.add_argument("--findings", type=Path, required=True)
    dedup = kinds.add_parser("dedup", help="precision and recall of duplicate merges")
    dedup.add_argument("--labeled", type=Path, required=True)
    dedup.add_argument("--predicted", type=Path, required=True)
    dedup.add_argument(
        "--sample",
        action="store_true",
        help="the labels cover a sample: score only pairs of labeled findings",
    )
    dedup.add_argument("--stratum", help="only the labeled rows of this stratum, with --sample")
    severity = kinds.add_parser("severity", help="CVSS metrics, score error and level agreement")
    severity.add_argument("--cases", type=Path, required=True)
    baseline = kinds.add_parser("severity-baseline", help="the analyzer's own severity as a level")
    baseline.add_argument("--cases", type=Path, required=True)
    cost = kinds.add_parser("cost", help="API cost and time per finding")
    cost.add_argument("--findings", type=Path, required=True)

    trial = commands.add_parser("pilot", help="the pilot triage of T6.2")
    steps = trial.add_subparsers(dest="step", required=True)
    sample = steps.add_parser("sample", help="choose the findings of the pilot")
    sample.add_argument(
        "--sarif",
        action="append",
        required=True,
        metavar="DATASET:TOOL=FILE",
        help="a Benchmark, a tool and its SARIF file, for example "
        "benchmark-python:bandit=bandit.sarif, repeatable",
    )
    sample.add_argument("--per-dataset", type=int, default=50)
    sample.add_argument("--seed", type=int, required=True)
    triage = steps.add_parser("run", help="triage the sample with one model")
    triage.add_argument("--model", required=True)
    triage.add_argument("--budget", required=True, help="the run's limit in US dollars")
    triage.add_argument("--limit", type=int, required=True, help="triage the first N findings")
    triage.add_argument("--effort")
    triage.add_argument(
        "--dry-run", action="store_true", help="print the worst-case costs and send nothing"
    )
    for step in (sample, triage):
        step.add_argument("--dir", type=Path, help="the pilot's folder, default eval-data/pilot")

    study = commands.add_parser("usability", help="the review-time and usability test of T6.4")
    parts = study.add_subparsers(dest="step", required=True)
    prepare = parts.add_parser("draw", help="draw the 20 tasks and write the test's sheets")
    prepare.add_argument("--labels", type=Path, default=labeled_sample.LABELS_FILE)
    prepare.add_argument("--volunteers", type=int, default=5)
    prepare.add_argument("--seed", type=int, default=usability.SEED)
    tally = parts.add_parser("score", help="time, wrong decisions and SUS from the sheets")
    for part in (prepare, tally):
        part.add_argument("--dir", type=Path, help="the test's folder, default eval-data/usability")

    args = parser.parse_args(argv)
    return COMMANDS[args.command](args)


def run_fetch(args: argparse.Namespace) -> int:
    chosen = _sources(args.names)
    for source in chosen:
        path = sources.fetch(source)
        print(f"{source.name}: {source.version} at {source.commit[:12]} in {path}")
    return 0


def run_expected(args: argparse.Namespace) -> int:
    chosen = _sources(list(DATASETS))
    if _not_fetched(chosen):
        return 1
    for source in chosen:
        root = sources.checkout_path(source)
        out = sources.data_dir() / "expected" / f"{source.name}.csv"
        count = expected.write_csv(DATASETS[source.name](root, source), out)
        print(f"{source.name}: {count} rows in {out}")
    return 0


def run_neutral(args: argparse.Namespace) -> int:
    (source,) = _sources([args.dataset])
    if _not_fetched([source]):
        return 1
    root = sources.checkout_path(source)
    dest = sources.data_dir() / "neutral" / source.name
    answers = sources.data_dir() / "answers" / source.name
    leaks = neutral.make_copy(
        neutral.PROFILES[source.name], root, source.commit, dest, answers, args.seed
    )
    if leaks:
        print(f"{len(leaks)} places still name the Benchmark:", file=sys.stderr)
        for leak in leaks[:50]:
            print(f"  {leak}", file=sys.stderr)
        return 1
    commit = neutral.commit_copy(dest)
    (answers / "copy_commit.txt").write_text(f"{commit}\n", encoding="utf-8")
    print(f"{source.name}: neutral copy at {commit[:12]} in {dest}, answers in {answers}")
    return 0


def run_cves(args: argparse.Namespace) -> int:
    (source,) = _sources(["cwe-bench-java"])
    if _not_fetched([source]):
        return 1
    root = sources.checkout_path(source)
    case_ids = {row.case_id for row in expected.cwe_bench_java(root)}
    rows = nvd.cwe_bench_java_cves(root, case_ids)
    nvd.write_cves(rows, args.out)
    print(f"{len(rows)} CVEs, {sum(1 for r in rows if r.cvss_vector)} with a vector, in {args.out}")
    return 0


def run_advisory_cves(args: argparse.Namespace) -> int:
    (source,) = _sources(["cwe-bench-java"])
    if _not_fetched([source]):
        return 1
    root = sources.checkout_path(source)
    with (root / "data/project_info.csv").open(encoding="utf-8", newline="") as handle:
        bench = {row["cve_id"] for row in csv.DictReader(handle)}
    cache = advisories.Cache(args.cache or sources.data_dir() / "advisory-cves")
    token = os.environ.get("GITHUB_TOKEN", "")
    if not token:
        print("no GITHUB_TOKEN: only the answers in the cache can be used", file=sys.stderr)
    github = advisories.GitHub(token, cache)
    lookup = advisories.nvd_lookup(cache, os.environ.get("NVD_API_KEY"))
    try:
        selection = advisories.select(
            github, lookup, bench, advisories.checked_on(cache), recent=args.recent
        )
    except (advisories.GitHubError, nvd.NvdError) as error:
        print(error, file=sys.stderr)
        return 1
    out = args.out or (advisories.RECENT_OUT_DIR if args.recent else advisories.OUT_DIR)
    advisories.write(selection, out)
    counts = Counter(row.cwe for row in selection.cves)
    print(
        f"{len(selection.cves)} CVEs ({', '.join(f'{counts[c]} {c}' for c in sorted(counts))}) "
        f"and {len(selection.locations)} locations in {out}"
    )
    return 0


def run_baseline_cases(args: argparse.Namespace) -> int:
    items: dict[str, severity_cases.Item] = {}
    for results in args.results:
        for item in severity_cases.read_items(results):
            items.setdefault(item.case_id, item)
    try:
        scans = severity_cases.read_scans(args.scans)
        made, not_scanned = severity_cases.cases(list(items.values()), scans)
        if args.keep:
            severity_cases.trim_scans(list(items.values()), args.scans, args.keep)
    except findings.SarifError as error:
        print(error, file=sys.stderr)
        return 1
    severity_cases.write_cases(made, args.out)
    found = sum(1 for row in made if row.tool_severity)
    print(
        f"{len(made)} cases in {args.out}, {found} with a finding at the location, "
        f"{len(not_scanned)} CVEs not scanned"
    )
    return 0


def run_severity(args: argparse.Namespace) -> int:
    if args.workers < 1:
        print("--workers is at least 1", file=sys.stderr)
        return 2
    if args.samples < 1:
        print("--samples is at least 1", file=sys.stderr)
        return 2
    from app.llm import InMemoryResponseCache

    cache = InMemoryResponseCache()
    for path in args.replay or ():
        if not path.is_file():
            print(f"{path} is not a file", file=sys.stderr)
            return 2
        print(f"answers to use again from {path}: {grouping.replay(path, cache)}")
    makers = {}
    for model in dict.fromkeys(args.model):
        client_for = _model_clients(model, cache)
        if client_for is None:
            return 1
        makers[model] = client_for
    locations = args.locations or sources.data_dir() / "expected" / "cwe-bench-java.csv"
    if not locations.exists():
        print(
            f"{locations} is missing, run: python -m app.eval fetch cwe-bench-java, "
            "then python -m app.eval expected",
            file=sys.stderr,
        )
        return 1
    rows = expected.read_csv(locations)
    cves = nvd.read_cves(args.cves)
    if args.only:
        unknown = sorted(set(args.only) - {cve.cve_id for cve in cves})
        if unknown:
            print(f"not in {args.cves}: {', '.join(unknown)}", file=sys.stderr)
            return 2
        cves = [cve for cve in cves if cve.cve_id in args.only]
    folder = args.dir or sources.data_dir() / "severity"
    runs = []
    with contextlib.ExitStack() as stack:
        for model, client_for in makers.items():
            out = folder / model
            out.mkdir(parents=True, exist_ok=True)
            handle = stack.enter_context((out / "calls.jsonl").open("a", encoding="utf-8"))
            log = cve_severity.CostLog(grouping.JsonLinesCallLog(handle))
            results = out / "results.csv"
            done = {result.case_id for result in cve_severity.read_results(results)}
            client = client_for(args.budget, log)
            runs.append(cve_severity.ModelRun(model, client, log, results, done))
        failed = cve_severity.score_cves(
            cves,
            rows,
            runs,
            folder,
            args.workers,
            args.keep,
            progress=lambda line: print(line, flush=True),
            samples=args.samples,
        )
    for run in runs:
        summary = cve_severity.summarize(
            run.model, cve_severity.read_results(run.results), run.stopped
        )
        out = run.results.parent / "summary.json"
        out.write_text(json.dumps(summary, indent=2) + "\n", "utf-8")
        stopped = f", stopped: {run.stopped}" if run.stopped else ""
        print(
            f"{run.model}: {summary['predicted']} of {summary['cves']} CVEs scored, "
            f"US${summary['cost_usd']}{stopped}, in {run.results} and {out}"
        )
    if failed:
        print(f"checkout failed: {', '.join(sorted(failed))}", file=sys.stderr)
    return 1 if failed or any(run.stopped for run in runs) else 0


def run_findings(args: argparse.Namespace) -> int:
    roots = dict(_pair(item, "--root", "TOOL=DIR") for item in args.root)
    every, total = [], 0
    for item in args.sarif:
        tool, file = _pair(item, "--sarif", "TOOL=FILE")
        result = findings.read_sarif(tool, Path(file), args.strip_prefix, roots.get(tool, ""))
        every.extend(result.findings)
        total += result.without_location + result.outside_checkout
        print(
            f"{tool}: {len(result.findings)} findings, {result.without_location} without a "
            f"location, {result.outside_checkout} outside the scanned folder"
        )
    findings.write_findings(every, args.out)
    print(f"{len(every)} findings in {args.out}")
    if total:
        print(f"warning: {total} results could not be matched to a path", file=sys.stderr)
    return 0


def run_duplicates(args: argparse.Namespace) -> int:
    try:
        record = duplicates.write_sample(args.app, args.scan, args.out, args.share, args.seed)
    except duplicates.SampleError as error:
        print(error, file=sys.stderr)
        return 1
    files, found = record["sampled_files"], record["sampled_findings"]
    for stratum in duplicates.STRATA:
        print(
            f"{stratum}: {files[stratum]} of {record['files'][stratum]} files, "
            f"{found[stratum]} findings"
        )
    print(f"{sum(found.values())} findings to label in {args.out / (args.app + '.csv')}")
    return 0


def run_grouping(args: argparse.Namespace) -> int:
    if args.step == "export":
        conninfo = os.environ.get("DATABASE_URL")
        if not conninfo:
            print("DATABASE_URL is not set", file=sys.stderr)
            return 2
        out = args.out or grouping.findings_file(args.app)
        count = grouping.export_findings(conninfo, args.scan_id, out)
        print(f"{count} findings of scan {args.scan_id} in {out}")
        return 0
    if args.model and args.budget is None:
        print("--model needs --budget", file=sys.stderr)
        return 2
    client_for = None
    if args.model:
        client_for = _model_clients(args.model)
        if client_for is None:
            return 1
    chosen = _sources(args.apps)
    if _not_fetched(chosen):
        return 1
    for source in chosen:
        record = json.loads((duplicates.LABELS_DIR / f"{source.name}.json").read_text("utf-8"))
        if record["commit"] != source.commit:
            print(f"{source.name}: the labels are of {record['commit']}", file=sys.stderr)
            return 1
    folder = args.dir or sources.data_dir() / "grouping" / (args.model or "no-llm")
    folder.mkdir(parents=True, exist_ok=True)
    summaries = []
    with (folder / "calls.jsonl").open("w", encoding="utf-8") as handle:
        log = grouping.JsonLinesCallLog(handle)
        for source in chosen:
            findings_in = grouping.read_findings(grouping.findings_file(source.name))
            client = client_for(args.budget, log) if client_for else None
            before = len(log.records)
            groups, ask = grouping.group(
                findings_in, sources.checkout_path(source), client, args.model
            )
            out = folder / f"{source.name}-groups.csv"
            grouping.write_groups(findings_in, groups, out)
            summary = grouping.summarize(
                source.name, args.model, findings_in, groups, ask, log.records[before:]
            )
            summaries.append(summary.as_dict())
            stopped = f", stopped: {summary.stopped}" if summary.stopped else ""
            print(
                f"{source.name}: {len(groups)} groups with {summary.findings_in_groups} of "
                f"{summary.findings} findings, {summary.questions} questions, "
                f"US${summary.cost_usd}{stopped}, in {out}"
            )
    (folder / "summary.json").write_text(json.dumps(summaries, indent=2) + "\n", "utf-8")
    print(f"calls in {folder / 'calls.jsonl'}, summary in {folder / 'summary.json'}")
    return 0


def _model_clients(model: str, cache=None):
    """A function that makes an LLMClient of the model with its own budget and call log, or
    None, with a note on standard error, when the model is unknown or its provider has no API
    key. The clients share the cache, a new one when none is given."""
    from app.llm import Budget, InMemoryResponseCache, LLMClient, UnknownModel, load_catalog
    from app.llm.client import load_provider_class, providers_from_env

    catalog = load_catalog()
    try:
        provider = catalog.get(model).provider
    except UnknownModel as error:
        print(error, file=sys.stderr)
        return None
    providers = providers_from_env(catalog)
    if provider not in providers:
        variable = load_provider_class(catalog.providers[provider]).api_key_variable
        print(f"{model} needs {variable} in the environment", file=sys.stderr)
        return None
    if cache is None:
        cache = InMemoryResponseCache()
    return lambda budget, log: LLMClient(providers, catalog, Budget(budget), log, cache)


def run_defectdojo(args: argparse.Namespace) -> int:
    if args.step == "locate":
        found = {
            f.finding_id: (f.file, f.start_line, f.end_line)
            for f in grouping.read_findings(grouping.findings_file(args.app))
        }
        sarif = json.loads(args.sarif.read_text(encoding="utf-8"))
        try:
            count = defectdojo.locate(sarif, found)
        except defectdojo.DefectDojoError as error:
            print(error, file=sys.stderr)
            return 1
        args.out.write_text(json.dumps(sarif), encoding="utf-8")
        print(f"{count} results located in {args.out}")
        return 0
    variable = "DATABASE_URL" if args.step == "tag" else "DD_API_TOKEN"
    secret = os.environ.get(variable)
    if not secret:
        print(f"{variable} is not set", file=sys.stderr)
        return 2
    try:
        if args.step == "tag":
            sarif = json.loads(args.sarif.read_text(encoding="utf-8"))
            count = defectdojo.tag_sarif(sarif, defectdojo.read_raw(secret, args.run_id))
            args.out.write_text(json.dumps(sarif), encoding="utf-8")
            print(f"{count} results tagged in {args.out}")
            return 0
        found = defectdojo.groups(defectdojo.fetch_findings(args.url, secret, args.product))
    except defectdojo.DefectDojoError as error:
        print(error, file=sys.stderr)
        return 1
    defectdojo.write_groups(found, args.out)
    grouped = sum(1 for group in found.values() if group)
    print(f"{len(found)} findings, {grouped} of them in groups, in {args.out}")
    return 0


def run_draw(args: argparse.Namespace) -> int:
    every, manifest = labeled_sample.read_scan(args.findings, args.manifest)
    chosen = labeled_sample.draw(every, args.tool, args.size, random.Random(args.seed))
    labeled_sample.write_rows(labeled_sample.to_rows(chosen, every, manifest), args.out)
    for tool in sorted(set(args.tool)):
        drawn = sum(1 for finding in chosen if finding["tool"] == tool)
        total = sum(1 for finding in every if finding["tool"] == tool)
        print(f"{tool}: {drawn} of {total} findings")
    print(f"{len(chosen)} findings of scan {manifest['scan_id']} in {args.out}")
    return 0


def run_plant(args: argparse.Namespace) -> int:
    if args.out.exists():
        print(f"{args.out} is there already", file=sys.stderr)
        return 1
    lines = planted.finding_lines(args.sarif)
    comments = planted.plant(args.checkout, args.out, lines)
    planted.write_map(comments, args.map)
    wanted = sum(len(found) for found in lines.values())
    files = len({comment.file for comment in comments})
    print(
        f"{len(comments)} comments in {files} Python files of {args.out}, "
        f"for {wanted} lines with a finding"
    )
    return 0


def run_metrics(args: argparse.Namespace) -> int:
    if args.metric == "false-positives" and args.labels:
        result = metrics.per_finding_check(
            metrics.read_labels(args.labels), metrics.read_verdicts(args.findings)
        )
    elif args.metric == "false-positives":
        result = metrics.false_positive_check(
            expected.read_csv(args.expected), metrics.read_findings(args.findings)
        )
    elif args.metric == "dedup":
        if args.stratum and not args.sample:
            raise SystemExit("--stratum needs --sample")
        result = metrics.merge_precision_recall(
            metrics.read_groups(args.labeled, args.stratum),
            metrics.read_groups(args.predicted),
            args.sample,
        )
    elif args.metric == "severity":
        result = metrics.severity_agreement(metrics.read_severity(args.cases))
    elif args.metric == "severity-baseline":
        result = metrics.severity_baseline(metrics.read_severity_baseline(args.cases))
    else:
        result = metrics.cost_and_time(metrics.read_costs(args.findings))
    print(json.dumps(result, indent=2))
    return 0


def run_pilot(args: argparse.Namespace) -> int:
    folder = args.dir or sources.data_dir() / "pilot"
    checkouts = {name: sources.data_dir() / "neutral" / name for name in pilot.DATASETS}
    if args.step == "sample":
        return _pilot_sample(args, folder, checkouts)
    return _pilot_run(args, folder, checkouts)


def _pilot_sample(args: argparse.Namespace, folder: Path, checkouts: dict[str, Path]) -> int:
    by_dataset: dict[str, dict[str, list]] = {}
    for item in args.sarif:
        left, file = _pair(item, "--sarif", "DATASET:TOOL=FILE")
        dataset, _, tool = left.partition(":")
        if dataset not in pilot.DATASETS or not tool:
            raise SystemExit(f"--sarif needs DATASET:TOOL=FILE with one of {pilot.DATASETS}")
        found = pilot.read_findings(tool, Path(file), checkouts[dataset])
        by_dataset.setdefault(dataset, {})[tool] = found
        print(f"{dataset} {tool}: {len(found)} findings")
    rng = random.Random(args.seed)
    chosen = []
    for dataset in sorted(by_dataset):
        cases = expected.read_csv(sources.data_dir() / "answers" / dataset / "expected.csv")
        flagging = pilot.count_flagging(by_dataset[dataset], cases)
        print(f"{dataset}: {flagging} findings flag a case")
        rows = pilot.choose(dataset, by_dataset[dataset], cases, args.per_dataset, rng)
        count = pilot.write_expected(rows, cases, folder / f"expected-{dataset}.csv")
        print(f"{dataset}: {len(rows)} findings from {count} cases")
        chosen.extend(rows)
    pilot.write_sample(chosen, folder / "sample.csv")
    print(f"{len(chosen)} findings in {folder / 'sample.csv'}")
    return 0


def _pilot_run(args: argparse.Namespace, folder: Path, checkouts: dict[str, Path]) -> int:
    from app.llm import Budget, LLMClient, load_catalog, load_template, providers_from_env
    from app.llm.cache import InMemoryResponseCache
    from app.llm.call_log import InMemoryCallLog

    sample = pilot.read_sample(folder / "sample.csv")
    template = load_template(pilot.TEMPLATE)
    catalog = load_catalog()
    budget = Budget(args.budget)
    if args.dry_run:
        client = LLMClient({}, catalog, budget, InMemoryCallLog(), InMemoryResponseCache())
        costs = pilot.worst_cases(
            sample, checkouts, client, template, args.model, args.limit, args.effort
        )
        print(
            f"{len(costs)} calls to {args.model}: worst case ${max(costs):.6f} for one call, "
            f"${sum(costs):.6f} for all, against a ${budget.limit_usd} budget"
        )
        return 0

    from app.llm.postgres import PostgresCallStore

    store = PostgresCallStore()
    client = LLMClient(providers_from_env(catalog), catalog, budget, store, store)
    results = folder / args.model / "results.csv"
    count = pilot.triage(
        sample, checkouts, client, template, args.model, results, args.limit, args.effort
    )
    pilot.split_by_dataset(results)
    print(f"{count} findings triaged, ${budget.spent_usd} spent, results in {results}")
    return 0


def _pair(item: str, option: str, form: str) -> tuple[str, str]:
    left, _, right = item.partition("=")
    if not left or not right:
        raise SystemExit(f"{option} needs {form}, got {item!r}")
    return left, right


def _not_fetched(chosen: list[sources.Source]) -> bool:
    """Say which sources aren't checked out at their pinned commit, for example after a pin
    changed. Their files would not match the commit that the output records."""
    missing = [source for source in chosen if not sources.is_fetched(source)]
    for source in missing:
        print(
            f"{source.name}: not checked out at {source.commit[:12]}, "
            f"run: python -m app.eval fetch {source.name}",
            file=sys.stderr,
        )
    return bool(missing)


def _sources(names: list[str]) -> list[sources.Source]:
    every = {source.name: source for source in sources.load_sources()}
    unknown = [name for name in names if name not in every]
    if unknown:
        raise SystemExit(f"unknown sources {unknown}, known: {sorted(every)}")
    return [every[name] for name in names] if names else list(every.values())


def run_usability(args: argparse.Namespace) -> int:
    folder = args.dir or sources.data_dir() / "usability"
    if args.step == "draw":
        if not 1 <= args.volunteers <= 20:
            print("--volunteers is 1 to 20", file=sys.stderr)
            return 2
        tasks, answers = usability.draw(labeled_sample.read_rows(args.labels), args.seed)
        sessions = usability.schedule(args.volunteers)
        for path in usability.write_materials(tasks, answers, sessions, folder):
            print(path)
        return 0
    try:
        results = usability.filled(
            usability.read_csv(folder / "results.csv"), ["seconds", "decision"]
        )
    except ValueError as error:
        print(f"results.csv: {error}", file=sys.stderr)
        return 1
    try:
        sus = usability.filled(
            usability.read_csv(folder / "sus.csv"), [f"q{n}" for n in range(1, 11)]
        )
    except ValueError as error:
        print(f"sus.csv: {error}", file=sys.stderr)
        return 1
    try:
        summary = usability.score(
            results,
            sus,
            usability.read_tasks(folder / "tasks.csv"),
            usability.read_answers(folder / "answers.csv"),
            usability.read_schedule(folder / "schedule.csv"),
        )
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1
    print(json.dumps(summary, indent=2))
    return 0


COMMANDS = {
    "fetch": run_fetch,
    "expected": run_expected,
    "neutral": run_neutral,
    "findings": run_findings,
    "duplicates": run_duplicates,
    "grouping": run_grouping,
    "defectdojo": run_defectdojo,
    "draw": run_draw,
    "plant": run_plant,
    "cves": run_cves,
    "advisory-cves": run_advisory_cves,
    "baseline-cases": run_baseline_cases,
    "severity": run_severity,
    "metrics": run_metrics,
    "pilot": run_pilot,
    "usability": run_usability,
}

if __name__ == "__main__":
    sys.exit(main())
