"""Scoring the CVEs of CWE-Bench-Java with the triage's check and score step (#99, requirement
F4, test 4), on a small Java repository checked out from a local folder, with scripted models."""

import json
import subprocess
import threading
from decimal import Decimal
from pathlib import Path

import pytest

import app.eval.__main__ as cli
from app.adapters import AdapterRegistry, Location
from app.checkout import CheckoutReader
from app.context.functions import TreeSitterFunctionLookup
from app.context.items import ContextCollector
from app.eval import expected, metrics, nvd
from app.eval.cve_severity import (
    MAX_FINDINGS,
    NO_METHOD,
    NO_SEVERITY,
    NO_VERDICT,
    CostLog,
    ManualAdapter,
    Method,
    ModelRun,
    choose,
    cve_item,
    is_test,
    locate,
    read_results,
    score_cves,
    summarize,
)
from app.eval.expected import Expected
from app.eval.nvd import CveRow
from app.llm.budget import Budget
from app.llm.cache import InMemoryResponseCache
from app.llm.call_log import InMemoryCallLog
from app.llm.catalog import Catalog, ModelInfo
from app.llm.client import LLMClient
from app.llm.fake import FakeProvider
from app.llm.provider import ProviderError
from tests.test_triage_severity import CUT_OFF, PRICE, V4, V31, Scripted, answer

GIT = ["git", "-c", "user.name=test", "-c", "user.email=test@localhost"]
PATHS = "src/main/java/org/x/Paths.java"
OTHER = "src/main/java/org/x/Other.java"
PATHS_TEST = "src/test/java/org/x/PathsTest.java"
FILES = {
    PATHS: """package org.x;

public class Paths {
    private final String root;

    public Paths() {
        this.root = "/";
    }

    public String resolve(String name) {
        return root + name;
    }

    public String resolve(String name, String base) {
        return base + name;
    }
}
""",
    OTHER: """package org.x;

public class Other {
    public void open(String file) {
        new java.io.File(file).delete();
    }
}
""",
    PATHS_TEST: """package org.x;

public class PathsTest {
    public void testResolve() {
    }
}
""",
}
V31_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V4_VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


def row(case_id, file, start=None, end=None, method="", cwe="CWE-22") -> Expected:
    return Expected("cwe-bench-java", case_id, cwe, file, start, end, method, "f" * 40, True)


# CVE-2026-0001: the second resolve() and the constructor of Paths, open() of Other, a method of
# a test, a method that only the fix commit has, and the first row again. Lines are those of the
# fix commit, one line lower than the vulnerable commit's.
ROWS = [
    row("CVE-2026-0001", PATHS, 15, 17, "resolve"),
    row("CVE-2026-0001", PATHS, 7, 9, "Paths"),
    row("CVE-2026-0001", PATHS_TEST, 4, 5, "testResolve"),
    row("CVE-2026-0001", OTHER, 8, 12, "added"),
    row("CVE-2026-0001", OTHER, 5, 7, "open"),
    row("CVE-2026-0001", PATHS, 15, 17, "resolve"),
    # CVE-2026-0002 gives only the lines of the call in open().
    row("CVE-2026-0002", OTHER, 5, 5, cwe="CWE-78"),
    # CVE-2026-0003 changed only a test.
    row("CVE-2026-0003", PATHS_TEST, 4, 5, "testResolve"),
]


@pytest.fixture
def upstream(tmp_path) -> tuple[str, str]:
    """The repository of every CVE here, as a file URL, and its vulnerable commit."""
    path = tmp_path / "upstream"
    for name, text in FILES.items():
        (path / name).parent.mkdir(parents=True, exist_ok=True)
        (path / name).write_text(text)
    subprocess.run([*GIT, "-C", str(path), "init", "--quiet"], check=True)
    subprocess.run([*GIT, "-C", str(path), "add", "--all"], check=True)
    subprocess.run([*GIT, "-C", str(path), "commit", "--quiet", "-m", "vulnerable"], check=True)
    head = subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    )
    return path.as_uri(), head.stdout.strip()


def cve(upstream, cve_id, cwe="CWE-22", version="3.1", vector=V31_VECTOR, score="9.8") -> CveRow:
    url, commit = upstream
    return CveRow(cve_id, cwe, "x", url, commit, version, vector, score, "nvd", "2026-12-08")


def cves(upstream) -> list[CveRow]:
    return [
        cve(upstream, "CVE-2026-0001"),
        cve(upstream, "CVE-2026-0002", "CWE-78", "4.0", V4_VECTOR, "9.3"),
        cve(upstream, "CVE-2026-0003"),
        cve(upstream, "CVE-2026-0004", version="", vector="", score=""),
    ]


def verdict(file, line, reasoning="The name reaches the file system unchecked.") -> str:
    return json.dumps(
        {
            "verdict": "true_positive",
            "reasoning": reasoning,
            "cited_lines": [{"file": file, "start_line": line, "end_line": line}],
        }
    )


def model_run(folder: Path, model: str, provider, budget="1.00") -> tuple[ModelRun, list]:
    """The model's part of a run, and the records of its calls."""
    catalog = Catalog({name: ModelInfo(name, "fake", PRICE) for name in ("first", "second")}, "t")
    records = InMemoryCallLog()
    log = CostLog(records)
    client = LLMClient(
        {"fake": provider}, catalog, Budget(Decimal(budget)), log, InMemoryResponseCache()
    )
    results = folder / model / "results.csv"
    done = {result.case_id for result in read_results(results)}
    return ModelRun(model, client, log, results, done), records.records


class Always(FakeProvider):
    """Gives every request one reply that both the check and the score step can read, so the
    order of the calls doesn't matter."""

    def __init__(self):
        super().__init__()
        self.lock = threading.Lock()

    def complete(self, request):
        reply = json.loads(answer(v4=V4, v31=V31))
        reply.update(json.loads(verdict(PATHS, 15)))
        with self.lock:
            self._replies = [json.dumps(reply)]
            return super().complete(request)


def checkout(tmp_path) -> CheckoutReader:
    for name, text in FILES.items():
        (tmp_path / "checkout" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "checkout" / name).write_text(text)
    return CheckoutReader(tmp_path / "checkout")


def test_only_folders_named_test_or_tests_hold_tests():
    assert is_test(PATHS_TEST) and is_test("tests/Paths.java")
    assert not is_test(PATHS) and not is_test("src/main/java/org/x/test.java")


def test_each_method_of_the_fix_is_found_again_in_the_vulnerable_commit(tmp_path):
    reader = checkout(tmp_path)
    rows = [r for r in ROWS if r.case_id == "CVE-2026-0001"]
    found = locate(rows, reader, TreeSitterFunctionLookup(reader))
    # Of the two resolve() methods, the one starting nearest line 15. The test's method and the
    # method the fix added are left out, and the repeated row counts once.
    assert found == [
        Method(PATHS, 14, 16, "resolve"),
        Method(PATHS, 6, 8, "Paths"),
        Method(OTHER, 4, 6, "open"),
    ]


def test_a_row_without_a_method_keeps_its_lines_or_covers_the_file(tmp_path):
    reader = checkout(tmp_path)
    rows = [row("c", OTHER, 5, 5), row("c", OTHER, 6, 50), row("c", OTHER, 40, 50), row("c", PATHS)]
    found = locate(rows, reader, TreeSitterFunctionLookup(reader))
    # Lines past the end of the file are cut off, and a row starting past it is left out.
    assert found == [Method(OTHER, 5, 5, ""), Method(OTHER, 6, 7, ""), Method(PATHS, 1, 17, "")]
    assert str(found[0]) == "Other.java@5-5" and str(found[2]) == "Paths.java@1-17"


def test_a_file_the_vulnerable_commit_does_not_have_is_left_out(tmp_path):
    reader = checkout(tmp_path)
    rows = [row("c", "src/main/java/org/x/New.java", 1, 3, "make")]
    assert locate(rows, reader, TreeSitterFunctionLookup(reader)) == []


def test_a_method_whose_file_moved_is_found_in_the_only_file_with_its_name(tmp_path):
    # The fix commit has the classes in another package, as after a rename.
    reader = checkout(tmp_path)
    renamed = "src/main/java/org/renamed/Other.java"
    assert locate([row("c", renamed, 5, 7, "open")], reader, TreeSitterFunctionLookup(reader)) == [
        Method(OTHER, 4, 6, "open")
    ]
    # Not for a row without a method, nor when two files outside tests have the name.
    assert locate([row("c", renamed, 5, 5)], reader, TreeSitterFunctionLookup(reader)) == []
    (tmp_path / "checkout/src/main/java/org/y").mkdir(parents=True)
    (tmp_path / "checkout/src/main/java/org/y/Other.java").write_text(FILES[OTHER])
    reader = CheckoutReader(tmp_path / "checkout")
    rows = [row("c", renamed, 5, 7, "open")]
    assert locate(rows, reader, TreeSitterFunctionLookup(reader)) == []


def test_the_item_takes_the_file_with_the_most_methods_in_line_order():
    methods = [Method("A.java", 30, 40, "a"), Method("B.java", 1, 2, "b")]
    methods += [Method("B.java", 10, 12, "c"), Method("A.java", 5, 9, "d")]
    # Two each: the first file in the rows' order wins.
    assert choose(methods) == [Method("A.java", 5, 9, "d"), Method("A.java", 30, 40, "a")]
    methods.append(Method("B.java", 20, 22, "e"))
    assert [m.name for m in choose(methods)] == ["b", "c", "e"]
    many = [Method("A.java", line, line, f"m{line}") for line in range(30, 0, -1)]
    assert choose(many) == sorted(many, key=lambda m: m.start_line)[:MAX_FINDINGS]
    assert choose([]) == []


def test_the_item_has_a_manual_finding_at_each_method(tmp_path, upstream):
    reader = checkout(tmp_path)
    collector = ContextCollector(reader, adapters=AdapterRegistry([ManualAdapter()]))
    methods = [Method(PATHS, 6, 8, "Paths"), Method(PATHS, 14, 16, "resolve")]

    item = cve_item(cve(upstream, "CVE-2026-0001"), methods, collector)

    assert item.item_id == "CVE-2026-0001" and item.repo.commit == upstream[1]
    assert [f.finding_id for f in item.findings] == ["CVE-2026-0001-1", "CVE-2026-0001-2"]
    first = item.findings[0]
    assert (first.tool, first.rule_id, first.cwe) == ("manual", "CWE-22", ["CWE-22"])
    assert (first.language, first.message) == ("java", "Path traversal in Paths")
    assert first.rule_description.startswith("Improper Limitation of a Pathname")
    assert first.location == Location(PATHS, 6, 8)
    assert item.context.location.file == PATHS


def test_each_cve_is_checked_and_scored_in_its_published_version(tmp_path, upstream):
    known = "This is CVE-2026-0002 in x, a command injection."
    replies = [verdict(PATHS, 15), answer(v31=V31), verdict(OTHER, 5, known), answer()]
    provider = Scripted(first=replies)
    folder = tmp_path / "severity"
    run, records = model_run(folder, "first", provider)
    lines: list[str] = []

    failed = score_cves(cves(upstream), ROWS, [run], folder, progress=lines.append)

    assert failed == [] and run.stopped is None
    first, second, third = read_results(run.results)
    assert first.case_id == "CVE-2026-0001" and first.verdict == "true_positive"
    assert (first.predicted_vector, first.predicted_score) == (V31_VECTOR, "9.8")
    assert (first.predicted_level, first.published_level) == ("critical", "critical")
    assert (first.cvss_v4_vector, first.cvss_v4_score) == (V4_VECTOR, "9.3")
    assert (first.file, first.methods) == (PATHS, "Paths@6-8;resolve@14-16")
    assert (first.model_version, first.calls, first.problem) == ("first-fake", 2, "")
    assert Decimal(first.cost_usd) == sum(r.cost_usd for r in records[:2])
    # A CVSS 4.0 CVE gets the v4 vector, and the score step is asked for v3.1 only for 3.x.
    assert (second.predicted_vector, second.methods) == (V4_VECTOR, "Other.java@5-5")
    # The model named the second CVE from what it knew, not from the prompt.
    assert (first.named_cve, second.named_cve) == (False, True)
    assert not any("CVE-2026" in m.content for r in provider.requests[:3] for m in r.messages)
    assert '"cvss_v31": true' in provider.requests[1].messages[-1].content
    assert '"cvss_v31": true' not in provider.requests[3].messages[-1].content
    # A CVE whose fix changed only tests gets no LLM call, and one with no vector isn't scored.
    assert (third.case_id, third.problem, third.calls) == ("CVE-2026-0003", NO_METHOD, 0)
    assert third.predicted_vector == ""
    assert len(provider.requests) == 4
    assert lines[0].startswith("CVE-2026-0001 first: true_positive, CVSS:3.1/")
    # The checkouts are gone, and the CSV is what `metrics severity` reads.
    assert not list((folder / "sources").iterdir())
    agreement = metrics.severity_agreement(metrics.read_severity(run.results))
    assert agreement["cases"] == 3 and agreement["no_prediction"] == 1
    assert agreement["metrics_matched"] == 1.0 and agreement["level_agreement"] == 1.0
    summary = summarize("first", read_results(run.results), run.stopped)
    assert (summary["cves"], summary["predicted"], summary["calls"]) == (3, 2, 4)
    assert summary["problems"] == {NO_METHOD: 1} and summary["levels_matched"] == 2
    assert summary["named_cve"] == 1


def test_a_second_run_scores_only_the_cves_not_yet_scored(tmp_path, upstream):
    folder = tmp_path / "severity"
    run, _ = model_run(folder, "first", Scripted(first=[verdict(PATHS, 15), answer(v31=V31)]))
    score_cves(cves(upstream)[:1], ROWS, [run], folder)
    again, _ = model_run(folder, "first", Scripted(first=[verdict(OTHER, 5), answer()]))
    assert again.done == {"CVE-2026-0001"}

    score_cves(cves(upstream)[:2], ROWS, [again], folder, keep=True)

    assert [r.case_id for r in read_results(again.results)] == ["CVE-2026-0001", "CVE-2026-0002"]
    # Only the CVE that was scored now stays checked out.
    assert [p.name for p in (folder / "sources").iterdir()] == ["CVE-2026-0002"]


def test_a_check_with_no_usable_answer_leaves_the_cve_unscored(tmp_path, upstream):
    folder = tmp_path / "severity"
    run, _ = model_run(folder, "first", Scripted(first=[CUT_OFF]))

    score_cves(cves(upstream)[:1], ROWS, [run], folder)

    (result,) = read_results(run.results)
    assert (result.problem, result.verdict, result.predicted_vector) == (NO_VERDICT, "", "")
    assert result.calls == 1 and run.stopped is None


def test_a_model_stops_at_its_budget_and_the_other_goes_on(tmp_path, upstream):
    folder = tmp_path / "severity"
    poor, _ = model_run(folder, "first", Scripted(first=[]), budget="0")
    rich, _ = model_run(
        folder,
        "second",
        Scripted(second=[verdict(PATHS, 15), answer(v31=V31), verdict(OTHER, 5), answer()]),
    )

    score_cves(cves(upstream)[:2], ROWS, [poor, rich], folder)

    assert poor.stopped == "budget" and not poor.results.exists()
    assert [r.case_id for r in read_results(rich.results)] == ["CVE-2026-0001", "CVE-2026-0002"]


def test_several_cves_are_scored_at_a_time(tmp_path, upstream):
    folder = tmp_path / "severity"
    runs = [model_run(folder, model, Always())[0] for model in ("first", "second")]

    assert score_cves(cves(upstream), ROWS, runs, folder, workers=3) == []

    for run in runs:
        results = read_results(run.results)
        assert sorted(r.case_id for r in results) == [f"CVE-2026-000{n}" for n in (1, 2, 3)]
        assert sum(r.calls for r in results) == 4 and run.stopped is None
    assert not list((folder / "sources").iterdir())


def test_a_provider_error_stops_the_model(tmp_path, upstream):
    folder = tmp_path / "severity"
    provider = FakeProvider(error=ProviderError("the key was rejected", retryable=False))
    run, _ = model_run(folder, "first", provider)

    score_cves(cves(upstream)[:2], ROWS, [run], folder)

    assert run.stopped == "provider error: the key was rejected"
    assert not run.results.exists() and len(provider.requests) == 1


def test_a_failed_checkout_is_reported_and_not_scored(tmp_path, upstream):
    folder = tmp_path / "severity"
    run, _ = model_run(folder, "first", Scripted(first=[]))
    missing = cve((upstream[0], "0" * 40), "CVE-2026-0001")
    lines: list[str] = []

    assert score_cves([missing], ROWS, [run], folder, progress=lines.append) == ["CVE-2026-0001"]

    assert not run.results.exists() and lines[0].startswith("CVE-2026-0001: checkout failed")


def use_provider(monkeypatch, provider) -> None:
    """Makes the command's clients of the model "first" call the provider."""
    catalog = Catalog({"first": ModelInfo("first", "fake", PRICE)}, "t")
    monkeypatch.setattr(
        cli,
        "_model_clients",
        lambda model, cache=None: (
            lambda budget, log: LLMClient(
                {"fake": provider}, catalog, Budget(budget), log, cache or InMemoryResponseCache()
            )
        ),
    )


def command(tmp_path, upstream) -> list[str]:
    nvd.write_cves(cves(upstream), tmp_path / "cves.csv")
    expected.write_csv(ROWS, tmp_path / "data/expected/cwe-bench-java.csv")
    return ["severity", "--model", "first", "--budget", "1", "--cves", f"{tmp_path}/cves.csv"]


def test_the_command_writes_results_calls_and_a_summary(tmp_path, upstream, monkeypatch, capsys):
    monkeypatch.setenv("SIEVE_EVAL_DIR", str(tmp_path / "data"))
    use_provider(monkeypatch, Scripted(first=[verdict(PATHS, 15), answer(v31=V31)]))
    command = globals()["command"](tmp_path, upstream)

    assert cli.main([*command, "--only", "CVE-2026-0001"]) == 0

    folder = tmp_path / "data/severity/first"
    (result,) = read_results(folder / "results.csv")
    assert result.predicted_vector == V31_VECTOR
    assert len((folder / "calls.jsonl").read_text().splitlines()) == 2
    summary = json.loads((folder / "summary.json").read_text())
    assert (summary["cves"], summary["predicted"], summary["stopped"]) == (1, 1, None)
    out = capsys.readouterr().out
    assert "first: 1 of 1 CVEs scored" in out
    assert cli.main([*command, "--only", "CVE-2099-0001"]) == 2
    assert "not in" in capsys.readouterr().err


def test_a_run_can_use_the_answers_of_an_earlier_run_again(tmp_path, upstream, monkeypatch, capsys):
    monkeypatch.setenv("SIEVE_EVAL_DIR", str(tmp_path / "data"))
    use_provider(monkeypatch, Scripted(first=[verdict(PATHS, 15), CUT_OFF]))
    args = [*command(tmp_path, upstream), "--only", "CVE-2026-0001"]
    assert cli.main(args) == 0
    calls = tmp_path / "data/severity/first/calls.jsonl"
    assert read_results(calls.with_name("results.csv"))[0].problem == NO_SEVERITY

    # The second run gets the check's answer from the first run's log, and asks the provider
    # only the score step's question again, whose answer was cut off.
    provider = Scripted(first=[answer(v31=V31)])
    use_provider(monkeypatch, provider)
    assert cli.main([*args, "--dir", str(tmp_path / "again"), "--replay", str(calls)]) == 0

    assert len(provider.requests) == 1
    assert provider.requests[0].messages[0].content.startswith("You choose the CVSS")
    (result,) = read_results(tmp_path / "again/first/results.csv")
    assert result.predicted_vector == V31_VECTOR and result.verdict == "true_positive"
    lines = [json.loads(line) for line in (tmp_path / "again/first/calls.jsonl").open()]
    assert [line["cached"] for line in lines] == [True, False]
    assert f"answers to use again from {calls}: 1" in capsys.readouterr().out
    assert cli.main([*args, "--replay", str(tmp_path / "missing.jsonl")]) == 2


def test_a_run_with_samples_votes_each_vector_from_that_many_answers(
    tmp_path, upstream, monkeypatch
):
    monkeypatch.setenv("SIEVE_EVAL_DIR", str(tmp_path / "data"))
    medium = {**V31, "C": "L", "I": "L", "A": "N"}
    replies = [verdict(PATHS, 15), answer(v31=medium), answer(v31=V31), answer(v31=V31)]
    use_provider(monkeypatch, Scripted(first=replies))
    args = [*command(tmp_path, upstream), "--only", "CVE-2026-0001"]

    assert cli.main([*args, "--samples", "3"]) == 0

    calls = tmp_path / "data/severity/first/calls.jsonl"
    (result,) = read_results(calls.with_name("results.csv"))
    assert (result.predicted_vector, result.calls) == (V31_VECTOR, 4)

    # With one sample, the same answers give the first sample's vector, and nothing is asked.
    provider = Scripted(first=[])
    use_provider(monkeypatch, provider)
    assert cli.main([*args, "--dir", str(tmp_path / "one"), "--replay", str(calls)]) == 0

    assert provider.requests == []
    (result,) = read_results(tmp_path / "one/first/results.csv")
    assert result.predicted_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
    assert cli.main([*args, "--samples", "0"]) == 2
