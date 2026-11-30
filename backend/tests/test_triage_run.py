"""A triage run of a scan (T3.3, requirement N1), with the saved Semgrep run of PyGoat in
tests/adapter_fixture and a fake model. Grouping makes two groups of its nine findings, so the
scan has five items.

The response cache is the llm_calls table, which the tests share, and the same code gives the
same prompts in every scan of the fixture. Each test names its own models, so its calls reach
its fake model, unless it asks for the cache."""

import csv
import functools
import json
import uuid
from dataclasses import replace
from decimal import Decimal
from pathlib import Path

import psycopg
import pytest

import app.triage.run as run_module
from app.adapters import Location
from app.adapters.gitleaks import REDACTED
from app.dedup.llm import LLMStep
from app.eval.metrics import read_findings
from app.llm.catalog import Catalog, ModelInfo, Price
from app.llm.fake import FakeProvider
from app.llm.provider import ProviderError
from app.llm.types import Usage
from app.store import load_sarif
from app.triage.__main__ import main, write_verdicts
from app.triage.run import BUDGET_PER_FINDING, scan_budget, start_run, triage_scan

FIXTURE = Path(__file__).parent / "adapter_fixture"
MANIFEST = Path(__file__).resolve().parents[2] / "plugins" / "semgrep" / "plugin.toml"
COMMIT = "2aa4cc14f251e4a780e94e200aed6b36a5b15c21"
PRICE = Price(
    input=Decimal("1.00"),
    output=Decimal("2.00"),
    cache_read=Decimal("0.10"),
    cache_write=Decimal("1.25"),
)
ITEMS = 5
LAB = "dockerized_labs/sql_injection_lab/app.py"


class Judge(FakeProvider):
    """Calls no pair one issue, and every item a true positive that cites its first finding."""

    def complete(self, request):
        data = request.messages[-1].content.split("\n", 1)[1].rsplit("\n", 1)[0]
        values = json.loads(data)["values"]
        if "first" in values:
            self._replies = [json.dumps({"same_issue": "no", "reason": "Two places."})]
        else:
            first = values["findings"][0]
            start, end = (int(n) for n in first["lines"].split("-"))
            cited = [{"file": first["file"], "start_line": start, "end_line": end}]
            reply = {"verdict": "true_positive", "reasoning": "It is real.", "cited_lines": cited}
            self._replies = [json.dumps(reply)]
        return super().complete(request)


@pytest.fixture
def scan(database, tmp_path) -> str:
    return load_sarif(
        database,
        tmp_path,
        MANIFEST,
        FIXTURE / "semgrep-pygoat.sarif",
        FIXTURE / "pygoat",
        f"https://example.test/{uuid.uuid4().hex}",
        COMMIT,
    ).scan_id


@pytest.fixture
def models() -> tuple[str, str]:
    """Model names of the test's own."""
    tag = uuid.uuid4().hex[:8]
    return f"first-{tag}", f"second-{tag}"


def catalog(*names: str) -> Catalog:
    return Catalog({name: ModelInfo(name, "fake", PRICE) for name in names}, checked_on="test")


def run(database, tmp_path, scan_id, models, budget="1.00", provider=None, **options):
    return triage_scan(
        database,
        scan_id,
        Decimal(budget),
        list(models),
        data_dir=tmp_path,
        providers={"fake": provider or Judge()},
        catalog=catalog(*models),
        **options,
    )


def row(database, run_id) -> dict:
    with psycopg.connect(database, row_factory=psycopg.rows.dict_row) as conn:
        return conn.execute("SELECT * FROM triage_runs WHERE id = %s", (run_id,)).fetchone()


def calls(database, run_id) -> list[tuple]:
    with psycopg.connect(database) as conn:
        return conn.execute(
            "SELECT id::text, template_name, cost_usd FROM llm_calls WHERE triage_run_id = %s"
            " ORDER BY created_at",
            (run_id,),
        ).fetchall()


def test_a_run_groups_the_scan_and_checks_every_item(database, tmp_path, scan, models):
    seen = []

    result = run(
        database, tmp_path, scan, models[:1], progress=lambda item, v: seen.append(item.item_id)
    )

    assert result.run.status == "finished" and result.run.error is None
    assert len(result.groups) == 2 and len(result.items) == ITEMS
    assert set(result.verdicts) == {item.item_id for item in result.items} == set(seen)
    assert {v.verdict for v in result.verdicts.values()} == {"true_positive"}
    saved = row(database, result.run.id)
    assert (saved["model"], saved["second_model"]) == (models[0], None)
    assert saved["status"] == "finished"
    assert saved["grouped_at"] is not None and saved["finished_at"] is not None


def test_every_call_of_the_run_is_charged_to_it(database, tmp_path, scan, models):
    result = run(database, tmp_path, scan, models[:1])

    made = calls(database, result.run.id)
    assert len(made) == ITEMS
    verdict_calls = [call for v in result.verdicts.values() for call in v.llm_calls]
    assert set(verdict_calls) <= {call_id for call_id, _, _ in made}
    total = sum(cost for _, _, cost in made)
    assert row(database, result.run.id)["cost_usd"] == round(total, 4) == result.run.cost_usd
    assert 0 < result.run.cost_usd <= result.run.budget_usd


def test_a_run_stops_at_its_budget_and_the_next_run_goes_on(database, tmp_path, scan, models):
    """Each call costs about US$0.021 and sets aside about US$0.03 for its worst case, with a
    max_tokens of 12,000 at US$2 per million output tokens, so US$0.10 covers four calls."""
    costly = Usage(input_tokens=1000, output_tokens=10000)

    first = run(database, tmp_path, scan, models[:1], "0.10", Judge(usage=costly))
    second = run(database, tmp_path, scan, models[:1], provider=Judge(usage=costly))

    assert first.run.status == "stopped_at_budget" and first.run.error is None
    assert 0 < len(first.verdicts) < ITEMS
    assert 0 < first.run.cost_usd <= first.run.budget_usd
    assert row(database, first.run.id)["status"] == "stopped_at_budget"
    assert second.groups is None
    assert second.run.status == "finished" and len(second.verdicts) == ITEMS
    out = tmp_path / "stopped.csv"
    write_verdicts(first, out)
    with out.open(encoding="utf-8", newline="") as handle:
        assert {r["item_id"] for r in csv.DictReader(handle)} == set(first.verdicts)


def test_a_second_run_answers_from_the_cache(database, tmp_path, scan, models):
    """The same prompts to the same model are answered from the call log (requirement N6,
    test 3), so they cost nothing and reach no provider."""
    first = run(database, tmp_path, scan, models[:1])
    again = Judge()
    second = run(database, tmp_path, scan, models[:1], provider=again)

    assert again.requests == []
    assert second.run.cost_usd == 0 < first.run.cost_usd
    assert {i: v.verdict for i, v in second.verdicts.items()} == {
        i: v.verdict for i, v in first.verdicts.items()
    }


def test_a_provider_error_fails_the_run_with_the_error(database, tmp_path, scan, models):
    down = Judge(error=ProviderError("the fake API is down", retryable=True))

    result = run(database, tmp_path, scan, models[:1], provider=down)

    assert result.run.status == "failed" and result.verdicts == {}
    assert result.run.error == "ProviderError: the fake API is down"
    assert row(database, result.run.id)["error"] == result.run.error


def test_any_other_error_fails_the_run_and_is_raised(database, tmp_path, scan, models):
    def broken(item, verdict):
        raise RuntimeError("the screen went away")

    with pytest.raises(RuntimeError):
        run(database, tmp_path, scan, models[:1], progress=broken)

    with psycopg.connect(database) as conn:
        status, error = conn.execute(
            "SELECT status, error FROM triage_runs WHERE scan_id = %s", (scan,)
        ).fetchone()
    assert (status, error) == ("failed", "RuntimeError: the screen went away")


class UnsureFirst(Judge):
    """The first model is unsure about every item."""

    def complete(self, request):
        response = super().complete(request)
        if request.model.startswith("first") and '"findings"' in request.messages[-1].content:
            unsure = {"verdict": "unsure", "reasoning": "Not enough code.", "cited_lines": []}
            return replace(response, text=json.dumps(unsure))
        return response


def test_a_second_model_decides_what_the_first_leaves_unsure(database, tmp_path, scan, models):
    provider = UnsureFirst()

    result = run(database, tmp_path, scan, models, provider=provider)

    assert row(database, result.run.id)["second_model"] == models[1]
    assert {(v.verdict, v.model) for v in result.verdicts.values()} == {
        ("true_positive", f"{models[1]}-fake")
    }
    verdict_requests = [r for r in provider.requests if '"findings"' in r.messages[-1].content]
    assert [r.model for r in verdict_requests] == list(models) * ITEMS


@pytest.mark.parametrize(
    ("scan_id", "budget", "models", "error"),
    [
        (None, "1.00", ["first", "second", "third"], ValueError),
        (None, "1.00", ["first", "first"], ValueError),
        (None, "1.00", [], ValueError),
        (None, "0", ["first"], ValueError),
        (str(uuid.uuid4()), "1.00", ["first"], LookupError),
    ],
)
def test_start_run_refuses_what_it_cannot_run(database, scan, scan_id, budget, models, error):
    with pytest.raises(error):
        start_run(database, scan_id or scan, Decimal(budget), models)


def test_a_scan_that_has_not_ended_is_not_triaged(database, scan):
    with psycopg.connect(database) as conn:
        conn.execute("UPDATE scans SET status = 'running' WHERE id = %s", (scan,))

    with pytest.raises(ValueError, match="only a completed or partial scan"):
        start_run(database, scan, Decimal("1.00"), ["first"])


def test_nothing_is_recorded_without_a_checkout_or_a_provider(database, tmp_path, scan, models):
    with pytest.raises(FileNotFoundError):
        run(database, tmp_path / "elsewhere", scan, models[:1])
    with pytest.raises(ValueError, match="needs the fake provider"):
        triage_scan(
            database,
            scan,
            Decimal("1.00"),
            models[:1],
            data_dir=tmp_path,
            providers={},
            catalog=catalog(*models),
        )

    with psycopg.connect(database) as conn:
        count = conn.execute(
            "SELECT count(*) FROM triage_runs WHERE scan_id = %s", (scan,)
        ).fetchone()[0]
    assert count == 0


def test_a_failed_run_needs_its_error(database, scan):
    run_id = start_run(database, scan, Decimal("1.00"), ["first"]).id

    with pytest.raises(psycopg.errors.CheckViolation):
        with psycopg.connect(database) as conn:
            conn.execute("UPDATE triage_runs SET status = 'failed' WHERE id = %s", (run_id,))


def test_the_budget_of_a_scan_is_its_findings_times_the_budget_per_finding(database, scan):
    assert scan_budget(database, scan) == 9 * BUDGET_PER_FINDING


def test_the_verdicts_csv_is_what_the_false_positive_metric_reads(database, tmp_path, scan, models):
    result = run(database, tmp_path, scan, models[:1])
    out = tmp_path / "verdicts.csv"

    assert write_verdicts(result, out) == 9
    read = read_findings(out)
    assert len(read) == 9 and {finding.verdict for finding in read} == {"true_positive"}
    with out.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert {r["item_id"] for r in rows} == set(result.verdicts)
    assert all(r["llm_calls"] and r["cited_lines"] for r in rows)
    with psycopg.connect(database) as conn:
        fingerprints = dict(
            conn.execute("SELECT id::text, fingerprint FROM findings WHERE scan_id = %s", (scan,))
        )
    assert {r["finding_id"]: r["fingerprint"] for r in rows} == fingerprints


class Down(Judge):
    """Fails every duplicate question, as a rate limit would, and answers the rest."""

    def complete(self, request):
        if (
            "first"
            in json.loads(request.messages[-1].content.split("\n", 1)[1].rsplit("\n", 1)[0])[
                "values"
            ]
        ):
            raise ProviderError("rate limited", retryable=True)
        return super().complete(request)


def test_a_provider_error_while_grouping_fails_the_run_and_saves_no_group(
    database, tmp_path, scan, models, monkeypatch
):
    """With every pair unclear, so the fixture asks the LLM step. The next run groups again."""
    monkeypatch.setattr(run_module, "LLMStep", functools.partial(LLMStep, ask_from=0.0))

    failed = run(database, tmp_path, scan, models[:1], provider=Down())
    grouped = run(database, tmp_path, scan, models[:1])

    assert (failed.run.status, failed.run.error) == ("failed", "ProviderError: rate limited")
    assert failed.groups is None and failed.verdicts == {}
    assert row(database, failed.run.id)["grouped_at"] is None
    assert grouped.run.status == "finished" and grouped.groups is not None
    assert row(database, grouped.run.id)["grouped_at"] is not None


def test_the_tools_mask_every_flagged_finding_of_the_scan(
    database, tmp_path, scan, models, monkeypatch
):
    """The run gives the tools the scan's findings, so what they mask stays masked."""
    secret = ("gitleaks", Location(LAB, 46, 46))
    monkeypatch.setattr(run_module, "scan_flagged", lambda conninfo, scan_id: [secret])

    class Reads(Judge):
        """Reads lines 45 to 47 of the lab first, then calls the item a true positive."""

        def complete(self, request):
            values = json.loads(request.messages[-1].content.split("\n", 1)[1].rsplit("\n", 1)[0])[
                "values"
            ]
            if "findings" in values:
                reply = {"tool": "read_file", "path": LAB, "start_line": 45, "end_line": 47}
            elif "tool_result" in values:
                cited = [{"file": LAB, "start_line": 57, "end_line": 57}]
                reply = {"verdict": "true_positive", "reasoning": "Real.", "cited_lines": cited}
            else:
                return super().complete(request)
            self._replies = [json.dumps(reply)]
            return FakeProvider.complete(self, request)

    provider = Reads()
    run(database, tmp_path, scan, models[:1], provider=provider)

    results = [
        r.messages[-1].content
        for r in provider.requests
        if "lines_in_file" in r.messages[-1].content
    ]
    assert results and all(REDACTED in result for result in results)


def test_effort_reaches_every_call_and_the_cost_is_written_after_each_item(
    database, tmp_path, scan, models
):
    costs = []

    def watch(item, verdict):
        with psycopg.connect(database) as conn:
            costs.append(
                conn.execute(
                    "SELECT cost_usd FROM triage_runs WHERE scan_id = %s AND status = 'running'",
                    (scan,),
                ).fetchone()[0]
            )

    provider = Judge()
    run(database, tmp_path, scan, models[:1], provider=provider, effort="low", progress=watch)

    assert {request.effort for request in provider.requests} == {"low"}
    assert len(costs) == ITEMS and costs[0] > 0 and costs == sorted(costs)


def test_the_command_refuses_a_scan_id_that_is_not_one(capsys):
    with pytest.raises(SystemExit) as stopped:
        main(["not-a-uuid"])

    assert stopped.value.code == 2 and "not a scan ID" in capsys.readouterr().err


def test_the_command_says_when_there_is_no_such_scan(database, monkeypatch, capsys):
    monkeypatch.setenv("DATABASE_URL", database)
    missing = str(uuid.uuid4())

    assert main([missing]) == 1
    assert f"no scan {missing}" in capsys.readouterr().err
