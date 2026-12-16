"""Grouping the labeled scans again outside the findings store (T6.4, #100), and the committed
exports of their findings."""

import csv
import gzip
import io
import json
from dataclasses import asdict
from decimal import Decimal
from pathlib import Path

import pytest

from app.checkout import CheckoutReader
from app.context.functions import TreeSitterFunctionLookup
from app.dedup import LLMStep, RuleStep, SimilarityStep, group_findings
from app.eval import grouping
from app.eval.__main__ import main
from app.eval.duplicates import LABELS_DIR, read_labels
from app.eval.metrics import merge_precision_recall, read_groups
from app.llm.budget import Budget
from app.llm.cache import InMemoryResponseCache
from app.llm.catalog import Catalog, ModelInfo, Price
from app.llm.client import LLMClient
from app.llm.fake import FakeProvider
from app.llm.templates import PromptTemplate

PYGOAT = Path(__file__).parent / "adapter_fixture" / "pygoat"
PRICE = Price(Decimal("1.00"), Decimal("2.00"), Decimal("0.10"), Decimal("1.25"))
TEMPLATE = PromptTemplate("question", "1", "Answer the question.")
# The findings of each labeled scan that grouping reads, all plug-ins' (docs/evaluation.md).
SCAN_FINDINGS = {"pygoat": 294, "webgoat": 4170, "juice-shop": 1681}


def export(findings, path):
    rows = [
        {**asdict(f), "cwe": list(f.cwe), "fingerprint": f"v1:{f.finding_id}"} for f in findings
    ]
    path.write_bytes(gzip.compress(json.dumps(rows).encode("utf-8")))


def client_with(provider):
    catalog = Catalog({"judge": ModelInfo("judge", "fake", PRICE)}, checked_on="test")
    handle = io.StringIO()
    log = grouping.JsonLinesCallLog(handle)
    client = LLMClient({"fake": provider}, catalog, Budget("1.00"), log, InMemoryResponseCache())
    return client, log, handle


def test_an_export_reads_back_as_the_same_findings(pygoat_findings, tmp_path):
    path = tmp_path / "pygoat-findings.json.gz"
    export(pygoat_findings, path)

    assert grouping.read_findings(path) == pygoat_findings


def test_an_export_with_a_finding_twice_is_refused(pygoat_findings, tmp_path):
    path = tmp_path / "twice.json.gz"
    export([pygoat_findings[0], pygoat_findings[0]], path)

    with pytest.raises(grouping.GroupingInputError, match="listed twice"):
        grouping.read_findings(path)


def test_without_a_model_the_groups_are_the_rules_and_similarity(pygoat_findings, monkeypatch):
    asked = []

    class Recording(TreeSitterFunctionLookup):
        def enclosing_function(self, file, line):
            span = super().enclosing_function(file, line)
            asked.append((file, span is not None))
            return span

    monkeypatch.setattr(grouping, "TreeSitterFunctionLookup", Recording)
    groups, ask = grouping.group(pygoat_findings, PYGOAT, None, None)

    assert ask is None
    # The steps ask the lookup on the checkout, which finds the functions of PyGoat's files.
    assert any(found for _, found in asked)
    lookup = TreeSitterFunctionLookup(CheckoutReader(PYGOAT))
    expected = group_findings(pygoat_findings, [RuleStep(lookup), SimilarityStep(lookup)])
    assert sorted(sorted(m.finding_id for m in g.members) for g in groups) == sorted(
        sorted(m.finding_id for m in g.members) for g in expected
    )


def test_a_model_decides_the_unclear_pairs_and_every_call_is_logged(pygoat_findings):
    # Two Semgrep results on one query in lab(), with CWEs the rules don't relate and texts
    # alike but not enough for the similarity step (tests/test_dedup_llm.py).
    unclear = [
        f
        for f in pygoat_findings
        if (f.rule_id.endswith("sql-injection-db-cursor-execute") and f.start_line == 46)
        or f.rule_id.endswith("django.security.injection.tainted-sql-string")
    ]
    yes = json.dumps({"same_issue": "yes", "reason": "One query."})
    client, log, handle = client_with(FakeProvider(replies=[yes]))

    groups, ask = grouping.group(unclear, PYGOAT, client, "judge")

    assert isinstance(ask, LLMStep) and ask.questions == len(log.records) == 1
    assert [g.method for g in groups] == ["llm"]
    lines = [json.loads(line) for line in handle.getvalue().splitlines()]
    assert [line["id"] for line in lines] == [record.id for record in log.records]
    assert lines[0]["template_name"] == "duplicate_check" and lines[0]["model"] == "judge"
    summary = grouping.summarize("pygoat", "judge", unclear, groups, ask, log.records)
    assert (summary.calls, summary.findings_in_groups, summary.groups) == (1, 2, {"llm": 1})
    assert Decimal(summary.cost_usd) == Decimal(lines[0]["cost_usd"]) > 0


def test_a_logged_answer_is_given_again_without_calling_the_model(tmp_path):
    first = [json.dumps({"same_issue": "no", "reason": "Two queries."}), ""]
    client, _, handle = client_with(FakeProvider(replies=first))
    ask = [({"question": "a"}, ()), ({"question": "b"}, ()), ({"question": "a"}, ())]
    client.ask(TEMPLATE, *ask[0], model="judge")
    client.ask(TEMPLATE, *ask[1], model="judge")
    log = tmp_path / "calls.jsonl"
    log.write_text(handle.getvalue())
    # The log also has an empty answer and a failed call, and neither is used again.
    failing = FakeProvider(error=RuntimeError("down"))
    broken, _, broken_log = client_with(failing)
    with pytest.raises(RuntimeError):
        broken.ask(TEMPLATE, {"question": "c"}, model="judge")
    log.write_text(log.read_text() + broken_log.getvalue())

    cache = InMemoryResponseCache()
    assert grouping.replay(log, cache) == 1

    nothing = FakeProvider(error=RuntimeError("no call was expected"))
    catalog = Catalog({"judge": ModelInfo("judge", "fake", PRICE)}, checked_on="test")
    log_again = grouping.JsonLinesCallLog(io.StringIO())
    again = LLMClient({"fake": nothing}, catalog, Budget("1.00"), log_again, cache)
    response = again.ask(TEMPLATE, *ask[2], model="judge")
    assert response.cached and response.text == first[0] and not nothing.requests
    assert response.model_version == "judge-fake" and response.usage.output_tokens == 20


def test_the_groups_file_is_read_by_the_dedup_metric(pygoat_findings, tmp_path):
    groups, _ = grouping.group(pygoat_findings, PYGOAT, None, None)
    out = tmp_path / "groups.csv"

    grouping.write_groups(pygoat_findings, groups, out)

    rows = list(csv.DictReader(out.open(encoding="utf-8")))
    assert [row["finding_id"] for row in rows] == [f.finding_id for f in pygoat_findings]
    assert {row["method"] for row in rows if row["group"]} == {g.method for g in groups}
    result = merge_precision_recall(read_groups(out), read_groups(out))
    assert result["merged_pairs"] > 0 and result["precision"] == 1.0


def test_a_model_without_its_api_key_stops_before_anything_runs(monkeypatch, capsys):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    args = ["grouping", "run", "pygoat", "--model", "gpt-6-luna", "--budget", "0.25"]
    assert main(args) == 1
    assert "gpt-6-luna needs OPENAI_API_KEY" in capsys.readouterr().err
    assert main(["grouping", "run", "pygoat", "--model", "gpt-6-luna"]) == 2


@pytest.mark.parametrize("app", sorted(SCAN_FINDINGS))
def test_the_committed_export_holds_every_labeled_finding(app):
    """The export is of the scan the labels were drawn from: every labeled finding is in it with
    its fingerprint, tool, file and lines, and it has all the scan's findings."""
    rows = json.loads(gzip.decompress(grouping.findings_file(app).read_bytes()))
    by_id = {row["finding_id"]: row for row in rows}
    assert len(by_id) == len(rows) == SCAN_FINDINGS[app]
    for label in read_labels(LABELS_DIR / f"{app}.csv"):
        row = by_id[label["finding_id"]]
        assert (row["fingerprint"], row["tool"], row["file"]) == (
            label["fingerprint"],
            label["tool"],
            label["file"],
        )
        assert (row["start_line"], row["end_line"]) == (
            int(label["start_line"]),
            int(label["end_line"]),
        )
