"""The LLM step of grouping: a model decides the pairs that text similarity leaves unclear
(requirements F3 and N3).

After the rule and similarity steps, the pairs of findings or groups that are close in the code
and whose text similarity is from ASK_FROM up to GROUP_AT go to a model, the highest score of
the whole scan first, so the questions that a stop leaves unasked are the least likely ones. The
triage run's model answers first, and only an answer of unsure, one that can't be read or one
that was cut off goes to its second model, if it has one. A pair the model calls the same issue
becomes one group, which records every call behind the decision, so the
duplicate_group_llm_calls rows link it to them. The findings of any other pair are kept apart:
no later group can hold two of them, so a third finding can't join what the model separated, and
the same two findings are never asked about twice.

The prompt carries what the rules saw of each finding: the analyzer, rule, CWEs, message, file
and lines, and the flagged lines as code in the data block. The step asks at most
max_questions pairs, and it stops asking, keeping the groups it has, when the run's budget
can't cover the next call. stopped then says why. A provider error isn't caught: grouping then
saves nothing, the triage run fails with the error, and the next run groups the scan again, with
the pairs already answered coming from the cache. A question that the API blocks each time it is
sent is no such error but counts as refused, so its pair is kept apart. Failing the run would
fail every later run of the scan at the same question. Each call of group() handles one scan and
starts both counters again.
"""

import json
import re
from collections.abc import Sequence

from app.dedup.functions import FunctionLookup, FunctionSpan, NoFunctionLookup
from app.dedup.groups import Group, ScanFinding
from app.dedup.rules import NEARBY_LINES
from app.dedup.similarity import (
    ASK_FROM,
    GROUP_AT,
    Item,
    TextScorer,
    best_pair,
    earlier,
    functions_of,
    items_by_file,
    joined,
    merge,
    where,
)
from app.llm.budget import BudgetExceeded
from app.llm.client import LLMClient
from app.llm.templates import load_template
from app.llm.types import CodeBlock, StopReason

TEMPLATE = "duplicate_check"
MAX_QUESTIONS = 50
MAX_TOKENS = 2000
REASON_LENGTH = 300
ANSWERS = ("yes", "no", "unsure")
FENCE = re.compile(r"^\s*```(?:json)?\s*\n(.*?)\n\s*```\s*$", re.DOTALL | re.IGNORECASE)


class LLMStep:
    """Asks a model about the pairs the earlier steps leave unclear. effort and max_tokens go to
    every call: a model that thinks counts its thinking against max_tokens."""

    def __init__(
        self,
        client: LLMClient,
        model: str,
        second_model: str | None = None,
        lookup: FunctionLookup | None = None,
        nearby_lines: int = NEARBY_LINES,
        ask_from: float = ASK_FROM,
        group_at: float = GROUP_AT,
        max_questions: int = MAX_QUESTIONS,
        effort: str | None = None,
        max_tokens: int = MAX_TOKENS,
    ):
        self._client = client
        self._models = [name for name in (model, second_model) if name]
        self._lookup = lookup if lookup is not None else NoFunctionLookup()
        self._nearby = nearby_lines
        self._ask_from = ask_from
        self._group_at = group_at
        self._max_questions = max_questions
        self._effort = effort
        self._max_tokens = max_tokens
        self._template = load_template(TEMPLATE)
        self.questions = 0
        self.stopped: str | None = None

    def group(self, findings: Sequence[ScanFinding], groups: list[Group]) -> list[Group]:
        self.questions = 0
        self.stopped = None
        scorer = TextScorer(findings)
        files = items_by_file(findings, groups)
        functions = {file: functions_of(self._lookup, items) for file, items in files.items()}
        # Pairs of finding IDs that the model didn't call one issue.
        apart: set[frozenset[str]] = set()
        best = {
            file: self._best(items, scorer, functions[file], apart) for file, items in files.items()
        }
        while (file := _highest(best)) is not None:
            if self.questions >= self._max_questions:
                self.stopped = f"asked the most questions per scan, {self._max_questions}"
                break
            _, i, j = best[file]
            first, second = files[file][i], files[file][j]
            self.questions += 1
            try:
                answer, reason, calls = self._ask(first, second)
            except BudgetExceeded as error:
                self.stopped = f"{type(error).__name__}: {error}"
                break
            if answer == "yes" and calls:
                group = self._group(first, second, reason, calls, functions[file])
                files[file] = merge(files[file], i, j, group)
            else:
                apart.update(
                    frozenset((a.finding_id, b.finding_id))
                    for a in first.members
                    for b in second.members
                )
            # Only this file's items or kept-apart pairs changed.
            best[file] = self._best(files[file], scorer, functions[file], apart)
        return [item.group for items in files.values() for item in items if item.group is not None]

    def _best(
        self,
        items: list[Item],
        scorer: TextScorer,
        functions: dict[str, FunctionSpan | None],
        apart: set[frozenset[str]],
    ) -> tuple[float, int, int] | None:
        return best_pair(items, scorer, functions, self._nearby, self._unclear, apart)

    def _unclear(self, score: float) -> bool:
        return self._ask_from <= score < self._group_at

    def _ask(self, first: Item, second: Item) -> tuple[str, str | None, list[str]]:
        values = {
            "first": [_describe(member) for member in first.members],
            "second": [_describe(member) for member in second.members],
        }
        code = _code([*first.members, *second.members])
        calls: list[str] = []
        for model in self._models:
            response = self._client.ask(
                self._template,
                values,
                code,
                model=model,
                max_tokens=self._max_tokens,
                effort=self._effort,
            )
            if response.call_id:
                calls.append(response.call_id)
            # Only a complete answer counts, as docs/llm-provider.md says: text cut off at
            # max_tokens or by a refusal may hold a yes the model never finished.
            if response.stop_reason is StopReason.COMPLETE:
                answer, reason = parse_answer(response.text)
            else:
                answer, reason = "unsure", None
            if answer != "unsure":
                return answer, reason, calls
        return "unsure", None, calls

    def _group(
        self,
        first: Item,
        second: Item,
        reason: str | None,
        calls: list[str],
        functions: dict[str, FunctionSpan | None],
    ) -> Group:
        members = joined(first, second)
        before = earlier(first, second)
        said = f": {reason}" if reason else ""
        return Group(
            members,
            "llm",
            f"{where(members, functions)}, and a model judged them one issue{said}",
            rule=next((group.rule for group in before if group.rule), None),
            similarity=next(
                (group.similarity for group in before if group.similarity is not None), None
            ),
            llm_call_ids=[*(c for group in before for c in group.llm_call_ids), *calls],
        )


def _highest(best: dict[str, tuple[float, int, int] | None]) -> str | None:
    """The file whose best pair scores highest, the first file in order on a tie, or None when no
    file has a pair left."""
    chosen: str | None = None
    for file, found in best.items():
        if found is not None and (chosen is None or found[0] > best[chosen][0]):
            chosen = file
    return chosen


def parse_answer(text: str) -> tuple[str, str | None]:
    """The model's decision, yes, no or unsure, and its reason on one line. An answer that
    can't be read counts as unsure."""
    match = FENCE.match(text)
    try:
        data = json.loads(match.group(1) if match else text)
    except ValueError:
        return "unsure", None
    if not isinstance(data, dict):
        return "unsure", None
    answer = data.get("same_issue")
    if isinstance(answer, bool):
        answer = "yes" if answer else "no"
    if not isinstance(answer, str) or answer.strip().lower() not in ANSWERS:
        return "unsure", None
    reason = data.get("reason")
    if isinstance(reason, str) and reason.strip():
        reason = " ".join(reason.split())[:REASON_LENGTH]
    else:
        reason = None
    return answer.strip().lower(), reason


def _describe(finding: ScanFinding) -> dict:
    return {
        "tool": finding.tool,
        "rule": finding.rule_id,
        "cwe": list(finding.cwe),
        "message": finding.message,
        "file": finding.file,
        "lines": f"{finding.start_line}-{finding.end_line}",
    }


def _code(findings: list[ScanFinding]) -> list[CodeBlock]:
    """The flagged lines of the findings, once for each place."""
    blocks: dict[tuple[str, int, int], CodeBlock] = {}
    for finding in findings:
        place = (finding.file, finding.start_line, finding.end_line)
        if finding.snippet and place not in blocks:
            blocks[place] = CodeBlock(*place, finding.snippet)
    return list(blocks.values())
