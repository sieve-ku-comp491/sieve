"""The score step: a model chooses the CVSS v4.0 base metrics of a triage item, each with a
one-line justification, and Sieve computes the score from the vector with FIRST's algorithm
(T3.4, requirement F4, docs/interfaces.md, Triage API, Severity).

The model never chooses the score. It gets the item's findings and code, the verdict with its
reasoning, and the code of the cited lines that are outside the item's code, with the prompt
triage_severity. What looks like instructions to an AI in either code is listed for it as
suspected_instructions. Every item is scored, also a false positive or an unsure one, because the
reviewer may decide otherwise. With cvss_v31, for evaluation runs on CVEs that only have a v3.1
vector, the model also chooses the 8 v3.1 base metrics (requirement F4, test 4).

The first model answers first. An answer that was cut off, isn't one JSON object, lacks a
metric or a justification, or makes a vector that app.cvss refuses goes to the second model, if
the run has one. One call per model, without tools. When no model gives a usable answer, the
item gets no severity, and so no verdict is saved for it, and the next run tries again. A
cut-off answer isn't cached, so the next run asks the model again, but an answer that came back
complete is answered again from the cache: only another model or a changed prompt helps then.

With samples above 1, each model is asked that many times, because the same model can choose
other metrics when it is asked again, and the vote makes the severity depend less on one answer.
The vote takes the level that most of the model's usable answers have, the earliest answer's of
the levels that tie, with the vector and justifications of the earliest answer at that level.
The most common level is the one most likely to be right when the level is what counts, and one
answer's vector stays whole, so its justifications fit together. A vote on each metric alone can
make a vector that no answer gave, with a higher score than most of them: C:H/I:N, C:N/I:H and
C:H/I:H vote for C:H/I:H. In an evaluation run, the v4.0 and the v3.1 vector are voted on apart,
so they can come from different answers. The second model is asked only when none of the first
model's answers is usable.
"""

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field

from app.context.items import Lines, TriageItem, listed
from app.cvss import BASE_METRICS, PREFIX, V31_METRICS, V31_PREFIX, VectorError, score_v4, score_v31
from app.llm.client import LLMClient
from app.llm.templates import load_template
from app.llm.types import CodeBlock, StopReason
from app.triage.check import Verdict, item_code, item_values, read_reply
from app.triage.tools import AgentTools

TEMPLATE = "triage_severity"
# The model thinks before it answers, and its thinking counts against max_tokens. With 8,000,
# 14 of its 257 answers on a PyGoat scan were cut off.
MAX_TOKENS = 16000
MAX_JUSTIFICATION_CHARS = 300


@dataclass(frozen=True)
class Cvss:
    """A vector with its score and level, and one justification for each base metric."""

    vector: str
    score: float
    level: str
    justifications: dict[str, str]


@dataclass(frozen=True)
class Severity:
    """The score step's result, with the fields of docs/interfaces.md, Severity."""

    cvss_v4: Cvss
    cvss_v31: Cvss | None
    model: str
    """The exact version of the model whose metrics these are."""
    llm_calls: list[str] = field(default_factory=list)
    """Every call of the step, the ones whose answers couldn't be used too."""


class SeverityScore:
    """Scores the items of one scan. tools reads the cited lines outside an item's code, with
    the scan's findings masked."""

    def __init__(
        self,
        client: LLMClient,
        tools: AgentTools,
        models: Sequence[str],
        effort: str | None = None,
        max_tokens: int = MAX_TOKENS,
        cvss_v31: bool = False,
        samples: int = 1,
    ):
        if not models:
            raise ValueError("the score step needs a model")
        if samples < 1:
            raise ValueError("the score step needs at least one sample")
        self._client = client
        self._tools = tools
        self._models = list(models)
        self._effort = effort
        self._max_tokens = max_tokens
        self._cvss_v31 = cvss_v31
        self._samples = samples
        self._template = load_template(TEMPLATE)

    def score(self, item: TriageItem, verdict: Verdict) -> Severity | None:
        values = {
            **item_values(item),
            "verdict": verdict.verdict,
            "reasoning": verdict.reasoning,
            "cited_lines": listed(verdict.cited_lines),
        }
        if self._cvss_v31:
            values["cvss_v31"] = True
        cited = self._cited_code(item, verdict)
        code = item_code(item) + cited
        shown = [Lines(block.path, block.start_line, block.end_line) for block in cited]
        suspected = {*item.context.injection_lines, *self._tools.injections(shown)}
        if suspected:
            values["suspected_instructions"] = listed(sorted(suspected))
        calls: list[str] = []
        for model in self._models:
            answers: list[tuple[Cvss, Cvss | None, str]] = []
            for sample in range(self._samples):
                response = self._client.ask(
                    self._template,
                    values,
                    code,
                    model=model,
                    max_tokens=self._max_tokens,
                    effort=self._effort,
                    sample=sample,
                )
                if response.call_id:
                    calls.append(response.call_id)
                if response.stop_reason is not StopReason.COMPLETE:
                    continue
                reply = read_reply(response.text)
                v4 = _cvss(reply, "cvss_v4", PREFIX, BASE_METRICS, score_v4)
                v31 = _cvss(reply, "cvss_v31", V31_PREFIX, V31_METRICS, score_v31)
                if v4 is not None and (v31 is not None or not self._cvss_v31):
                    answers.append((v4, v31, response.model_version))
            if answers:
                v4, _, version = answers[_vote([answer[0] for answer in answers])]
                v31 = None
                if self._cvss_v31:
                    v31 = answers[_vote([answer[1] for answer in answers])][1]
                return Severity(v4, v31, version, calls)
        return None

    def _cited_code(self, item: TriageItem, verdict: Verdict) -> list[CodeBlock]:
        """The cited lines that the item's code doesn't hold, read through the tools."""
        location = item.context.location
        blocks = []
        for cited in verdict.cited_lines:
            inside = (
                cited.file == location.file
                and location.start_line <= cited.start_line
                and cited.end_line <= location.end_line
                and bool(item.context.code)
            )
            lines = None if inside else self._tools.lines(cited.file)
            if lines is not None:
                end = min(cited.end_line, len(lines))
                text = "\n".join(lines[cited.start_line - 1 : end])
                blocks.append(CodeBlock(cited.file, cited.start_line, end, text))
        return blocks


def _vote(answers: Sequence[Cvss | None]) -> int:
    """The index of the earliest answer with the level that most answers have, the earliest
    answer's of the levels that tie."""
    levels = [answer.level if answer else None for answer in answers]
    counts = Counter(levels)
    # max() keeps the first of the levels with the most votes, so a tie goes to the earliest.
    return levels.index(max(levels, key=counts.__getitem__))


def _cvss(reply, key: str, prefix: str, metrics: Sequence[str], score) -> Cvss | None:
    """The vector, score, level and justifications of one CVSS version in the reply, or None
    when they are incomplete or make no valid vector."""
    if not isinstance(reply, dict) or not isinstance(reply.get(key), dict):
        return None
    chosen = reply[key]
    values, justifications = [], {}
    for metric in metrics:
        entry = chosen.get(metric)
        if not isinstance(entry, dict):
            return None
        value, why = entry.get("value"), entry.get("justification")
        if not isinstance(value, str) or not isinstance(why, str) or not why.strip():
            return None
        values.append(f"{metric}:{value.strip().upper()}")
        justifications[metric] = " ".join(why.split())[:MAX_JUSTIFICATION_CHARS]
    try:
        severity = score(prefix + "/".join(values))
    except VectorError:
        return None
    return Cvss(severity.vector, severity.score, severity.level, justifications)
