"""The false-positive check: a model decides whether a triage item is a real vulnerability
(T3.3, requirement F4, docs/interfaces.md, Triage API).

The model gets the item's findings and code in a data block, with the prompt triage_verdict.
It can read more of the checkout with the tools of AgentTools, at most MAX_TOOL_CALLS times,
before it answers with a verdict, its reasoning and the lines the reasoning relies on. Every
turn is one call through LLMClient, so each one is cached, charged to the run's budget and
logged, and the verdict lists the IDs of all of them (requirement N3). Its injection_lines are
the comments and strings that look like instructions to an AI in all the code behind it: the
item's, what the tools returned to either model, and the cited lines (requirement N4).

A tool call is the JSON object the prompt shows. deepseek-flash often writes its own tool-call
markup instead, DSML, because the request declares no tools: 144 of its 265 replies on a PyGoat
scan were DSML calls. Those are read too, with the fullwidth bars DeepSeek writes, also when
the opening calls tag or the name in a closing invoke tag is left out. A reply runs
the calls it starts with, and whatever it says after them is dropped: on the Python Benchmark,
deepseek-flash often went on with a tool result it made up. A call that the model only quotes
after other text, such as markup from the scanned code, runs nothing, and so does a call in a
Markdown code fence with text after the fence. Every call is run, within the limit. An answer,
unlike a call, has to be the whole reply. A reply that is neither, such as a data block the
model made up, gets one more turn that says so, since the same prompt would only bring the same
reply back from the cache. That turn doesn't count against the limit. An empty reply gets no
such turn, since an API such as Anthropic's refuses an assistant message without text.

The first model checks every item. When its answer is unsure, can't be used, or was cut off,
the second model decides, if the run has one (docs/evaluation.md, The two models). An answer
can't be used when it isn't one JSON object with a known verdict and some reasoning, when a
true or false positive cites no line that exists in the checkout, or when the model keeps
asking for tools after the limit. A cited line number may be a string of digits, as
deepseek-flash sometimes writes it. Cited lines that don't exist in the checkout are dropped. An
item that no model gives a usable answer for gets the check's own unsure, with its flagged
lines cited, and answered set to False, so a run doesn't save it (app.triage.run).

BudgetExceeded and ProviderError are not caught: the item then has no verdict, and the run
stops, so a later run checks it again.
"""

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from app.adapters import Finding
from app.context.items import Lines, TriageItem, listed
from app.llm.client import LLMClient
from app.llm.templates import data_block, load_template
from app.llm.types import CodeBlock, LLMResponse, Message, StopReason
from app.triage.tools import AgentTools, ToolResult

TEMPLATE = "triage_verdict"
MAX_TOOL_CALLS = 5
# Turns that tell the model its reply was neither a tool call nor an answer, per conversation.
MAX_FORMAT_RETRIES = 1
# deepseek-flash thinks before it answers, and its thinking counts against max_tokens. With
# 4,000 in the pilot, 12 of its 100 replies were cut off (docs/evaluation.md, Pilot triage).
MAX_TOKENS = 12000
VERDICTS = ("true_positive", "false_positive", "unsure")
MAX_REASONING_CHARS = 2000
MAX_CITED_LINES = 20
MAX_MISSING_BRACES = 2
FENCE = re.compile(r"^\s*```(?:json)?\s*\n(.*?)\n\s*```\s*$", re.DOTALL | re.IGNORECASE)
# DeepSeek's tool-call markup, DSML: a calls tag around an invoke tag with each tool's name, and
# a parameter tag for each argument, where string="false" marks a JSON value. The tags are
# written with fullwidth vertical bars, U+FF5C, as in <||DSML|| invoke name="read_file">.
# deepseek-flash sometimes leaves out the opening calls tag, so calls can start at the first
# invoke tag, or the name in the closing invoke tag, as in </||DSML||>.
BAR = "\uff5c"
DSML = rf"<{BAR}+\s*DSML\s*{BAR}+\s*"
END = rf"</{BAR}+\s*DSML\s*{BAR}+\s*"
DSML_CALLS = re.compile(rf"(?:{DSML}calls\s*>|(?={DSML}invoke\b))(.*?){END}calls\s*>", re.DOTALL)
DSML_INVOKE = re.compile(
    DSML + r'invoke\s+name="([^"]+)"\s*>(.*?)' + END + r"(?:invoke\s*)?>", re.DOTALL
)
DSML_PARAMETER = re.compile(
    DSML
    + r'parameter\s+name="([^"]+)"(?:\s+string="(true|false)")?\s*>(.*?)'
    + END
    + r"parameter\s*>",
    re.DOTALL,
)


@dataclass(frozen=True)
class Verdict:
    """The check's result for one item, with the fields of docs/interfaces.md, Verdict."""

    verdict: str
    reasoning: str
    cited_lines: list[Lines]
    injection_suspected: bool
    injection_lines: list[Lines]
    model: str
    """The exact version of the model that gave the verdict, or of the last one asked."""
    llm_calls: list[str] = field(default_factory=list)
    answered: bool = True
    """False when no model gave an answer that could be used, so the verdict is the check's own
    unsure. A run doesn't save such a verdict, and the next run checks the item again. That
    helps where an answer was cut off or empty, since those aren't cached, but an answer that
    came back whole comes back again from the cache."""


@dataclass(frozen=True)
class _Answer:
    verdict: str
    reasoning: str
    cited_lines: list[Lines]


@dataclass(frozen=True)
class _Outcome:
    """What one model made of the item: a usable answer, or why there is none."""

    answer: _Answer | None
    problem: str | None
    model_version: str


class FalsePositiveCheck:
    """Checks the triage items of one scan with the tools for its checkout. effort and
    max_tokens go to every call."""

    def __init__(
        self,
        client: LLMClient,
        tools: AgentTools,
        models: Sequence[str],
        effort: str | None = None,
        max_tokens: int = MAX_TOKENS,
        max_tool_calls: int = MAX_TOOL_CALLS,
    ):
        if not models:
            raise ValueError("the check needs a model")
        self._client = client
        self._tools = tools
        self._models = list(models)
        self._effort = effort
        self._max_tokens = max_tokens
        self._max_tool_calls = max_tool_calls
        self._template = load_template(TEMPLATE)

    def check(self, item: TriageItem) -> Verdict:
        calls: list[str] = []
        injections = set(item.context.injection_lines)
        values, code = item_values(item), item_code(item)
        answer: _Answer | None = None
        model_version, problem = "", ""
        for model in self._models:
            outcome = self._decide(model, item, values, code, calls, injections)
            if outcome.answer is None:
                if answer is None:
                    model_version, problem = outcome.model_version, outcome.problem or ""
                continue
            answer, model_version = outcome.answer, outcome.model_version
            if answer.verdict != "unsure":
                break
        cited = (answer.cited_lines if answer else []) or flagged_lines(item)
        # A model can cite lines it never read, and the score step then shows them to it.
        injections.update(self._tools.injections(cited))
        return Verdict(
            verdict=answer.verdict if answer else "unsure",
            reasoning=(
                answer.reasoning
                if answer
                else f"No model gave an answer that could be used: {problem}."
            ),
            cited_lines=cited,
            injection_suspected=bool(injections),
            injection_lines=sorted(injections),
            model=model_version,
            llm_calls=calls,
            answered=answer is not None,
        )

    def _decide(
        self,
        model: str,
        item: TriageItem,
        values: dict,
        code: list[CodeBlock],
        calls: list[str],
        injections: set[Lines],
    ) -> _Outcome:
        """One model's conversation about the item: tool calls until it answers. The calls'
        IDs go into calls, and the injection lines of what the tools return into injections."""
        history: list[Message] = []
        block = Message("user", data_block(values, code))
        response = self._ask(model, values, code, history, calls)
        tool_calls = 0
        limit_told = False
        format_retries = 0
        while True:
            if response.stop_reason is not StopReason.COMPLETE:
                problem = f"the answer was cut off ({response.stop_reason.value})"
                return _Outcome(None, problem, response.model_version)
            if not response.text.strip():
                return _Outcome(None, "the answer was empty", response.model_version)
            reply = read_reply(response.text)
            if reply is not None and ("tool" not in reply or "verdict" in reply):
                answer, problem = self._answer(reply)
                return _Outcome(answer, problem, response.model_version)
            if reply is not None:
                call, requests = response.text, [reply]
            else:
                call, requests = leading_calls(response.text)
            if not requests and format_retries >= MAX_FORMAT_RETRIES:
                return _Outcome(None, "the answer was not one JSON object", response.model_version)
            if not requests:
                format_retries += 1
                call, result = response.text, _not_a_reply()
            elif tool_calls < self._max_tool_calls:
                room = self._max_tool_calls - tool_calls
                results = [
                    self._tools.call(request, near=item.context.location.file)
                    for request in requests[:room]
                ]
                tool_calls += len(results)
                if len(requests) > room:
                    limit_told = True
                    results.append(_limit_reached(requests[room].get("tool"), self._max_tool_calls))
                result = _together(results)
            elif not limit_told:
                limit_told = True
                result = _limit_reached(requests[0].get("tool"), self._max_tool_calls)
            else:
                problem = f"the model asked for more than {self._max_tool_calls} tool calls"
                return _Outcome(None, problem, response.model_version)
            # Only the calls go back to the model, without what it made up after them. A reply
            # that is only calls keeps its exact text, so its later turns can come from the cache.
            said = response.text if response.text.strip() == call else call
            history += [block, Message("assistant", said)]
            injections.update(result.injection_lines)
            block = Message("user", data_block(result.values, result.code))
            response = self._ask(model, result.values, result.code, history, calls)

    def _ask(
        self,
        model: str,
        values: Mapping[str, object],
        code: Sequence[CodeBlock],
        history: Sequence[Message],
        calls: list[str],
    ) -> LLMResponse:
        response = self._client.ask(
            self._template,
            values,
            code,
            model=model,
            max_tokens=self._max_tokens,
            effort=self._effort,
            history=tuple(history),
        )
        if response.call_id:
            calls.append(response.call_id)
        return response

    def _answer(self, reply: dict) -> tuple[_Answer | None, str | None]:
        verdict = reply.get("verdict")
        if not isinstance(verdict, str) or verdict.strip().lower() not in VERDICTS:
            return None, "the answer has no known verdict"
        verdict = verdict.strip().lower()
        reasoning = reply.get("reasoning")
        if not isinstance(reasoning, str) or not reasoning.strip():
            return None, "the answer has no reasoning"
        reasoning = " ".join(reasoning.split())[:MAX_REASONING_CHARS]
        cited = self._cited(reply.get("cited_lines"))
        if not cited and verdict != "unsure":
            return None, "the answer cites no line that exists in the repository"
        return _Answer(verdict, reasoning, cited), None

    def _cited(self, cited: object) -> list[Lines]:
        """The cited lines that exist in the checkout, without repeats."""
        if not isinstance(cited, list):
            return []
        found: list[Lines] = []
        for entry in cited[:MAX_CITED_LINES]:
            if not isinstance(entry, dict):
                continue
            file = entry.get("file")
            start, end = _line_number(entry.get("start_line")), _line_number(entry.get("end_line"))
            if not isinstance(file, str) or start is None or end is None:
                continue
            relative = self._tools.canonical(file)
            count = None if relative is None else self._tools.line_count(relative)
            if count is None or not 1 <= start <= end <= count:
                continue
            lines = Lines(relative, start, end)
            if lines not in found:
                found.append(lines)
        return found


def item_values(item: TriageItem) -> dict:
    """The values of the item's first data block: what the analyzers said, and where."""
    context = item.context
    values: dict[str, object] = {
        "findings": [_describe(finding) for finding in item.findings],
        "function": (
            None
            if context.function is None
            else {
                "name": context.function.name,
                "lines": f"{context.function.start_line}-{context.function.end_line}",
            }
        ),
    }
    if context.data_flow:
        values["data_flow"] = [
            {
                "step": step.step,
                "file": step.file,
                "lines": f"{step.start_line}-{step.end_line}",
                "message": step.message,
                "code": step.snippet,
            }
            for step in context.data_flow
        ]
    if context.injection_lines:
        values["suspected_instructions"] = listed(context.injection_lines)
    return values


def item_code(item: TriageItem) -> list[CodeBlock]:
    context = item.context
    if not context.code:
        return []
    location = context.location
    return [CodeBlock(location.file, location.start_line, location.end_line, context.code)]


def flagged_lines(item: TriageItem) -> list[Lines]:
    """The lines the item's analyzers flagged, once each, which the check cites when it has
    nothing better."""
    found: list[Lines] = []
    for finding in item.findings:
        location = finding.location
        lines = Lines(location.file, location.start_line, location.end_line)
        if lines not in found:
            found.append(lines)
    return found


def read_reply(text: str) -> dict | None:
    """The JSON object of a reply, also inside a Markdown code fence, or None.

    deepseek-flash sometimes leaves off the last closing brace of a long answer, as in 19 of 257
    severity answers on a PyGoat scan, so a reply that is whole apart from up to two closing
    braces at its end is read with them. Anything else that isn't JSON stays unread."""
    match = FENCE.match(text)
    body = (match.group(1) if match else text).strip()
    for missing in range(MAX_MISSING_BRACES + 1):
        try:
            data = json.loads(body + "}" * missing)
        except ValueError:
            continue
        return data if isinstance(data, dict) else None
    return None


def leading_calls(text: str) -> tuple[str, list[dict]]:
    """The tool calls a reply starts with, as one JSON object or as DSML, with the text of the
    calls alone, or an empty text and list when the reply starts with anything else. What the
    reply says after the calls is left out."""
    start = text.lstrip()
    if start.startswith("{"):
        try:
            data, end = json.JSONDecoder().raw_decode(start)
        except ValueError:
            return "", []
        if isinstance(data, dict) and "tool" in data and "verdict" not in data:
            return start[:end], [data]
        return "", []
    match = DSML_CALLS.match(start)
    if match is None:
        return "", []
    calls = dsml_calls(match.group(0))
    return (match.group(0), calls) if calls else ("", [])


def dsml_calls(text: str) -> list[dict]:
    """The tool calls of a reply that is nothing but DeepSeek's DSML markup, each as {"tool":
    name, ...its arguments}, or an empty list for any other reply."""
    if not DSML_CALLS.search(text) or DSML_CALLS.sub("", text).strip():
        return []
    calls = []
    for name, body in DSML_INVOKE.findall(text):
        call: dict[str, object] = {"tool": name}
        for parameter, is_string, value in DSML_PARAMETER.findall(body):
            if is_string == "false":
                try:
                    value = json.loads(value)
                except ValueError:
                    pass
            call[parameter] = value
        calls.append(call)
    return calls


def _together(results: list[ToolResult]) -> ToolResult:
    """One tool result as it is, or several in one data block, in the order they were asked."""
    if len(results) == 1:
        return results[0]
    return ToolResult(
        {"tool_results": [result.values["tool_result"] for result in results]},
        [block for result in results for block in result.code],
        [lines for result in results for lines in result.injection_lines],
    )


def _describe(finding: Finding) -> dict:
    location = finding.location
    return {
        "tool": finding.tool,
        "rule": finding.rule_id,
        "cwe": list(finding.cwe),
        "message": finding.message,
        "file": location.file,
        "lines": f"{location.start_line}-{location.end_line}",
    }


def _not_a_reply() -> ToolResult:
    message = (
        "your reply was neither a tool call nor a verdict: reply with one JSON object, as the "
        "instructions show"
    )
    return ToolResult({"tool_result": {"error": message}}, [])


def _limit_reached(tool: object, limit: int) -> ToolResult:
    message = f"the limit of {limit} tool calls is reached, give your verdict now"
    return ToolResult({"tool_result": {"tool": str(tool), "error": message}}, [])


def _line_number(value: object) -> int | None:
    """A line number, also one written as a string of digits, as deepseek-flash sometimes
    writes the cited lines, or None."""
    if isinstance(value, str) and value.strip().isascii() and value.strip().isdigit():
        return int(value)
    return value if isinstance(value, int) and not isinstance(value, bool) else None
