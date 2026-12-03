"""What the model is asked for a PoC guide, and what its answer must look like.

The prompt template is app/llm/prompts/poc_guide.md. As for a report's draft, everything about
the finding goes to the model as data, including the code, which the report store reads and
masks as for a draft (app.reports.postgres), so a secret Gitleaks found stays hidden.
"""

import json
import re

from app.poc.models import PocDraftError, PocGuide, problems
from app.poc.targets import Target
from app.reports.models import FindingContext, Location, ReportText

TEMPLATE = "poc_guide"
FENCE = re.compile(r"^\s*```(?:json)?\s*\n(.*?)\n\s*```\s*$", re.DOTALL | re.IGNORECASE)
STEP_NUMBER = re.compile(r"^\s*(?:step\s*)?\d+\s*[.):]\s+", re.IGNORECASE)


def prompt_values(
    context: FindingContext,
    report: ReportText,
    target: Target,
    retry: int = 0,
    retry_problems: list[str] | None = None,
) -> dict:
    values: dict = {
        "target": {"app": target.name, "base_url": target.base_url},
        "rules": [
            {"tool": rule.tool, "rule": rule.rule_id, "message": rule.message}
            for rule in context.rules
        ],
        "cwes": list(context.cwes),
        "locations": [_where(location) for location in context.locations],
        "verdict_reasoning": context.reasoning,
        "cited_lines": [_where(location) for location in context.cited_lines],
        "report": {
            "title": report.title,
            "summary": report.summary,
            "steps_to_reproduce": list(report.steps_to_reproduce),
        },
        "injection_suspected": context.injection_suspected,
    }
    if retry:
        values["retry"] = retry
        values["problems"] = list(retry_problems or [])
    return values


def parse_guide(answer: str, target: Target, llm_call_id: str) -> PocGuide:
    """The model's JSON answer as an unsaved guide (version 0). Raises PocDraftError when it
    isn't a guide the sandbox can run, so nothing half-finished is saved."""
    try:
        data = json.loads(_unfenced(answer))
    except ValueError:
        raise PocDraftError("the answer is not a JSON object") from None
    if not isinstance(data, dict) or set(data) != {"steps", "poc"}:
        raise PocDraftError("the answer is not an object with steps and poc")
    if not isinstance(data["steps"], list) or not all(isinstance(s, str) for s in data["steps"]):
        raise PocDraftError("steps is not a list of texts")
    steps = tuple(STEP_NUMBER.sub("", step).strip() for step in data["steps"])
    found = problems(steps, data["poc"])
    if found:
        raise PocDraftError("the answer is not a PoC the sandbox runs: " + "; ".join(found))
    return PocGuide(
        version=0,
        source="llm_draft",
        target=target.name,
        steps=steps,
        poc=data["poc"],
        llm_call_id=llm_call_id,
    )


def _unfenced(answer: str) -> str:
    match = FENCE.match(answer)
    return (match.group(1) if match else answer).strip()


def _where(location: Location) -> dict:
    return {"file": location.file, "lines": location.as_text()}
