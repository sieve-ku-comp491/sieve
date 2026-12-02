"""A report's PoC guide and the sandbox checks of its PoC (docs/poc.md).

A guide has the steps a person follows to reproduce the finding and the PoC that the sandbox
runs: HTTP requests to the local copy of the target and the text the last answer must contain.
Like a report's text, every draft and edit of a guide is a new version, and a person approves a
version before it goes into the exported report.
"""

import json
from dataclasses import dataclass, field
from datetime import datetime

from app.poc import sandbox_runner
from app.reports.models import CONTROL, MAX_ITEM_LENGTH, MAX_ITEMS

MAX_POC_CHARS = 20_000


class PocError(Exception):
    """A PoC operation that can't be done."""


class PocInvalid(PocError):
    """Steps or a PoC that break the rules, so nothing is saved."""

    def __init__(self, problems: list[str]):
        self.problems = problems
        super().__init__("; ".join(problems))


class PocDraftError(PocError):
    """The model's answer can't be used as a guide. No guide is saved."""


class NoGuide(PocError):
    """The report has no PoC guide yet, so there is nothing to check or approve."""


@dataclass(frozen=True)
class PocGuide:
    """One version of a report's PoC guide."""

    version: int
    source: str  # llm_draft or reviewer_edit
    target: str
    steps: tuple[str, ...]
    poc: dict = field(hash=False)
    llm_call_id: str | None = None
    author: str | None = None
    approved_by: str | None = None
    approved_at: datetime | None = None
    created_at: datetime | None = None
    guide_id: str | None = None

    @property
    def approved(self) -> bool:
        return self.approved_at is not None


@dataclass(frozen=True)
class PocCheck:
    """One run of a guide's PoC in the sandbox. status is verified, not_verified or error."""

    check_id: str
    guide_version: int
    status: str
    reason: str
    target: str
    target_image: str
    target_image_id: str | None
    runner_image: str
    runner_image_id: str | None
    log: str
    started_at: datetime
    finished_at: datetime


REQUEST_ORDER = ("method", "path", "headers", "form", "json", "body", "extract")


def ordered(poc: dict) -> dict:
    """The PoC with its keys in the order a person reads them: the requests, each with its
    method and path first, then the success condition. PostgreSQL's jsonb keeps keys sorted by
    length, which would put success first."""
    requests = [
        {key: request[key] for key in REQUEST_ORDER if key in request}
        | {key: value for key, value in request.items() if key not in REQUEST_ORDER}
        if isinstance(request, dict)
        else request
        for request in poc.get("requests", [])
    ]
    success = poc.get("success")
    if isinstance(success, dict):
        success = {k: success[k] for k in ("status", "body_contains") if k in success} | success
    rest = {key: value for key, value in poc.items() if key not in ("requests", "success")}
    return {"requests": requests, "success": success} | rest


def problems(steps: tuple[str, ...], poc: object) -> list[str]:
    """Why steps and a PoC can't be saved: the PoC rules of the sandbox, at least one step, no
    empty step and no control character, and the limits of a report's steps."""
    found = list(sandbox_runner.validate(poc))
    if not steps:
        found.append("steps has no step")
    if len(steps) > MAX_ITEMS:
        found.append(f"steps has more than {MAX_ITEMS} entries")
    for number, step in enumerate(steps, 1):
        if not isinstance(step, str) or not step.strip():
            found.append(f"step {number} is empty")
        elif len(step) > MAX_ITEM_LENGTH:
            found.append(f"step {number} is longer than {MAX_ITEM_LENGTH} characters")
        elif CONTROL.search(step):
            found.append(f"step {number} has a control character")
    if not found and len(json.dumps(poc)) > MAX_POC_CHARS:
        found.append(f"the PoC is longer than {MAX_POC_CHARS} characters")
    return found
