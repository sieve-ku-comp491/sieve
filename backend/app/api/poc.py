"""The PoC endpoints of a report: its guide, the guide's approval and the sandbox check
(docs/poc.md, requirement S1).

The API has neither LLM keys nor the Docker socket, so a guide from the model and a check are
jobs that the worker runs, and those endpoints answer 202 with the job. Before it queues a check,
the API checks what it can, so the client hears at once that a guide is missing or not
approved. app.main includes this router, so its routes pass the token and Host checks, and each
one that changes data needs a JSON body and refuses other web pages (json_from_the_ui).
"""

from dataclasses import asdict
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import Settings, get_settings
from app.api.models import PocApprovalIn, PocEditIn, PocOut, PocQueued
from app.api.security import json_from_the_ui
from app.poc.jobs import CHECK, GUIDE, PocJob, PocJobs
from app.poc.models import NoGuide, PocError, PocInvalid
from app.poc.postgres import PostgresPocStore
from app.poc.service import PocService
from app.poc.targets import NoTarget, load_targets
from app.reports import NotApproved, ReportError, ReportInvalid, UnknownReport
from app.reports.postgres import PostgresReportStore

router = APIRouter(tags=["poc"])
CHANGES = [Depends(json_from_the_ui)]
REFUSED = {
    404: {"description": "no such report"},
    409: {
        "description": "no local copy runs the code, the guide is missing or not approved, or "
        "a newer version was saved, with why in detail"
    },
    422: {"description": "the steps or the PoC break the rules, with what is wrong in detail"},
}


class Pocs:
    def __init__(self, settings: Settings):
        if not settings.database_url:
            raise HTTPException(503, "DATABASE_URL is not set")
        self.service = PocService(
            PostgresPocStore(settings.database_url),
            PostgresReportStore(settings.database_url),
            load_targets(),
        )
        self.jobs = PocJobs(settings.database_url)

    def out(self, report_id: str) -> dict:
        versions = self.service.versions(report_id)
        checks = self.service.checks(report_id)
        current = versions[-1] if versions else None
        latest = next((c for c in checks if current and c.guide_version == current.version), None)
        try:
            target = self.service.target(report_id)
            target_out = {
                "name": target.name,
                "image": target.image,
                "commit": target.commit,
                "base_url": target.base_url,
            }
            problem = None
        except NoTarget as error:
            target_out, problem = None, str(error)
        return {
            "report_id": report_id,
            "target": target_out,
            "target_problem": problem,
            "guide": None if current is None else asdict(current),
            "versions": [asdict(guide) for guide in versions],
            "checks": [asdict(check) | {"id": check.check_id} for check in checks],
            "status": None if latest is None else latest.status,
            "guide_job": _job(self.jobs.latest(report_id, GUIDE)),
            "check_job": _job(self.jobs.latest(report_id, CHECK)),
        }


def get_pocs(settings: Annotated[Settings, Depends(get_settings)]) -> Pocs:
    return Pocs(settings)


Service = Annotated[Pocs, Depends(get_pocs)]


def _job(job: PocJob | None) -> dict | None:
    return None if job is None else {"id": job.id, "status": job.status, "error": job.error}


def _refusal(error: Exception) -> HTTPException:
    if isinstance(error, UnknownReport):
        return HTTPException(404, "no such report")
    if isinstance(error, NoTarget):
        return HTTPException(409, str(error))
    if isinstance(error, LookupError):
        return HTTPException(404, "no such report")
    if isinstance(error, PocInvalid):
        return HTTPException(422, "; ".join(error.problems))
    if isinstance(error, ReportInvalid):
        return HTTPException(422, "; ".join(error.problems))
    if isinstance(error, NotApproved):
        return HTTPException(409, "; ".join(error.reasons))
    return HTTPException(409, str(error))


ERRORS = (LookupError, ReportError, PocError)


@router.get("/reports/{report_id}/poc", response_model=PocOut, responses=REFUSED)
def get_poc(report_id: UUID, pocs: Service):
    """The report's PoC guide with every version, every check, the local copy it runs against,
    and the latest jobs."""
    try:
        return pocs.out(str(report_id))
    except ERRORS as error:
        raise _refusal(error) from error


@router.post(
    "/reports/{report_id}/poc",
    response_model=PocQueued,
    status_code=202,
    responses=REFUSED,
    dependencies=CHANGES,
)
def draft_poc(report_id: UUID, pocs: Service):
    """Queues a new version of the guide from the model. Send an empty JSON object. Refused with
    409 when no local copy of the target runs the report's code."""
    try:
        pocs.service.target(str(report_id))
        job = pocs.jobs.queue(str(report_id), GUIDE)
    except ERRORS as error:
        raise _refusal(error) from error
    return {"report_id": report_id, "job": _job(job)}


@router.patch(
    "/reports/{report_id}/poc", response_model=PocOut, responses=REFUSED, dependencies=CHANGES
)
def edit_poc(report_id: UUID, body: PocEditIn, pocs: Service):
    """Saves the reviewer's steps and PoC as the next version, which needs an approval before
    it runs."""
    try:
        pocs.service.edit(str(report_id), body.steps, body.poc, body.editor, body.version)
        return pocs.out(str(report_id))
    except ERRORS as error:
        raise _refusal(error) from error


@router.post(
    "/reports/{report_id}/poc/approve",
    response_model=PocOut,
    responses=REFUSED,
    dependencies=CHANGES,
)
def approve_poc(report_id: UUID, body: PocApprovalIn, pocs: Service):
    """A person's approval of one version of the guide, which has to be the latest."""
    try:
        pocs.service.approve(str(report_id), body.version, body.approver)
        return pocs.out(str(report_id))
    except ERRORS as error:
        raise _refusal(error) from error


@router.post(
    "/reports/{report_id}/poc/check",
    response_model=PocQueued,
    status_code=202,
    responses=REFUSED,
    dependencies=CHANGES,
)
def check_poc(report_id: UUID, pocs: Service):
    """Queues a run of the approved guide's PoC in the sandbox. Send an empty JSON object.
    Refused with 409 when there is no guide, the latest version isn't approved, or no local copy
    runs the report's code."""
    try:
        pocs.service.approved_findings(str(report_id))
        guide = pocs.service.current(str(report_id))
        if guide is None:
            raise NoGuide("the report has no PoC guide")
        if not guide.approved:
            raise NotApproved([f"PoC guide version {guide.version} is not approved"])
        pocs.service.target(str(report_id))
        job = pocs.jobs.queue(str(report_id), CHECK)
    except ERRORS as error:
        raise _refusal(error) from error
    return {"report_id": report_id, "job": _job(job)}
