"""The report endpoints: draft, edit, approve and export through the report service (F5, F6).

The API has no LLM keys, so a draft is a job that the worker runs, and these endpoints answer
202 with it. The report service checks both approvals when it exports. app.main includes this
router, so its routes pass the token and Host checks, and each one that changes data also needs
a JSON body and refuses other web pages (json_from_the_ui).
"""

from dataclasses import asdict
from pathlib import PurePath
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response
from fastapi.responses import FileResponse

from app.api.deps import Settings, get_settings
from app.api.models import (
    DraftIn,
    DraftQueued,
    Exported,
    ExportIn,
    ItemReport,
    ReportEditIn,
    ReportOut,
    TextApprovalIn,
)
from app.api.security import json_from_the_ui
from app.poc.postgres import PostgresPocStore
from app.poc.service import PocService
from app.poc.targets import load_targets
from app.reports import (
    MarkdownFormat,
    NotApproved,
    Report,
    ReportError,
    ReportInvalid,
    ReportService,
    ReportText,
    UnknownFormat,
    UnknownReport,
)
from app.reports.jobs import DraftJob, ReportJobs
from app.reports.postgres import PostgresReportStore

router = APIRouter(tags=["reports"])
CHANGES = [Depends(json_from_the_ui)]
REFUSED = {
    404: {"description": "no such finding or report"},
    409: {"description": "an approval is missing, or the report changed, with why in detail"},
    422: {"description": "the text is not a complete report, with what is wrong in detail"},
}


class Reports:
    def __init__(self, settings: Settings):
        if not settings.database_url:
            raise HTTPException(503, "DATABASE_URL is not set")
        store = PostgresReportStore(settings.database_url, data_dir=settings.data_dir)
        # The approved PoC guide goes into the preview and the export (docs/poc.md).
        self.pocs = PocService(PostgresPocStore(settings.database_url), store, load_targets())
        self.service = ReportService(store, None, settings.exports_dir, proofs=self.pocs.proof)
        self.jobs = ReportJobs(settings.database_url)
        self.store = store

    def out(self, report_id: str) -> dict:
        stored = self.store.get_report(report_id)
        versions = self.service.versions(report_id)
        current = versions[-1]
        job = self.jobs.item(stored.finding_ids[0]).job
        try:
            refusals = self.service.export_check(report_id)
        except ReportError as error:
            refusals = _reasons(error)
        proof = self.pocs.proof(report_id)
        report = Report.of(report_id, stored.finding_ids, current, stored.status, proof=proof)
        return {
            "id": report_id,
            "finding_ids": list(stored.finding_ids),
            "status": stored.status,
            "exported_at": stored.exported_at,
            "exported_by": stored.exported_by,
            "export_path": stored.export_path,
            "exports": [asdict(done) for done in stored.exports],
            "text": _text(current),
            "versions": [_text(text) for text in versions],
            "markdown": MarkdownFormat().render(report),
            "refusals": refusals,
            "draft_job": _job(job),
        }


def get_reports(settings: Annotated[Settings, Depends(get_settings)]) -> Reports:
    return Reports(settings)


Service = Annotated[Reports, Depends(get_reports)]


def _reasons(error: Exception) -> list[str]:
    if isinstance(error, NotApproved):
        return error.reasons
    if isinstance(error, ReportInvalid):
        return error.problems
    return [str(error)]


def _refusal(error: Exception) -> HTTPException:
    if isinstance(error, UnknownReport):
        return HTTPException(404, "no such report")
    if isinstance(error, UnknownFormat):
        return HTTPException(422, f"no report format {error}")
    if isinstance(error, LookupError):
        return HTTPException(404, "no such finding")
    status = 422 if isinstance(error, ReportInvalid) else 409
    return HTTPException(status, "; ".join(_reasons(error)))


def _text(text: ReportText) -> dict:
    fields = asdict(text)
    severity = fields.pop("severity")
    return {
        **fields,
        "cvss_v4_vector": severity["vector"],
        "cvss_v4_score": severity["score"],
        "cvss_v4_level": severity["level"],
    }


def _job(job: DraftJob | None) -> dict | None:
    return None if job is None else {"id": job.id, "status": job.status, "error": job.error}


@router.get("/findings/{finding_id}/report", response_model=ItemReport, responses=REFUSED)
def get_finding_report(finding_id: UUID, reports: Service):
    """The report of the finding, or of its duplicate group, with the latest draft job. Both
    are null before anyone asked for a draft."""
    try:
        item = reports.jobs.item(str(finding_id))
        report = None if item.report_id is None else reports.out(item.report_id)
    except (LookupError, ReportError) as error:
        raise _refusal(error) from error
    return {"report": report, "draft_job": _job(item.job)}


@router.post(
    "/reports",
    response_model=DraftQueued,
    status_code=202,
    responses=REFUSED,
    dependencies=CHANGES,
)
def draft_report(body: DraftIn, reports: Service, response: Response):
    """Queues the draft of the report of an approved finding. Answers 200 with the report's ID
    when it has one already, and queues nothing then."""
    try:
        item = reports.jobs.queue_draft(str(body.finding_id))
    except (LookupError, ReportError) as error:
        raise _refusal(error) from error
    if item.report_id is not None:
        response.status_code = 200
    return {"report_id": item.report_id, "draft_job": _job(item.job)}


@router.get("/reports/{report_id}", response_model=ReportOut, responses=REFUSED)
def get_report(report_id: UUID, reports: Service):
    """The report with every version of its text and what is missing before export."""
    try:
        return reports.out(str(report_id))
    except (LookupError, ReportError) as error:
        raise _refusal(error) from error


@router.patch(
    "/reports/{report_id}", response_model=ReportOut, responses=REFUSED, dependencies=CHANGES
)
def edit_report(report_id: UUID, body: ReportEditIn, reports: Service):
    """Saves the reviewer's change as a new version, which needs a new approval. Refused with
    409 when a newer version than the one the reviewer edited was saved."""
    fields = body.model_dump(exclude={"editor", "version"}, exclude_none=True)
    try:
        reports.service.edit(str(report_id), fields, body.editor, body.version)
        return reports.out(str(report_id))
    except (LookupError, ReportError) as error:
        raise _refusal(error) from error


@router.post(
    "/reports/{report_id}/redraft",
    response_model=DraftQueued,
    status_code=202,
    responses=REFUSED,
    dependencies=CHANGES,
)
def redraft_report(report_id: UUID, reports: Service):
    """Queues a new draft from the model, as the next version. Send an empty JSON object."""
    try:
        stored = reports.store.get_report(str(report_id))
        job = reports.jobs.queue_redraft(str(report_id), stored.finding_ids[0])
    except (LookupError, ReportError) as error:
        raise _refusal(error) from error
    return {"report_id": report_id, "draft_job": _job(job)}


@router.post(
    "/reports/{report_id}/approve",
    response_model=ReportOut,
    responses=REFUSED,
    dependencies=CHANGES,
)
def approve_report(report_id: UUID, body: TextApprovalIn, reports: Service):
    """A person's approval of one version of the text, which has to be the latest."""
    try:
        reports.service.approve_text(str(report_id), body.version, body.approver)
        return reports.out(str(report_id))
    except (LookupError, ReportError) as error:
        raise _refusal(error) from error


@router.post(
    "/reports/{report_id}/export",
    response_model=Exported,
    responses=REFUSED,
    dependencies=CHANGES,
)
def export_report(report_id: UUID, body: ExportIn, reports: Service):
    """Writes the report in the chosen format to the exports folder and returns it. A report is
    exported once per format. Refused with 409, and no file is written, unless every finding
    is decided with an approval and the current text is approved (requirement F5). An unknown
    format is 422."""
    try:
        content = reports.service.export(str(report_id), body.exported_by, body.format)
        stored = reports.store.get_report(str(report_id))
    except (LookupError, ReportError) as error:
        raise _refusal(error) from error
    done = next(done for done in stored.exports if done.format == body.format)
    return {"report_id": report_id, "format": body.format, "path": done.path, "markdown": content}


@router.get("/reports/{report_id}/exports/{format}", response_class=FileResponse, responses=REFUSED)
def download_report(report_id: UUID, format: str, reports: Service):
    """The file that an export wrote, to save it: whoever uses Sieve from another machine can't
    reach the exports folder."""
    try:
        stored = reports.store.get_report(str(report_id))
    except LookupError as error:
        raise _refusal(error) from error
    done = next((done for done in stored.exports if done.format == format), None)
    if done is None:
        raise HTTPException(404, "the report wasn't exported in this format")
    path = reports.service.exports_dir / PurePath(done.path).name
    if not path.is_file():
        raise HTTPException(404, "the exported file is gone")
    # Such as .hackerone.md, so the files of two formats don't get the same name.
    name = f"sieve-report-{str(report_id)[:8]}{''.join(path.suffixes)}"
    return FileResponse(path, media_type="application/octet-stream", filename=name)
