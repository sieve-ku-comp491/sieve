"""The scan endpoints: the scans, the review queue of one scan and the code of its checkout."""

from collections.abc import Iterator
from datetime import UTC, datetime
from itertools import batched
from pathlib import Path, PurePosixPath
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse

from app.api.deps import Settings, get_reader, get_scan_service, get_settings
from app.api.findings import MAX_CODE_LINES, ScanCode, checkout_dir, masked_lines
from app.api.models import (
    Code,
    FindingPage,
    Level,
    Scan,
    ScanDetail,
    ScanStarted,
    StartScan,
    State,
    ToolSeverity,
    TriageStarted,
    Verdict,
)
from app.api.security import json_from_the_ui
from app.checkout import CheckoutError, CheckoutReader
from app.llm.keys import KeyStore, models_for
from app.reports.findings import file_name, render_finding, render_head
from app.runner.manifest import ManifestError
from app.scan import OutOfScope, RefError, ScanService, ScopeError, UrlError
from app.scan.service import NoQueue, PluginChoiceError
from app.store.queries import FindingFilter, FindingsReader
from app.triage.run import ask_triage

router = APIRouter(prefix="/scans", tags=["scans"])

Reader = Annotated[FindingsReader, Depends(get_reader)]
Service = Annotated[ScanService, Depends(get_scan_service)]

# The findings whose details download_findings reads at once.
FILE_BATCH = 200


@router.post(
    "",
    status_code=202,
    response_model=ScanStarted,
    dependencies=[Depends(json_from_the_ui)],
    responses={
        403: {
            "description": "the repository is not in the scope, or the request comes from"
            " a web page other than the review web app"
        },
        415: {"description": "the body is not application/json"},
        422: {
            "description": "the URL or the commit breaks the rules of requirement F2, or the "
            "list of plug-ins is empty or names one that doesn't exist or is turned off, or "
            "every plug-in is turned off"
        },
        500: {"description": "the scope file or a plug-in manifest can't be loaded"},
    },
)
def start_scan(body: StartScan, service: Service):
    """Starts a scan of a repository in GET /scope (requirement F2). Like every endpoint
    that changes data, it takes only a JSON body and refuses other web pages by their Origin
    (json_from_the_ui). The scope check runs next, and a refused repository gets an error with
    nothing created. Otherwise the scan is
    queued as a background job: read its progress with GET /scans/{scan_id}."""
    try:
        started = service.start_scan(body.repo_url, body.commit, body.plugins)
    except OutOfScope as error:
        raise HTTPException(403, str(error)) from None
    except (UrlError, RefError, PluginChoiceError) as error:
        raise HTTPException(422, str(error)) from None
    except (ScopeError, ManifestError) as error:
        raise HTTPException(500, str(error)) from None
    except NoQueue as error:
        raise HTTPException(503, str(error)) from None
    return ScanStarted(
        scan_id=started.scan_id, job_id=started.job_id, repo_url=started.repo_url, status="queued"
    )


@router.get("", response_model=list[Scan])
def list_scans(
    reader: Reader,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=1_000_000)] = 0,
):
    """The scans, newest first."""
    return reader.list_scans(limit, offset)


@router.get("/{scan_id}", response_model=ScanDetail)
def get_scan(scan_id: UUID, reader: Reader):
    """One scan with its plug-in runs, its latest triage run and its findings per state."""
    scan = reader.get_scan(str(scan_id))
    if scan is None:
        raise HTTPException(404, "no such scan")
    return scan


@router.post(
    "/{scan_id}/triage",
    status_code=202,
    response_model=TriageStarted,
    dependencies=[Depends(json_from_the_ui)],
    responses={
        404: {"description": "no such scan"},
        409: {
            "description": "no API key is connected, triage is off, the scan hasn't ended as "
            "completed or partial, has no findings, or is being triaged already"
        },
    },
)
def start_triage(
    scan_id: UUID, reader: Reader, settings: Annotated[Settings, Depends(get_settings)]
):
    """Queues a triage run of the scan, as the worker does by itself after a scan: for one that
    ended before its account connected an API key, or whose last run failed or stopped at its
    budget. Findings that have a verdict keep it."""
    if not reader.scan_exists(str(scan_id)):
        raise HTTPException(404, "no such scan")
    models = settings.models
    if settings.accounts:
        models = models_for([key.provider for key in KeyStore(settings.database_url).saved()])
    if not models:
        missing = "connect an API key first" if settings.accounts else "triage is turned off"
        raise HTTPException(409, missing)
    try:
        run_id, job_id = ask_triage(settings.database_url, str(scan_id), models)
    except ValueError as error:
        raise HTTPException(409, str(error)) from None
    return {"triage_run_id": run_id, "job_id": job_id}


def finding_filter(
    status: Annotated[list[State] | None, Query(description="the finding's state")] = None,
    tool: Annotated[list[str] | None, Query(description="the plug-in, such as semgrep")] = None,
    severity: Annotated[list[Level] | None, Query(description="the CVSS v4.0 level")] = None,
    verdict: Annotated[list[Verdict] | None, Query()] = None,
    tool_severity: Annotated[
        list[ToolSeverity] | None, Query(description="the analyzer's own severity")
    ] = None,
    q: Annotated[
        str | None, Query(max_length=500, description="part of the file path or rule ID")
    ] = None,
    include_hidden: Annotated[
        bool, Query(description="also list findings an earlier review decided")
    ] = False,
) -> FindingFilter:
    return FindingFilter(
        states=list(status or []),
        tools=list(tool or []),
        severities=list(severity or []),
        verdicts=list(verdict or []),
        tool_severities=list(tool_severity or []),
        search=q,
        include_hidden=include_hidden,
    )


Filters = Annotated[FindingFilter, Depends(finding_filter)]


@router.get("/{scan_id}/findings", response_model=FindingPage)
def list_findings(
    scan_id: UUID,
    reader: Reader,
    filters: Filters,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0, le=1_000_000)] = 0,
):
    """The scan's findings, highest severity first. Each filter can be given more than once,
    such as status=triaged&status=edited, and keeps findings that match any of its values.
    Findings without a verdict match no verdict or severity filter."""
    if not reader.scan_exists(str(scan_id)):
        raise HTTPException(404, "no such scan")
    total, items = reader.list_findings(str(scan_id), filters, limit, offset)
    return {"total": total, "limit": limit, "offset": offset, "items": items}


@router.get(
    "/{scan_id}/findings.md",
    response_class=StreamingResponse,
    responses={
        200: {"description": "the Markdown file", "content": {"text/markdown": {}}},
        404: {"description": "no such scan"},
    },
)
def download_findings(
    scan_id: UUID,
    reader: Reader,
    settings: Annotated[Settings, Depends(get_settings)],
    filters: Filters,
):
    """The scan's findings that match the filters of GET /scans/{scan_id}/findings, all of them
    and in its order, as one Markdown file to save. Each comes with what GET
    /findings/{finding_id} gives: the code, the verdict with its reasoning, the score, the data
    flow, the duplicates and the history. Only the analyzer's own JSON is left out."""
    scan = reader.get_scan(str(scan_id))
    if scan is None:
        raise HTTPException(404, "no such scan")
    rows = reader.every_finding(str(scan_id), filters)
    return StreamingResponse(
        findings_file(reader, settings.data_dir, scan, filters, rows),
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="{file_name(scan, filters)}"'},
    )


def findings_file(
    reader: FindingsReader, data_dir: Path, scan: dict, filters: FindingFilter, rows: list[dict]
) -> Iterator[str]:
    """The file in parts. A scan can have ten thousand findings, so their details are read for
    FILE_BATCH findings at a time."""
    yield render_head(scan, filters, rows, datetime.now(UTC))
    scan_id = str(scan["id"])
    numbers = {row["id"]: number for number, row in enumerate(rows, 1)}
    for batch in batched(rows, FILE_BATCH, strict=False):
        findings = reader.get_findings([str(row["id"]) for row in batch])
        places = [[f, *f["data_flow"], *f["related_locations"]] for f in findings]
        files = {place["file"] for each in places for place in each}
        code = ScanCode(data_dir, scan_id, reader.flagged_lines(scan_id, *files))
        for finding in findings:
            yield "\n" + render_finding(numbers[finding["id"]], finding, code, numbers)


@router.get(
    "/{scan_id}/code",
    response_model=Code,
    responses={
        404: {"description": "no such scan, or the file isn't one the scan's checkout can serve"},
        422: {"description": "the range is not one of the file's lines"},
    },
)
def get_code(
    scan_id: UUID,
    reader: Reader,
    settings: Annotated[Settings, Depends(get_settings)],
    file: Annotated[
        str, Query(min_length=1, max_length=4096, description="a path relative to the checkout")
    ],
    start: Annotated[int, Query(ge=1, le=10_000_000, description="the first line")],
    end: Annotated[int, Query(ge=1, le=10_000_000, description="the last line")],
):
    """Lines start to end of one file of the scan's checkout, for code the finding's code
    window doesn't hold, such as cited lines and injection lines elsewhere. At most 200 lines:
    a longer range stops after 200, and an end past the file stops at its last line, so
    end_line tells where the lines stop. Every finding of the scan in the file is masked as in
    the code window, so a secret Gitleaks found reads REDACTED. A path outside the checkout,
    a file that can't be read, and a file with a finding whose adapter doesn't exist any more
    are not found."""
    if end < start:
        raise HTTPException(422, "end is before start")
    if not reader.scan_exists(str(scan_id)):
        raise HTTPException(404, "no such scan")
    checkout = CheckoutReader(checkout_dir(settings.data_dir, str(scan_id)))
    try:
        target = checkout.resolve(file).relative_to(checkout.root).as_posix()
    except CheckoutError:
        raise HTTPException(404, "no such file in the scan's checkout") from None
    # Findings store paths in this form. A link in the checkout reads its target, so the
    # findings under the target's path are masked too.
    name = PurePosixPath(file).as_posix()
    flagged = reader.flagged_lines(str(scan_id), *{name, target})
    lines = masked_lines(settings.data_dir, str(scan_id), file, flagged)
    if lines is None:
        raise HTTPException(404, "no such file in the scan's checkout")
    if start > len(lines):
        raise HTTPException(422, f"the file has {len(lines)} lines")
    last = min(end, len(lines), start + MAX_CODE_LINES - 1)
    return {"file": name, "start_line": start, "end_line": last, "lines": lines[start - 1 : last]}
