"""The scope endpoint: the repositories Sieve may scan, which the web app's scan page offers."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import Settings, get_settings
from app.api.models import ScopeRepository
from app.scan import ScopeError, ScopeFile

router = APIRouter(prefix="/scope", tags=["scans"])


@router.get(
    "",
    response_model=list[ScopeRepository],
    responses={500: {"description": "the scope file can't be loaded"}},
)
def list_scope(settings: Annotated[Settings, Depends(get_settings)]):
    """The repositories of the scope file in its order, each with the reason it may be scanned
    (requirement F2). The file is read again on every request, as POST /scans reads it, so the
    list is what a scan request is checked against."""
    try:
        scope = ScopeFile.load(settings.scope_file)
    except ScopeError as error:
        raise HTTPException(500, str(error)) from None
    return [{"url": entry.normalized_url, "reason": entry.reason} for entry in scope.entries]
