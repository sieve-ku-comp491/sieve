"""The scope endpoints: the repositories that a scan may name, which the web app's scan page
offers."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import Settings, get_settings
from app.api.models import AddedRepository, RepositoryLink, RepositoryUrl, ScopeRepository
from app.api.security import json_from_the_ui
from app.scan import ScopeError, ScopeFile, UrlError
from app.scan.repositories import RepositoryStore, TooManyRepositories, parse_link

router = APIRouter(prefix="/scope", tags=["scans"])
CHANGE_RESPONSES = {
    403: {"description": "the request comes from a web page other than the review web app"},
    415: {"description": "the body is not application/json"},
}


def get_repositories(
    settings: Annotated[Settings, Depends(get_settings)],
) -> RepositoryStore | None:
    return RepositoryStore(settings.database_url) if settings.database_url else None


Repositories = Annotated[RepositoryStore | None, Depends(get_repositories)]


@router.get(
    "",
    response_model=list[ScopeRepository],
    responses={500: {"description": "the scope file can't be loaded"}},
)
def list_scope(settings: Annotated[Settings, Depends(get_settings)], repositories: Repositories):
    """The repositories that the account may scan (requirement F2): those it added by their link,
    the latest first, and then those of the scope file in its order. Both are read again on every
    request, as POST /scans reads them, so the list is what a scan request is checked against."""
    try:
        scope = ScopeFile.load(settings.scope_file)
    except ScopeError as error:
        raise HTTPException(500, str(error)) from None
    listed = {entry.normalized_url: entry.reason for entry in scope.entries}
    added = repositories.reasons() if repositories else {}
    return [
        {"url": url, "reason": reason, "added": True}
        for url, reason in added.items()
        if url not in listed
    ] + [{"url": url, "reason": reason, "added": False} for url, reason in listed.items()]


@router.post(
    "",
    response_model=AddedRepository,
    dependencies=[Depends(json_from_the_ui)],
    responses=CHANGE_RESPONSES
    | {
        422: {
            "description": "not a link to a repository on GitHub, no reason, or too many "
            "repositories"
        }
    },
)
def add_repository(body: RepositoryLink, repositories: Repositories):
    """Adds a public repository by its link on GitHub to the ones that the account may scan, with
    the reason that the person may scan it. The worker finds out whether it exists when it scans
    it, since the API makes no outside calls."""
    try:
        link = parse_link(body.link)
        _need(repositories).add(link.url, body.reason)
    except (UrlError, TooManyRepositories) as error:
        raise HTTPException(422, str(error)) from None
    return {"url": link.url, "ref": link.ref}


@router.post(
    "/remove",
    status_code=204,
    dependencies=[Depends(json_from_the_ui)],
    responses=CHANGE_RESPONSES,
)
def remove_repository(body: RepositoryUrl, repositories: Repositories):
    """Takes a repository that the account added off its list. Its scans stay."""
    _need(repositories).remove(body.url)


def _need(repositories: RepositoryStore | None) -> RepositoryStore:
    if repositories is None:
        raise HTTPException(503, "DATABASE_URL is not set")
    return repositories
