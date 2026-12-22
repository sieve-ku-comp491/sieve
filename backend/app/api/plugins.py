"""The plug-in endpoints: the analyzers a scan can run, and adding, turning off and removing them
(docs/interfaces.md, "Adding and removing a plug-in")."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request

from app.api.deps import Settings, get_catalog, get_settings
from app.api.models import AddPlugin, ChangePlugin, PluginInfo, PluginUpload
from app.api.security import json_from_the_ui, zip_from_the_ui
from app.plugins.catalog import Plugin, PluginCatalog
from app.plugins.jobs import already_there
from app.plugins.package import MAX_ZIP_BYTES, MB, PluginRefused, check, read_zip
from app.plugins.source import parse_url
from app.plugins.store import PluginStore
from app.runner.manifest import ManifestError

router = APIRouter(prefix="/plugins", tags=["plugins"])

Catalog = Annotated[PluginCatalog, Depends(get_catalog)]
LATEST_UPLOADS = 20


def uploads_allowed(settings: Annotated[Settings, Depends(get_settings)]) -> None:
    if not settings.plugin_uploads:
        raise HTTPException(403, "adding plug-ins is turned off with SIEVE_PLUGIN_UPLOADS")


def get_store(catalog: Catalog) -> PluginStore:
    if catalog.store is None:
        raise HTTPException(503, "DATABASE_URL is not set")
    return catalog.store


async def zip_file(request: Request) -> bytes:
    """The request's body, read no further than the largest zip file Sieve takes."""
    data = bytearray()
    async for chunk in request.stream():
        data += chunk
        if len(data) > MAX_ZIP_BYTES:
            raise HTTPException(413, f"the zip file is larger than {MAX_ZIP_BYTES // MB} MB")
    return bytes(data)


Store = Annotated[PluginStore, Depends(get_store)]

ADD_RESPONSES = {
    403: {
        "description": "SIEVE_PLUGIN_UPLOADS is off, or the request comes from a web page other "
        "than the review web app"
    }
}


@router.get(
    "",
    response_model=list[PluginInfo],
    responses={500: {"description": "a manifest in the plugins folder can't be loaded"}},
)
def list_plugins(catalog: Catalog):
    """The analyzer plug-ins by name, those in the plugins folder and the uploaded ones, each with
    the version of its analyzer and the languages it reads. Read again on every request. POST
    /scans takes the names of those that are turned on in plugins."""
    return [_info(plugin) for plugin in _plugins(catalog)]


@router.post(
    "",
    status_code=202,
    response_model=PluginUpload,
    dependencies=[Depends(json_from_the_ui), Depends(uploads_allowed)],
    responses=ADD_RESPONSES
    | {422: {"description": "the URL isn't the page of a folder at a commit on GitHub or GitLab"}},
)
def add_from_url(body: AddPlugin, store: Store):
    """Adds the plug-in in a folder on GitHub or GitLab. The worker fetches the folder, checks it
    and builds its image: follow it in GET /plugins/uploads, whose error says why a plug-in was
    refused."""
    try:
        url = parse_url(body.url)
    except PluginRefused as error:
        raise HTTPException(422, str(error)) from None
    return store.queue(url=str(url))


@router.post(
    "/zip",
    status_code=202,
    response_model=PluginUpload,
    dependencies=[Depends(zip_from_the_ui), Depends(uploads_allowed)],
    responses=ADD_RESPONSES
    | {
        409: {"description": "a plug-in of this name was uploaded already"},
        413: {"description": "the zip file is too large"},
        415: {"description": "the body is not application/zip"},
        422: {"description": "the plug-in breaks a rule, which detail names"},
    },
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/zip": {"schema": {"type": "string", "format": "binary"}}},
        }
    },
)
def add_from_zip(data: Annotated[bytes, Depends(zip_file)], catalog: Catalog, store: Store):
    """Adds the plug-in in a zip file, which is checked at once. The worker then builds its image:
    follow it in GET /plugins/uploads."""
    try:
        manifest = check(read_zip(data), catalog.built_in())
    except PluginRefused as error:
        raise HTTPException(422, str(error)) from None
    except ManifestError as error:
        raise HTTPException(500, str(error)) from None
    if any(other.manifest.name == manifest.name for other in store.added()):
        raise HTTPException(409, already_there(manifest.name))
    return store.queue(archive=data, manifest=manifest)


@router.get("/uploads", response_model=list[PluginUpload])
def list_uploads(store: Store):
    """The latest 20 plug-ins added through Sieve, newest first, also those that were refused or
    removed."""
    return store.uploads(LATEST_UPLOADS)


@router.patch(
    "/{name}",
    response_model=PluginInfo,
    dependencies=[Depends(json_from_the_ui)],
    responses={404: {"description": "no such plug-in"}},
)
def turn_plugin(name: str, body: ChangePlugin, catalog: Catalog, store: Store):
    """Turns a plug-in off or on again. No scan runs one that is turned off, also none that is
    waiting, and earlier scans keep its runs and findings."""
    _find(catalog, name)
    store.turn(name, body.enabled)
    return _info(_find(catalog, name))


@router.post(
    "/{name}/remove",
    status_code=202,
    dependencies=[Depends(json_from_the_ui)],
    responses={
        404: {"description": "no such plug-in"},
        409: {"description": "it is in the plugins folder, so it can only be turned off"},
    },
)
def remove_plugin(name: str, catalog: Catalog, store: Store) -> dict[str, str]:
    """Removes an uploaded plug-in at once, and queues the removal of its image. Earlier scans
    keep its runs and findings."""
    if not store.remove(name):
        _find(catalog, name)
        raise HTTPException(409, f"{name} comes with Sieve. Turn it off instead.")
    return {"name": name, "status": "removed"}


def _plugins(catalog: PluginCatalog) -> list[Plugin]:
    try:
        return catalog.plugins()
    except ManifestError as error:
        raise HTTPException(500, str(error)) from None


def _find(catalog: PluginCatalog, name: str) -> Plugin:
    for plugin in _plugins(catalog):
        if plugin.manifest.name == name:
            return plugin
    raise HTTPException(404, "no such plug-in")


def _info(plugin: Plugin) -> dict:
    return {
        "name": plugin.manifest.name,
        "tool_version": plugin.manifest.tool_version,
        "languages": plugin.manifest.languages,
        "enabled": plugin.enabled,
        "uploaded": plugin.upload is not None,
        "url": plugin.upload.url if plugin.upload else None,
    }
