"""The plug-in endpoint: the analyzers a scan can run, which the web app's scan page offers."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import Settings, get_settings
from app.api.models import PluginInfo
from app.runner.manifest import ManifestError, PluginRegistry

router = APIRouter(prefix="/plugins", tags=["scans"])


@router.get(
    "",
    response_model=list[PluginInfo],
    responses={500: {"description": "a plug-in manifest can't be loaded"}},
)
def list_plugins(settings: Annotated[Settings, Depends(get_settings)]):
    """The analyzer plug-ins in the plugins directory, by name, each with the version of its
    analyzer and the languages it reads. POST /scans takes their names in plugins."""
    try:
        registry = PluginRegistry.load(settings.plugins_dir)
    except ManifestError as error:
        raise HTTPException(500, str(error)) from None
    return [
        {"name": plugin.name, "tool_version": plugin.tool_version, "languages": plugin.languages}
        for plugin in registry.all()
    ]
