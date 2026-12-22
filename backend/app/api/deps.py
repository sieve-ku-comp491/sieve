"""Settings of the API, and what the endpoints get from them."""

import os
from dataclasses import dataclass
from pathlib import Path

from fastapi import HTTPException, Request

from app.plugins.catalog import PluginCatalog
from app.plugins.jobs import uploads_on
from app.plugins.store import PluginStore
from app.scan.scope import DEFAULT_SCOPE_FILE
from app.scan.service import ScanService
from app.store.jobs import PostgresJobQueue
from app.store.queries import FindingsReader
from app.triage.run import triage_models


@dataclass(frozen=True)
class Settings:
    token: str | None
    database_url: str | None
    data_dir: Path
    scope_file: Path = Path(DEFAULT_SCOPE_FILE)
    exports_dir: Path = Path("/exports")
    plugins_dir: Path = Path("/plugins")
    plugin_uploads: bool = True
    # The models of a triage run that someone asks for.
    models: tuple[str, ...] = ()

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            token=os.environ.get("SIEVE_API_TOKEN"),
            database_url=os.environ.get("DATABASE_URL"),
            data_dir=Path(os.environ.get("SIEVE_DATA_DIR", "/data")),
            scope_file=Path(os.environ.get("SIEVE_SCOPE_FILE", DEFAULT_SCOPE_FILE)),
            exports_dir=Path(os.environ.get("SIEVE_EXPORTS_DIR", "/exports")),
            plugins_dir=Path(os.environ.get("SIEVE_PLUGINS_DIR", "/plugins")),
            plugin_uploads=uploads_on(),
            models=triage_models(os.environ.get("SIEVE_TRIAGE_MODELS")),
        )


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_reader(request: Request) -> FindingsReader:
    settings = get_settings(request)
    if not settings.database_url:
        raise HTTPException(503, "DATABASE_URL is not set")
    return FindingsReader(settings.database_url)


def get_catalog(request: Request) -> PluginCatalog:
    """The plug-ins. Without a database, only those in the plugins folder."""
    settings = get_settings(request)
    store = PluginStore(settings.database_url) if settings.database_url else None
    return PluginCatalog(settings.plugins_dir, store)


def get_scan_service(request: Request) -> ScanService:
    """The API side of the scan service: the scope check, the plug-ins a scan may choose and
    the job queue. The scope check runs first, so a repository that isn't in scope never reaches
    the database, and nothing is stored before every check has passed."""
    settings = get_settings(request)
    queue = PostgresJobQueue(settings.database_url) if settings.database_url else None
    return ScanService(settings.scope_file, queue=queue, plugins=get_catalog(request).enabled)
