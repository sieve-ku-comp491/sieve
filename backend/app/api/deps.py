"""Settings of the API, and what the endpoints get from them."""

import os
from dataclasses import dataclass, replace
from pathlib import Path

from fastapi import HTTPException, Request

from app.plugins.catalog import PluginCatalog
from app.plugins.jobs import uploads_on
from app.plugins.store import PluginStore
from app.scan.repositories import RepositoryStore
from app.scan.scope import DEFAULT_SCOPE_FILE
from app.scan.service import ScanService
from app.store.accounts import LOCAL, Account, accounts_on, for_account, sign_in
from app.store.jobs import PostgresJobQueue
from app.store.queries import FindingsReader
from app.triage.run import triage_models

# Who the request comes from: their ID and email address at the login. The login proxy sets both
# on every request that it lets through, in place of whatever the browser sent
# (docs/deployment.md).
SUBJECT = "x-forwarded-user"
EMAIL = "x-forwarded-email"


@dataclass(frozen=True)
class Settings:
    token: str | None
    database_url: str | None
    data_dir: Path
    scope_file: Path = Path(DEFAULT_SCOPE_FILE)
    exports_dir: Path = Path("/exports")
    plugins_dir: Path = Path("/plugins")
    plugin_uploads: bool = True
    accounts: bool = False
    # Where the web app's Sign out goes. It has none without a login.
    sign_out_url: str | None = None
    # The models of a triage run while there are no accounts. With them, those of the person's
    # own API keys triage.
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
            accounts=accounts_on(),
            sign_out_url=os.environ.get("SIEVE_SIGN_OUT_URL") or None,
            models=triage_models(os.environ.get("SIEVE_TRIAGE_MODELS")),
        )


def get_account(request: Request) -> Account:
    """The account that the request works for, made when a person comes for the first time."""
    settings: Settings = request.app.state.settings
    if not settings.accounts:
        return Account(LOCAL)
    subject = request.headers.get(SUBJECT, "").strip()
    if not subject:
        # Without this, everyone would share an account if the login proxy ever forgot them.
        raise HTTPException(401, "sign in first")
    if not settings.database_url:
        raise HTTPException(503, "DATABASE_URL is not set")
    person = (subject, request.headers.get(EMAIL, "").strip() or None)
    known: dict[tuple[str, str | None], Account] = request.app.state.known_accounts
    if person not in known:
        known[person] = sign_in(settings.database_url, *person)
    return known[person]


def get_settings(request: Request) -> Settings:
    """The settings, with the database as the request's account sees it. Every endpoint takes
    the database from here, so none can reach another account's rows."""
    settings: Settings = request.app.state.settings
    account = get_account(request)
    if not settings.database_url:
        return settings
    return replace(settings, database_url=for_account(settings.database_url, account.id))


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
    the job queue. Nothing is stored before every check has passed."""
    settings = get_settings(request)
    database = settings.database_url
    return ScanService(
        settings.scope_file,
        queue=PostgresJobQueue(database) if database else None,
        plugins=get_catalog(request).enabled,
        repositories=RepositoryStore(database).reasons if database else None,
    )
