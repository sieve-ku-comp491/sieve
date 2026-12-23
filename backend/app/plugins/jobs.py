"""Adding and removing a plug-in as jobs. Only the worker reaches Docker, GitHub and GitLab
(docs/architecture.md), so the API records a plugin_add or plugin_remove job and the worker runs
it."""

import os

from app.plugins.catalog import PluginCatalog
from app.plugins.package import PluginRefused, build_context, check, read_zip
from app.plugins.source import fetch, parse_url
from app.plugins.store import REMOVE, PluginStore, Upload
from app.runner.engine import BuildResult, ImageEngine
from app.scan.exporter import CheckoutExporter
from app.store.jobs import Job

BUILD_MINUTES = 20
UPLOADS_OFF = "adding plug-ins is turned off with SIEVE_PLUGIN_UPLOADS"


def uploads_on() -> bool:
    """Any value of the setting but on turns uploads off, so a word such as false or no doesn't
    leave them on."""
    return os.environ.get("SIEVE_PLUGIN_UPLOADS", "").strip().lower() in ("", "on")


def run_plugin_job(
    job: Job,
    *,
    catalog: PluginCatalog,
    engine: ImageEngine,
    exporter: CheckoutExporter,
    uploads: bool,
) -> str:
    """Runs a plugin_add or plugin_remove job and says how it ended. PluginRefused says why a
    plug-in wasn't added."""
    store = catalog.store
    upload = store.upload(str(job.payload["upload_id"]))
    if job.kind == REMOVE:
        return _remove(upload, store, engine)
    log = ""
    try:
        # The upload can have waited since before Sieve was restarted with the setting.
        if not uploads:
            raise PluginRefused(UPLOADS_OFF)
        data = upload.archive
        if upload.url is not None:
            data = fetch(parse_url(upload.url), exporter)
        files = read_zip(data or b"")
        manifest = check(files, catalog.built_in())
        store.describe(upload.id, manifest)
        if any(other.manifest.name == manifest.name for other in store.added()):
            raise PluginRefused(already_there(manifest.name))
        result = engine.build_image(build_context(files), manifest.image, BUILD_MINUTES * 60)
        log = result.log
        if result.image_id is None:
            raise PluginRefused(_build_problem(result))
        store.set_added(upload.id, result.image_id)
    finally:
        store.finish(upload.id, log)
    return f"done, {manifest.name} is added"


def _remove(upload: Upload, store: PluginStore, engine: ImageEngine) -> str:
    """Removes the image of a plug-in that was removed. It stays when the same plug-in was added
    again before this job ran."""
    image = upload.manifest.image
    if any(other.manifest.image == image for other in store.added()):
        return f"done, {image} is in use again"
    removed = engine.remove_image(image, upload.image_id)
    return f"done, {image} is removed" if removed else f"done, {image} was already gone"


def already_there(name: str) -> str:
    return f"{name} is already added. Remove it first to add another version."


def _build_problem(result: BuildResult) -> str:
    if result.timed_out:
        return f"the image wasn't built within {BUILD_MINUTES} minutes"
    errors = [line for line in result.log.splitlines() if line.startswith("ERROR: ")]
    reason = errors[-1].removeprefix("ERROR: ").strip() if errors else "docker build failed"
    return f"the image can't be built: {reason[:500]}"
