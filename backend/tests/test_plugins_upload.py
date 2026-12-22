"""Adding, turning off and removing plug-ins while Sieve runs (requirement N5): through the API, the
worker and the findings store, with a fake engine and a fake GitHub. One API and one worker
serve each test from start to end, so nothing here is a restart. test_plugins_docker.py does it
once with Docker."""

import hashlib
import io
import shutil
import tarfile
from functools import partial
from pathlib import Path

import psycopg
import pytest
from fastapi.testclient import TestClient

import app.worker as worker_module
from app.adapters import AdapterRegistry
from app.api.deps import Settings
from app.main import create_app
from app.plugins.catalog import PluginCatalog
from app.plugins.jobs import run_plugin_job
from app.plugins.package import MAX_ZIP_BYTES
from app.plugins.store import PluginStore
from app.runner import BuildResult, EngineError, PluginRunner, RunnerSettings
from app.scan import ScanService
from app.store import PostgresRunStore
from app.store.jobs import PostgresJobQueue
from app.worker import Worker, main
from tests.test_plugins_package import FILES, MANIFEST, PLUGINS, zipped
from tests.test_scan_service import FIXTURE, PYGOAT, FakeEngine, FakeExporter, scope_file

IMAGE = "sieve-plugin-fixture:0.0.1"
SEMGREP = "sieve-plugin-semgrep:1.183.0-16b9e6d"
SHA = "2aa4cc14f251e4a780e94e200aed6b36a5b15c21"
FOLDER = f"https://github.com/owner/repo/tree/{SHA}/plugins/fixture"
SARIF = FIXTURE / "semgrep-pygoat.sarif"


class Engine(FakeEngine):
    """Builds an image by remembering it, and runs one by writing a saved SARIF file."""

    def __init__(self) -> None:
        super().__init__({SEMGREP: SARIF})
        self.images = {SEMGREP: "sha256:semgrep"}
        self.contexts: dict[str, bytes] = {}
        self.fails: BuildResult | None = None

    def image_digest(self, image: str) -> str:
        if image not in self.images:
            raise EngineError(f"the image {image} is not on this machine, build it first")
        return self.images[image]

    def build_image(self, context: bytes, image: str, timeout_seconds: float) -> BuildResult:
        self.contexts[image] = context
        if self.fails:
            return self.fails
        self.images[image] = "sha256:" + hashlib.sha256(image.encode()).hexdigest()
        self.sarif[image] = SARIF
        return BuildResult(self.images[image], "#1 building\n")

    def remove_image(self, image: str, image_id: str) -> bool:
        if self.images.get(image) != image_id:
            return False
        del self.images[image]
        return True


class GitHub:
    """Gives the same zip file for every folder, and records what it was asked for."""

    def __init__(self) -> None:
        self.folder = zipped(FILES)
        self.asked: list[tuple[str, str, str]] = []

    def zip_folder(self, url: str, ref: str, folder: str, work: Path, _) -> tuple[str, Path]:
        self.asked.append((url, ref, folder))
        archive = work / "folder.zip"
        archive.write_bytes(self.folder)
        return SHA, archive


class Sieve:
    """The API and the worker, with Semgrep as the only plug-in in the plugins folder. The scans
    are of checkout."""

    def __init__(
        self,
        database: str,
        tmp_path: Path,
        engine=None,
        checkout: Path = FIXTURE / "pygoat",
        **settings,
    ) -> None:
        self.database = database
        self.data = tmp_path / "data"
        self.engine = engine or Engine()
        self.github = GitHub()
        folder = tmp_path / "plugins"
        (folder / "semgrep").mkdir(parents=True)
        shutil.copy(PLUGINS / "semgrep" / "plugin.toml", folder / "semgrep" / "plugin.toml")
        scope = scope_file(tmp_path)
        api = Settings(
            token="t",
            database_url=database,
            data_dir=self.data,
            scope_file=scope,
            plugins_dir=folder,
            **settings,
        )
        self.api = TestClient(
            create_app(api), base_url="http://localhost", headers={"Authorization": "Bearer t"}
        )
        store = PostgresRunStore(database)
        catalog = PluginCatalog(folder, PluginStore(database))
        runner = PluginRunner(
            self.engine, store, RunnerSettings(data_dir=self.data, data_volume=None)
        )
        scans = ScanService(
            scope,
            store=store,
            exporter=FakeExporter(checkout),
            plugins=catalog.enabled,
            runner=runner,
            adapters=AdapterRegistry(),
            data_dir=self.data,
        )
        self.worker = Worker(
            PostgresJobQueue(database),
            lambda job: scans,
            runner,
            plugin=partial(
                run_plugin_job,
                catalog=catalog,
                engine=self.engine,
                exporter=self.github,
                uploads=api.plugin_uploads,
            ),
        )

    def work(self) -> None:
        while self.worker.run_next():
            pass

    def add_zip(self, files: dict = FILES):
        headers = {"Content-Type": "application/zip"}
        return self.api.post("/plugins/zip", content=zipped(files), headers=headers)

    def add_url(self, url: str = FOLDER):
        return self.api.post("/plugins", json={"url": url})

    def plugins(self) -> dict[str, dict]:
        return {plugin["name"]: plugin for plugin in self.api.get("/plugins").json()}

    def latest(self) -> dict:
        return self.api.get("/plugins/uploads").json()[0]

    def image(self) -> str:
        """What Docker calls the image of the latest upload."""
        return f"sieve-upload-{self.latest()['id']}:0.0.1"

    def scan(self, plugins: list[str] | None = None) -> dict:
        started = self.api.post("/scans", json={"repo_url": PYGOAT, "plugins": plugins})
        assert started.status_code == 202, started.text
        self.work()
        return self.api.get(f"/scans/{started.json()['scan_id']}").json()

    def stored(self) -> int:
        with psycopg.connect(self.database) as conn:
            return conn.execute("SELECT count(*) FROM plugin_uploads").fetchone()[0]


def clean(database: str) -> None:
    """Drops what other tests left: jobs that would run first, and plug-ins of the same name."""
    with psycopg.connect(database) as conn:
        conn.execute("UPDATE jobs SET status = 'failed' WHERE status IN ('queued', 'running')")
        conn.execute("DELETE FROM plugin_uploads")
        conn.execute("DELETE FROM plugins_off")


@pytest.fixture
def sieve(database, tmp_path) -> Sieve:
    clean(database)
    return Sieve(database, tmp_path)


# Adding ----------------------------------------------------------------------------------


def test_a_plugin_from_a_zip_file_is_built_and_runs_in_the_next_scan(sieve):
    added = sieve.add_zip()
    assert added.status_code == 202, added.text
    assert (added.json()["name"], added.json()["status"]) == ("fixture", "queued")
    assert list(sieve.plugins()) == ["semgrep"]

    sieve.work()

    upload = sieve.latest()
    assert (upload["status"], upload["error"], upload["log"]) == ("added", None, "#1 building\n")
    assert sieve.plugins()["fixture"] == {
        "name": "fixture",
        "tool_version": "0.0.1",
        "languages": ["*"],
        "enabled": True,
        "uploaded": True,
        "url": None,
    }
    # The image has the tag of plugin.toml, and Docker got the files of the zip file.
    with tarfile.open(fileobj=io.BytesIO(sieve.engine.contexts[sieve.image()])) as context:
        assert {m.name: context.extractfile(m).read() for m in context} == FILES
    with psycopg.connect(sieve.database) as conn:
        assert conn.execute("SELECT archive FROM plugin_uploads").fetchone() == (None,)

    scan = sieve.scan()
    assert scan["status"] == "completed"
    assert [(run["plugin"], run["status"]) for run in scan["runs"]] == [
        ("fixture", "succeeded"),
        ("semgrep", "succeeded"),
    ]
    # It ran as every analyzer does: no network, a read-only root, not root, no capabilities.
    (spec,) = [spec for spec in sieve.engine.specs if spec.image == sieve.image()]
    assert (spec.network, spec.read_only, spec.user) == ("none", True, "10001:10001")
    assert (spec.cap_drop, spec.no_new_privileges, spec.memory) == (("ALL",), True, "4g")
    findings = sieve.api.get(f"/scans/{scan['id']}/findings", params={"tool": "fixture"}).json()
    assert findings["total"] == 9


@pytest.fixture
def run_main(sieve, tmp_path, monkeypatch):
    """main() of the worker for one job. It puts the worker together itself, from the settings in
    the environment."""
    settings = {
        "DATABASE_URL": sieve.database,
        "SIEVE_PLUGINS_DIR": str(tmp_path / "plugins"),
        "SIEVE_SCOPE_FILE": str(tmp_path / "scope.toml"),
        "SIEVE_DATA_DIR": str(sieve.data),
        "SIEVE_TRIAGE_MODELS": "off",
    }
    for name, value in settings.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(worker_module.DockerEngine, "from_env", lambda: sieve.engine)
    monkeypatch.setattr(worker_module.DockerSandbox, "from_env", lambda: None)
    monkeypatch.setattr(worker_module, "CheckoutExporter", lambda: sieve.github)
    monkeypatch.setattr(worker_module, "stop_on_sigterm", lambda: None)
    monkeypatch.setattr(Worker, "forever", Worker.run_next)
    return main


def test_the_worker_as_it_starts_runs_the_job(sieve, run_main):
    sieve.add_zip()
    assert run_main() == 0
    assert (sieve.latest()["status"], sieve.latest()["error"]) == ("added", None)
    sieve.api.post("/plugins/fixture/remove", json={})
    assert run_main() == 0
    assert sieve.image() not in sieve.engine.images


@pytest.mark.parametrize(
    ("url", "clone"),
    [
        (FOLDER, "https://github.com/owner/repo.git"),
        (
            f"https://gitlab.com/group/sub/repo/-/tree/{SHA}/plugins/fixture",
            "https://gitlab.com/group/sub/repo.git",
        ),
    ],
)
def test_a_plugin_from_github_or_gitlab_is_fetched_by_the_worker(sieve, url, clone):
    added = sieve.add_url(url)
    assert added.status_code == 202, added.text
    assert (added.json()["name"], added.json()["url"]) == (None, url)
    assert sieve.github.asked == []

    sieve.work()

    assert sieve.github.asked == [(clone, SHA, "plugins/fixture")]
    assert (sieve.latest()["status"], sieve.latest()["name"]) == ("added", "fixture")
    assert sieve.plugins()["fixture"]["url"] == url
    assert sieve.engine.images[sieve.image()]


# Refusals --------------------------------------------------------------------------------

BROKEN = {
    "a manifest that breaks the contract": (
        {"plugin.toml": MANIFEST.replace('languages = ["*"]', 'languages = ["cobol"]')},
        "plugin.toml: unknown languages ['cobol']",
    ),
    "a base image without a version": (
        {"Dockerfile": "FROM busybox\n"},
        "Dockerfile: FROM busybox: image busybox needs a version tag",
    ),
    "a path outside the folder": ({"../evil": "x"}, "has a path outside its folder: '../evil'"),
    "the name of a plug-in that comes with Sieve": (
        {"plugin.toml": MANIFEST.replace("fixture", "semgrep")},
        "the name semgrep belongs to a plug-in that comes with Sieve",
    ),
}


@pytest.mark.parametrize(("change", "reason"), BROKEN.values(), ids=BROKEN)
def test_a_plugin_that_breaks_a_rule_is_refused_with_the_reason_and_never_built(
    sieve, change, reason
):
    refused = sieve.add_zip(FILES | change)
    assert refused.status_code == 422
    assert reason in refused.json()["detail"]
    assert sieve.stored() == 0

    sieve.github.folder = zipped(FILES | change)
    sieve.add_url()
    sieve.work()
    upload = sieve.latest()
    assert upload["status"] == "failed" and reason in upload["error"]

    assert sieve.engine.contexts == {} and list(sieve.plugins()) == ["semgrep"]


def test_a_reason_that_quotes_a_nul_character_is_kept_without_it(sieve):
    """PostgreSQL can't store the character, and the worker has to outlive the plug-in."""
    sieve.engine.fails = BuildResult(None, "ERROR: a\x00b\n")
    sieve.add_zip()
    sieve.work()
    assert sieve.latest()["error"] == "the image can't be built: ab"


def test_a_zip_file_over_the_limit_is_refused_while_it_is_read(sieve):
    headers = {"Content-Type": "application/zip"}
    body = b"\0" * (MAX_ZIP_BYTES + 1)
    response = sieve.api.post("/plugins/zip", content=body, headers=headers)
    assert (response.status_code, response.json()["detail"]) == (
        413,
        "the zip file is larger than 5 MB",
    )


def test_a_url_that_names_no_commit_is_refused_at_once(sieve):
    refused = sieve.add_url("https://github.com/owner/repo/tree/main/plugins/fixture")
    assert refused.status_code == 422 and "at a commit" in refused.json()["detail"]
    assert sieve.stored() == 0


@pytest.mark.parametrize(
    ("result", "reason"),
    [
        (
            BuildResult(None, "#2 RUN false\nERROR: failed to solve: exit code: 1\n"),
            "the image can't be built: failed to solve: exit code: 1",
        ),
        (BuildResult(None, "#2 RUN sleep\n", True), "the image wasn't built within 20 minutes"),
    ],
)
def test_an_image_that_cant_be_built_leaves_the_reason_and_the_output(sieve, result, reason):
    sieve.engine.fails = result
    sieve.add_zip()
    sieve.work()
    upload = sieve.latest()
    assert (upload["status"], upload["error"], upload["log"]) == ("failed", reason, result.log)
    assert list(sieve.plugins()) == ["semgrep"]


def test_a_second_plugin_of_the_same_name_is_refused_until_the_first_is_removed(sieve):
    sieve.add_zip()
    sieve.work()
    reason = "fixture is already added. Remove it first to add another version."
    again = sieve.add_zip()
    assert (again.status_code, again.json()["detail"]) == (409, reason)
    sieve.add_url()
    sieve.work()
    assert (sieve.latest()["status"], sieve.latest()["error"]) == ("failed", reason)

    assert sieve.api.post("/plugins/fixture/remove", json={}).status_code == 202
    assert sieve.add_url().status_code == 202
    sieve.work()
    assert sieve.latest()["status"] == "added"
    assert sieve.engine.images[sieve.image()] and sieve.plugins()["fixture"]["url"]


def test_only_the_review_web_app_adds_plugins_and_only_while_that_is_on(sieve, database, tmp_path):
    json, archive = "application/json", "application/zip"
    for method, path, kind, content in (
        ("POST", "/plugins", json, b'{"url": "x"}'),
        ("POST", "/plugins/zip", archive, zipped(FILES)),
        ("POST", "/plugins/semgrep/remove", json, b"{}"),
        ("PATCH", "/plugins/semgrep", json, b'{"enabled": false}'),
    ):
        page = {"Origin": "https://example.com", "Content-Type": kind}
        assert sieve.api.request(method, path, content=content, headers=page).status_code == 403
        # A form of another page can send these without the browser asking first.
        for media_type in ("text/plain", "multipart/form-data; boundary=x"):
            form = {"Content-Type": media_type}
            assert sieve.api.request(method, path, content=content, headers=form).status_code == 415

    off = Sieve(database, tmp_path / "off", plugin_uploads=False)
    for response in (off.add_zip(), off.add_url()):
        assert (response.status_code, response.json()["detail"]) == (
            403,
            "adding plug-ins is turned off with SIEVE_PLUGIN_UPLOADS",
        )
    assert sieve.stored() == 0


@pytest.mark.parametrize("add", ["add_zip", "add_url"])
def test_an_upload_that_waits_isnt_built_once_uploads_are_off(sieve, run_main, monkeypatch, add):
    getattr(sieve, add)()
    monkeypatch.setenv("SIEVE_PLUGIN_UPLOADS", "off")
    assert run_main() == 0
    assert (sieve.latest()["status"], sieve.latest()["error"]) == (
        "failed",
        "adding plug-ins is turned off with SIEVE_PLUGIN_UPLOADS",
    )
    assert (sieve.github.asked, sieve.engine.contexts) == ([], {})


@pytest.mark.parametrize(
    ("value", "on"),
    [(None, True), ("", True), (" On ", True), ("off", False), ("false", False), ("0", False)],
)
def test_the_setting_that_turns_uploads_off(monkeypatch, value, on):
    monkeypatch.delenv("SIEVE_PLUGIN_UPLOADS", raising=False)
    if value is not None:
        monkeypatch.setenv("SIEVE_PLUGIN_UPLOADS", value)
    assert Settings.from_env().plugin_uploads is on


# Turning off and removing ----------------------------------------------------------------


@pytest.mark.parametrize("name", ["semgrep", "fixture"])
def test_no_scan_runs_a_plugin_that_is_turned_off(sieve, name):
    sieve.add_zip()
    sieve.work()
    other = {"semgrep": "fixture", "fixture": "semgrep"}[name]

    off = sieve.api.patch(f"/plugins/{name}", json={"enabled": False})
    assert (off.status_code, off.json()["enabled"]) == (200, False)
    assert {n: p["enabled"] for n, p in sieve.plugins().items()} == {name: False, other: True}
    assert [run["plugin"] for run in sieve.scan()["runs"]] == [other]
    chosen = sieve.api.post("/scans", json={"repo_url": PYGOAT, "plugins": [name]})
    assert chosen.status_code == 422
    assert f"not a plug-in that is turned on: '{name}'" in chosen.json()["detail"]

    assert sieve.api.patch(f"/plugins/{name}", json={"enabled": True}).json()["enabled"] is True
    assert len(sieve.scan()["runs"]) == 2


def test_without_any_plugin_turned_on_no_scan_starts_or_ends_as_completed(sieve):
    """A completed scan without findings would look like clean code."""
    waiting = sieve.api.post("/scans", json={"repo_url": PYGOAT}).json()
    sieve.api.patch("/plugins/semgrep", json={"enabled": False})
    refused = sieve.api.post("/scans", json={"repo_url": PYGOAT})
    assert (refused.status_code, refused.json()["detail"]) == (422, "no plug-in is turned on")
    sieve.work()
    scan = sieve.api.get(f"/scans/{waiting['scan_id']}").json()
    assert (scan["status"], scan["error"]) == ("failed", "no plug-in is turned on")


def test_a_removed_plugin_is_gone_and_earlier_scans_keep_its_runs_and_findings(sieve):
    sieve.add_zip()
    sieve.work()
    scan = sieve.scan(["fixture"])
    sieve.api.patch("/plugins/fixture", json={"enabled": False})

    removed = sieve.api.post("/plugins/fixture/remove", json={})

    assert removed.status_code == 202
    assert list(sieve.plugins()) == ["semgrep"]
    assert sieve.image() in sieve.engine.images
    sieve.work()
    assert sieve.image() not in sieve.engine.images
    assert sieve.latest()["status"] == "removed"

    earlier = sieve.api.get(f"/scans/{scan['id']}").json()
    assert (earlier["finding_count"], earlier["runs"]) == (9, scan["runs"])
    finding = sieve.api.get(f"/scans/{scan['id']}/findings").json()["items"][0]
    detail = sieve.api.get(f"/findings/{finding['id']}").json()
    assert detail["tool"] == "fixture" and detail["code"]["lines"]
    # Added again, it is on, though it was off when it was removed.
    sieve.add_zip()
    sieve.work()
    assert sieve.plugins()["fixture"]["enabled"] is True


def test_removing_a_plugin_leaves_the_image_of_the_one_that_took_its_place(sieve):
    """The same plug-in is asked for again before it is removed, so its image is built again
    before the job that removes the old one runs."""
    sieve.add_zip()
    sieve.work()
    old = sieve.image()
    sieve.add_url()
    sieve.api.post("/plugins/fixture/remove", json={})
    sieve.work()
    assert sieve.plugins()["fixture"]["url"]
    assert sieve.image() in sieve.engine.images and old not in sieve.engine.images


def test_a_scan_that_waited_while_its_plugin_was_removed_fails_naming_it(sieve):
    sieve.add_zip()
    sieve.work()
    started = sieve.api.post("/scans", json={"repo_url": PYGOAT, "plugins": ["fixture"]}).json()
    sieve.api.post("/plugins/fixture/remove", json={})
    sieve.work()
    scan = sieve.api.get(f"/scans/{started['scan_id']}").json()
    assert (scan["status"], scan["runs"]) == ("failed", [])
    assert "not a plug-in that is turned on: 'fixture'" in scan["error"]


def test_a_plugin_that_comes_with_sieve_cant_be_removed_and_an_unknown_one_is_not_found(sieve):
    folder = sieve.api.post("/plugins/semgrep/remove", json={})
    assert (folder.status_code, folder.json()["detail"]) == (
        409,
        "semgrep comes with Sieve. Turn it off instead.",
    )
    assert sieve.api.post("/plugins/nosuch/remove", json={}).status_code == 404
    assert sieve.api.patch("/plugins/nosuch", json={"enabled": False}).status_code == 404


def test_a_removal_that_was_interrupted_runs_again_after_the_worker_starts_again(sieve):
    sieve.add_zip()
    sieve.work()
    sieve.api.post("/plugins/fixture/remove", json={})
    sieve.worker.queue.claim(["plugin_remove"])
    sieve.worker.queue.recover_interrupted()
    sieve.work()
    assert sieve.image() not in sieve.engine.images
    assert sieve.latest()["status"] == "removed"


def test_an_add_that_was_interrupted_says_so_after_the_worker_starts_again(sieve):
    sieve.add_zip()
    sieve.worker.queue.claim(["plugin_add"])
    sieve.worker.queue.recover_interrupted()
    assert (sieve.latest()["status"], sieve.latest()["error"]) == ("failed", "interrupted")
    with psycopg.connect(sieve.database) as conn:
        assert conn.execute("SELECT archive FROM plugin_uploads").fetchone() == (None,)
