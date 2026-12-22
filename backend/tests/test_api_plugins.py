"""GET /plugins: the analyzer plug-ins a scan can choose, which the web app's scan page offers."""

import shutil
from pathlib import Path

from fastapi.testclient import TestClient

from app.api.deps import Settings
from app.main import create_app

TOKEN = "test-token"
PLUGINS = Path(__file__).resolve().parents[2] / "plugins"


def get_plugins(plugins_dir: Path):
    settings = Settings(
        token=TOKEN, database_url=None, data_dir=Path("/data"), plugins_dir=plugins_dir
    )
    client = TestClient(
        create_app(settings),
        base_url="http://localhost",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    return client.get("/plugins")


def copy_manifests(tmp_path: Path, *names: str) -> Path:
    plugins_dir = tmp_path / "plugins"
    for name in names:
        (plugins_dir / name).mkdir(parents=True)
        shutil.copy(PLUGINS / name / "plugin.toml", plugins_dir / name / "plugin.toml")
    return plugins_dir


def test_lists_each_plugin_with_its_analyzer_version_and_languages(tmp_path):
    response = get_plugins(copy_manifests(tmp_path, "semgrep", "gitleaks"))
    assert response.status_code == 200
    in_the_folder = {"enabled": True, "uploaded": False, "url": None}
    assert response.json() == [
        {"name": "gitleaks", "tool_version": "8.30.1", "languages": ["*"]} | in_the_folder,
        {
            "name": "semgrep",
            "tool_version": "1.183.0",
            "languages": ["python", "java", "javascript", "typescript"],
        }
        | in_the_folder,
    ]


def test_without_a_plugins_directory_the_list_is_empty(tmp_path):
    response = get_plugins(tmp_path / "missing")
    assert response.status_code == 200
    assert response.json() == []


def test_a_manifest_that_cant_be_loaded_is_a_server_error_naming_it(tmp_path):
    broken = tmp_path / "plugins" / "broken" / "plugin.toml"
    broken.parent.mkdir(parents=True)
    broken.write_text('name = "broken"\n[versions\n', encoding="utf-8")
    response = get_plugins(tmp_path / "plugins")
    assert response.status_code == 500
    assert str(broken) in response.json()["detail"]
