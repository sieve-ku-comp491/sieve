"""GET /scope: the repositories of the scope file, which the web app's scan page offers."""

from pathlib import Path

from fastapi.testclient import TestClient

from app.api.deps import Settings
from app.main import create_app

TOKEN = "test-token"
# The endpoint reads only the scope file. A request that reached the database would fail.
NO_DATABASE = "postgresql://nobody@127.0.0.1:9/nothing?connect_timeout=1"


def get_scope(tmp_path: Path, text: str):
    path = tmp_path / "scope.toml"
    path.write_text(text, encoding="utf-8")
    settings = Settings(
        token=TOKEN, database_url=NO_DATABASE, data_dir=Path("/data"), scope_file=path
    )
    client = TestClient(
        create_app(settings),
        base_url="http://localhost",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    return path, client.get("/scope")


def test_lists_the_repositories_in_the_order_of_the_file_with_normalized_urls(tmp_path):
    _, response = get_scope(
        tmp_path,
        '[[repository]]\nurl = "https://GitHub.com/WebGoat/WebGoat.git"\n'
        'reason = "  OWASP WebGoat  "\n\n'
        '[[repository]]\nurl = "https://github.com/adeyosemanputra/pygoat/"\n'
        'reason = "OWASP PyGoat"\n',
    )
    assert response.status_code == 200
    assert response.json() == [
        {"url": "https://github.com/WebGoat/WebGoat", "reason": "OWASP WebGoat"},
        {"url": "https://github.com/adeyosemanputra/pygoat", "reason": "OWASP PyGoat"},
    ]


def test_a_scope_file_without_repositories_gives_an_empty_list(tmp_path):
    _, response = get_scope(tmp_path, "# nothing may be scanned yet\n")
    assert response.status_code == 200
    assert response.json() == []


def test_a_scope_file_that_cant_be_loaded_is_a_server_error_naming_the_file(tmp_path):
    path, response = get_scope(
        tmp_path, '[[repository]]\nurl = "https://github.com/adeyosemanputra/pygoat"\n'
    )
    assert response.status_code == 500
    assert str(path) in response.json()["detail"]
