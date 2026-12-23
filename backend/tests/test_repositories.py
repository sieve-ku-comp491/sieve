"""Repositories that people add by their link on GitHub (requirement F2)."""

import uuid

import pytest

from app.api.deps import Settings
from app.scan import repositories
from app.scan.repositories import RepositoryStore, parse_link
from app.scan.scope import UrlError
from app.scan.service import ScanService
from app.store.accounts import for_account, sign_in
from app.store.runs import PostgresRunStore
from tests.test_accounts import client
from tests.test_api_reviews import UI
from tests.test_plugins_package import PLUGINS
from tests.test_scan_service import PYGOAT, scope_file

REPO = "https://github.com/OWASP/NodeGoat"
SHA = "2aa4cc14f251e4a780e94e200aed6b36a5b15c21"


@pytest.mark.parametrize(
    ("link", "url", "ref"),
    [
        (REPO, REPO, None),
        (f"  {REPO}/ ", REPO, None),
        (f"{REPO}.git", REPO, None),
        ("github.com/OWASP/NodeGoat", REPO, None),
        ("http://www.github.com/OWASP/NodeGoat", REPO, None),
        ("https://GitHub.com/OWASP/NodeGoat?tab=readme-ov-file#readme", REPO, None),
        ("git@github.com:OWASP/NodeGoat.git", REPO, None),
        (f"{REPO}/tree/release-1.5", REPO, "release-1.5"),
        (f"{REPO}/commit/{SHA}", REPO, SHA),
        (f"{REPO}/commits/master/", REPO, "master"),
        # The branch could be master or master/app, so the default one is scanned.
        (f"{REPO}/tree/master/app", REPO, None),
        (f"{REPO}/blob/master/server.js#L10", REPO, None),
        (f"{REPO}/issues/12", REPO, None),
        ("https://github.com/juice-shop/juice-shop.github.io", None, None),
    ],
)
def test_the_repository_of_a_link(link, url, ref):
    parsed = parse_link(link)
    assert (parsed.url, parsed.ref) == (url or link, ref)


@pytest.mark.parametrize(
    "link",
    [
        "",
        "NodeGoat",
        "https://github.com",
        "https://github.com/OWASP",
        "https://gitlab.com/OWASP/NodeGoat",
        "https://github.com.example.com/OWASP/NodeGoat",
        "https://example.com/github.com/OWASP/NodeGoat",
        "https://user:secret@github.com/OWASP/NodeGoat",
        "https://github.com:8443/OWASP/NodeGoat",
        "https://github.com/OWASP/..",
        "https://github.com/-x/NodeGoat",
        "https://github.com/OWASP/Node Goat",
        "https://github.com/OWASP/Node\nGoat",
        "file:///etc/passwd",
        "ext::sh -c id",
        "http://169.254.169.254/latest/meta-data",
        "https://github.com/OWASP/--upload-pack=x;y",
    ],
)
def test_anything_else_is_refused(link):
    with pytest.raises(UrlError) as refused:
        parse_link(link)
    assert "secret" not in str(refused.value)


@pytest.fixture
def person(database, tmp_path):
    """Someone who is signed in, and their address of the database."""

    def sign(name: str):
        name = f"{name}-{uuid.uuid4().hex[:8]}"
        settings = Settings(
            token="test-token",
            database_url=database,
            data_dir=tmp_path,
            scope_file=scope_file(tmp_path),
            plugins_dir=PLUGINS,
            accounts=True,
        )
        account = sign_in(database, name, f"{name}@x.test")
        return client(settings, name), for_account(database, account.id)

    return sign


def add(app, link: str = REPO, reason: str = "my own code"):
    return app.post("/scope", json={"link": link, "reason": reason}, headers=UI)


def start(app, url: str = REPO):
    return app.post("/scans", json={"repo_url": url}, headers=UI)


def test_a_repository_added_by_its_link_can_be_scanned_by_that_person_only(person):
    (ada, _), (ben, _) = person("ada"), person("ben")
    refused = start(ada)
    assert refused.status_code == 403
    assert "and those you added by their link" in refused.json()["detail"]

    added = add(ada, f"{REPO}/tree/master")
    assert (added.status_code, added.json()) == (200, {"url": REPO, "ref": "master"})
    assert ada.get("/scope").json()[0] == {
        "url": REPO,
        "reason": "my own code",
        "added": True,
    }
    assert start(ada).status_code == 202

    assert [repo["url"] for repo in ben.get("/scope").json()] == [PYGOAT]
    assert start(ben).status_code == 403


@pytest.mark.parametrize("body", [{}, {"reason": None}, {"reason": "  "}, {"reason": "a\x00b"}])
def test_a_link_without_a_reason_is_refused(person, body):
    """Requirement F2: whoever adds a repository says why they may scan it."""
    ada, _ = person("ada")
    refused = ada.post("/scope", json={"link": REPO} | body, headers=UI)
    assert refused.status_code == 422
    assert refused.json()["detail"][0]["loc"] == ["body", "reason"]
    assert [repo["url"] for repo in ada.get("/scope").json()] == [PYGOAT]
    assert start(ada).status_code == 403


def test_a_removed_repository_cant_be_scanned_any_more(person):
    ada, _ = person("ada")
    add(ada)
    removed = ada.post("/scope/remove", json={"url": REPO}, headers=UI)
    assert removed.status_code == 204
    assert start(ada).status_code == 403


def test_one_of_the_scope_file_is_listed_once_and_added_twice_too(person):
    ada, _ = person("ada")
    for link in (PYGOAT, REPO, REPO):
        assert add(ada, link).status_code == 200
    assert [(r["url"], r["added"]) for r in ada.get("/scope").json()] == [
        (REPO, True),
        (PYGOAT, False),
    ]


def test_the_list_has_an_end(person, monkeypatch):
    monkeypatch.setattr(repositories, "MAX_REPOSITORIES", 1)
    ada, _ = person("ada")
    assert add(ada).status_code == 200
    assert add(ada).status_code == 200, "the same one again"
    full = add(ada, "https://github.com/OWASP/other")
    assert (full.status_code, full.json()["detail"]) == (
        422,
        "you have 1 repositories already, remove one first",
    )


def test_a_link_that_isnt_one_says_what_a_link_looks_like(person):
    ada, _ = person("ada")
    refused = add(ada, "https://gitlab.com/a/b")
    assert refused.status_code == 422
    assert "such as https://github.com/owner/name" in refused.json()["detail"]


def test_the_worker_checks_the_list_again_before_it_clones(person, database, tmp_path):
    ada, conninfo = person("ada")
    add(ada)
    scan = start(ada).json()["scan_id"]
    ada.post("/scope/remove", json={"url": REPO}, headers=UI)

    class NoClone:
        def export(self, *_):
            raise AssertionError("cloned")

    service = ScanService(
        scope_file(tmp_path),
        store=PostgresRunStore(conninfo),
        exporter=NoClone(),
        repositories=RepositoryStore(conninfo).reasons,
    )
    assert service.run_scan(scan) == "failed"
    assert "those you added by their link" in ada.get(f"/scans/{scan}").json()["error"]
