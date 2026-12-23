"""Two people, one Sieve: each sees and changes only what is theirs (docs/database.md, Accounts)."""

import re
import uuid
from dataclasses import replace
from types import SimpleNamespace

import psycopg
import pytest
from fastapi.testclient import TestClient
from nacl.public import PrivateKey

from app.api.deps import Settings
from app.llm.keys import KeyStore, publish
from app.main import create_app
from app.plugins.store import PluginStore
from app.runner.manifest import PluginManifest
from app.scan.repositories import RepositoryStore
from app.store.__main__ import main as store_command
from app.store.accounts import LOCAL, adopt, for_account, let_log_in, sign_in
from tests.test_api_reviews import UI, decide
from tests.test_e2e_scan_to_report import TOKEN, Sieve, triaged
from tests.test_plugins_package import PLUGINS
from tests.test_reports_postgres import reply

REPO = "https://github.com/example/repo"
# Tables that belong to no account: the accounts, what the API seals keys with, and the list of
# the migrations. The role of an account may read the first two.
SHARED = {"accounts", "worker_key", "schema_migrations"}


def rows(conninfo: str, query: str, *values) -> list[tuple]:
    with psycopg.connect(conninfo) as conn:
        return conn.execute(query, values).fetchall()


@pytest.fixture
def people(database) -> SimpleNamespace:
    """The database as Ada and as Ben see it."""
    found = {}
    for name in ("ada", "ben"):
        account = sign_in(database, f"{name}-{uuid.uuid4()}", f"{name}@example.test")
        found[name] = for_account(database, account.id)
        found[f"{name}_id"] = account.id
    return SimpleNamespace(**found)


# The database ----------------------------------------------------------------------------


def test_every_table_keeps_its_rows_apart(database):
    """A table that a later migration adds has to do the same, or be named above. The policies of
    the login role say nothing about a connection for an account."""
    tables = rows(
        database,
        "SELECT c.relname, c.relrowsecurity,"
        " ARRAY(SELECT p.qual FROM pg_policies p WHERE p.schemaname = current_schema()"
        "  AND p.tablename = c.relname AND p.roles <> '{sieve_app}')"
        " FROM pg_class c WHERE c.relnamespace = current_schema()::regnamespace"
        " AND c.relkind = 'r'",
    )
    owned = {name: (on, rules) for name, on, rules in tables if name not in SHARED}
    assert len(owned) >= 26
    for name, (on, rules) in owned.items():
        assert on and len(rules) == 1, name
        assert "account_id = ( SELECT" in rules[0] and "'sieve.account'" in rules[0], name
    views = rows(
        database,
        "SELECT relname, reloptions FROM pg_class"
        " WHERE relnamespace = current_schema()::regnamespace AND relkind = 'v'",
    )
    assert views and all("security_invoker=true" in (options or []) for _, options in views), views


def test_a_row_belongs_to_whoever_writes_it_and_nobody_else_finds_it(database, people):
    add = "INSERT INTO scans (repo_url, requested_ref) VALUES (%s, 'HEAD') RETURNING id"
    ((scan,),) = rows(people.ada, add, REPO)

    assert rows(database, "SELECT account_id::text FROM scans WHERE id = %s", scan) == [
        (people.ada_id,)
    ]
    assert rows(people.ada, "SELECT id FROM scans") == [(scan,)]
    for query in (
        "SELECT id FROM scans WHERE id = %s",
        "UPDATE scans SET status = 'failed' WHERE id = %s RETURNING id",
        "DELETE FROM scans WHERE id = %s RETURNING id",
    ):
        assert rows(people.ben, query, scan) == []
    assert rows(people.ben, "SELECT email FROM accounts") == [("ben@example.test",)]


def test_a_connection_that_names_no_account_finds_nothing(database, people):
    """Not even the rows from before there were accounts."""
    add = "INSERT INTO scans (repo_url, requested_ref) VALUES (%s, 'HEAD') RETURNING id"
    rows(database, add, REPO)
    nobody = re.sub(r" -c sieve\.account=[0-9a-f-]+", "", people.ada)
    assert rows(nobody, "SELECT current_user, count(*) FROM scans") == [("sieve_account", 0)]
    assert rows(nobody, "SELECT id FROM accounts") == []
    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
        rows(nobody, add, REPO)


def test_nobody_can_write_a_row_for_someone_else(people):
    for query in (
        "INSERT INTO repositories (url, reason, account_id) VALUES ('u', 'r', %s) RETURNING url",
        "UPDATE repositories SET account_id = %s RETURNING url",
    ):
        add = "INSERT INTO repositories (url, reason) VALUES (%s, 'r') RETURNING url"
        rows(people.ben, add, query[:6])
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
            rows(people.ben, query, people.ada_id)


def test_an_account_cant_change_the_tables_or_the_accounts(people):
    for query in (
        "UPDATE accounts SET email = 'x' RETURNING id",
        "DELETE FROM worker_key RETURNING public_key",
        "ALTER TABLE scans DISABLE ROW LEVEL SECURITY",
        "TRUNCATE scans",
    ):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            rows(people.ben, query)


def test_the_id_of_an_account_is_checked_before_it_gets_into_an_address(database):
    with pytest.raises(ValueError):
        for_account(database, "x -c role=postgres")


# The login of the API and the worker, whose queue test_store_jobs.py covers -----------------


def test_the_login_owns_nothing_and_has_no_rights_over_the_server(app_database):
    ((*rights, owned),) = rows(
        app_database,
        "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication,"
        " (SELECT count(*) FROM pg_class WHERE relowner = r.oid)"
        " FROM pg_roles r WHERE rolname = current_user AND rolname = 'sieve_app'",
    )
    assert rights == [False] * 5 and owned == 0


def test_the_login_finds_nothing_that_belongs_to_an_account(database, app_database):
    """Of the scans, runs and calls, it gets only the columns that ending a job takes."""
    owner = rows(database, "SELECT current_user")[0][0]
    for query in (
        "SELECT repo_url FROM scans",
        "SELECT messages FROM llm_calls",
        "SELECT archive FROM plugin_uploads",
        "SELECT sealed FROM api_keys",
        "SELECT message FROM findings",
        "SELECT title FROM report_texts",
        "UPDATE jobs SET account_id = NULL",
        "UPDATE accounts SET subject = 'x'",
        "DELETE FROM jobs",
        "DROP POLICY own_rows ON scans",
        "ALTER TABLE scans DISABLE ROW LEVEL SECURITY",
        "CREATE ROLE mallory",
        f'SET ROLE "{owner}"',
    ):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            rows(app_database, query)


def test_an_account_through_the_login_has_its_rows_and_cant_get_out_as_the_owner(
    database, app_database, people
):
    ada = for_account(app_database, people.ada_id)
    add = "INSERT INTO repositories (url, reason) VALUES (%s, 'mine') RETURNING url"
    rows(ada, add, REPO)
    assert rows(ada, "SELECT current_user, session_user, count(*) FROM repositories") == [
        ("sieve_account", "sieve_app", 1)
    ]
    assert rows(for_account(app_database, people.ben_id), "SELECT url FROM repositories") == []
    with psycopg.connect(ada) as conn:
        # What a query that someone slipped in could go back to.
        conn.execute("SET ROLE NONE")
        assert conn.execute("SELECT current_user").fetchone() == ("sieve_app",)


def test_an_api_key_goes_through_the_login_from_the_page_to_the_worker(app_database, people):
    secret = PrivateKey.generate()
    publish(app_database, secret)
    keys = KeyStore(for_account(app_database, people.ada_id))
    keys.save("openai", "a-made-up-key")
    assert keys.open(secret) == {"openai": "a-made-up-key"}
    assert KeyStore(for_account(app_database, people.ben_id)).open(secret) == {}


def test_the_password_of_the_login_is_hashed_before_the_database_gets_it(database, monkeypatch):
    sent = []
    with psycopg.connect(database) as conn:
        monkeypatch.setattr(conn, "execute", lambda query: sent.append(query.as_string(conn)))
        let_log_in(conn, "the password itself")
    assert "LOGIN PASSWORD 'SCRAM-SHA-256$" in sent[0] and "the password" not in sent[0]


# The API ---------------------------------------------------------------------------------


def client(settings: Settings, name: str | None) -> TestClient:
    who = {} if name is None else {"X-Forwarded-User": name, "X-Forwarded-Email": f"{name}@x.test"}
    return TestClient(
        create_app(settings),
        base_url="http://localhost",
        headers={"Authorization": f"Bearer {TOKEN}"} | who,
    )


def with_report(database, tmp_path) -> tuple[Sieve, str, str]:
    """A Sieve without accounts and its scan, triaged, reviewed, reported and exported, with the
    IDs of the finding and its report."""
    sieve = Sieve(database, tmp_path)
    triaged(sieve)
    finding = sieve.single("debug-enabled")
    assert decide(sieve.client, finding, "approve").status_code == 201
    assert sieve.post("/reports", {"finding_id": finding}).status_code == 202
    sieve.work(reply())
    report = sieve.report_of(finding)["report"]["id"]
    assert sieve.post(f"/reports/{report}/approve", {"approver": "Ada", "version": 1}).is_success
    assert sieve.post(f"/reports/{report}/export", {"exported_by": "Ada"}).is_success
    return sieve, finding, report


@pytest.fixture
def shared(database, app_database, tmp_path) -> SimpleNamespace:
    """Ada has the scan from before there were accounts. Ben has nothing."""
    sieve, finding, report = with_report(database, tmp_path)
    ada, ben = f"ada-{uuid.uuid4().hex[:8]}", f"ben-{uuid.uuid4().hex[:8]}"
    moved = adopt(database, ada, f"{ada}@x.test")
    assert moved["scans"] >= 1 and moved["findings"] >= 9 and moved["report_exports"] >= 1
    settings = Settings(
        token=TOKEN,
        database_url=app_database,
        data_dir=sieve.data,
        exports_dir=sieve.exports,
        accounts=True,
    )
    return SimpleNamespace(
        name=ada,
        ada=client(settings, ada),
        ben=client(settings, ben),
        settings=settings,
        ids={"scan_id": sieve.scan_id, "finding_id": finding, "report_id": report},
        exports=sieve.exports,
    )


CVSS = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
SEEN = {"verdict_id": None, "finding_edit_id": None}
POC = {"requests": [{"method": "GET", "path": "/"}], "success": {"status": 200}}
# What a request to each endpoint with someone else's ID says.
BODIES = {
    "POST /findings/{finding_id}/edits": {"editor": "Ben", "verdict": "unsure"} | SEEN,
    "POST /findings/{finding_id}/reviews": {"decision": "reject", "reviewer": "Ben"} | SEEN,
    "PATCH /reports/{report_id}": {"editor": "Ben", "version": 1, "title": "Mine"},
    "POST /reports/{report_id}/approve": {"approver": "Ben", "version": 1},
    "POST /reports/{report_id}/export": {"exported_by": "Ben", "format": "hackerone"},
    "POST /reports/{report_id}/redraft": {},
    "POST /reports/{report_id}/poc": {},
    "PATCH /reports/{report_id}/poc": {"editor": "Ben", "version": 1, "steps": ["x"], "poc": POC},
    "POST /reports/{report_id}/poc/approve": {"approver": "Ben", "version": 1},
    "POST /reports/{report_id}/poc/check": {},
    "POST /scans/{scan_id}/triage": {},
}
QUERIES = {"/scans/{scan_id}/code": {"file": "app.py", "start": 1, "end": 2}}


def with_ids(shared) -> list[tuple[str, str, str]]:
    """Every endpoint whose path names a scan, finding or report, with Ada's IDs filled in."""
    found = [
        (method.upper(), route, route.format(**shared.ids, format="markdown"))
        for route, methods in shared.ada.app.openapi()["paths"].items()
        if re.search(r"\{(scan|finding|report)_id\}", route)
        for method in methods
    ]
    assert len(found) >= 18
    return found


def test_what_one_person_has_is_not_found_by_another(shared):
    for method, route, path in with_ids(shared):
        body = None if method == "GET" else BODIES[f"{method} {route}"]
        answer = shared.ben.request(
            method, path, params=QUERIES.get(route), json=body, headers={} if body is None else UI
        )
        assert answer.status_code == 404, f"{method} {route}: {answer.status_code} {answer.text}"
        assert answer.json()["detail"].startswith("no such"), (route, answer.text)


def test_its_owner_still_has_all_of_it(shared):
    for method, route, path in with_ids(shared):
        if method == "GET" and "code" not in route:
            answer = shared.ada.get(path)
            assert answer.status_code == 200, f"{route}: {answer.text}"
    scan = shared.ada.get(f"/scans/{shared.ids['scan_id']}").json()
    assert scan["triage_run"]["status"] == "finished" and scan["state_counts"]["reported"] >= 1


def test_nobodys_lists_show_what_someone_else_has(shared, database):
    assert shared.ids["scan_id"] in {scan["id"] for scan in shared.ada.get("/scans").json()}
    assert shared.ben.get("/scans").json() == []
    assert shared.ben.get("/plugins/uploads").json() == []
    draft = shared.ben.post("/reports", json={"finding_id": shared.ids["finding_id"]}, headers=UI)
    assert draft.status_code == 404


def test_nobody_changes_someone_elses_plugin_or_link(shared):
    ada = for_account(
        shared.settings.database_url, sign_in(shared.settings.database_url, shared.name, None).id
    )
    plugins, links = PluginStore(ada), RepositoryStore(ada)
    upload = plugins.queue(
        archive=b"zip",
        manifest=replace(PluginManifest.load(PLUGINS / "eslint" / "plugin.toml"), name="hers"),
    )
    plugins.set_added(str(upload["id"]), "sha256:1")
    links.add(REPO, "my own code")
    assert "hers" in {plugin["name"] for plugin in shared.ada.get("/plugins").json()}

    for method, path, body in (
        ("PATCH", "/plugins/hers", {"enabled": False}),
        ("POST", "/plugins/hers/remove", {}),
    ):
        answer = shared.ben.request(method, path, json=body, headers=UI)
        assert answer.status_code == 404, f"{path}: {answer.status_code} {answer.text}"
    # Taking a link off the list says nothing about whether it was on it.
    assert shared.ben.post("/scope/remove", json={"url": REPO}, headers=UI).status_code == 204
    assert [upload.manifest.name for upload in plugins.added()] == ["hers"]
    assert plugins.off() == set() and links.reasons() == {REPO: "my own code"}


def test_a_request_without_a_person_is_refused(shared):
    nobody = client(shared.settings, None)
    for path in ("/scans", "/account", "/plugins", "/scope", f"/scans/{shared.ids['scan_id']}"):
        answer = nobody.get(path)
        assert (answer.status_code, answer.json()["detail"]) == (401, "sign in first")
    assert nobody.get("/health").status_code == 200


def test_a_new_person_gets_an_account_once_and_keeps_it_with_a_new_address(database, shared):
    name = f"new-{uuid.uuid4().hex[:8]}"
    for email in ("old@example.test", "new@example.test"):
        app = client(shared.settings, None)
        answer = app.get("/account", headers={"X-Forwarded-User": name, "X-Forwarded-Email": email})
        assert answer.json()["email"] == email
    sign_in(database, name, None)
    assert rows(database, "SELECT email FROM accounts WHERE subject = %s", name) == [
        ("new@example.test",)
    ]


def test_without_accounts_nobody_has_to_sign_in_and_a_made_up_name_changes_nothing(
    database, tmp_path
):
    app = client(Settings(token=TOKEN, database_url=database, data_dir=tmp_path), "mallory")
    answer = app.get("/account").json()
    assert (answer["accounts"], answer["email"], answer["providers"]) == (False, None, [])
    assert rows(database, "SELECT 1 FROM accounts WHERE subject = 'mallory'") == []


def test_each_person_turns_analyzers_off_for_themselves(shared):
    settings = replace(shared.settings, plugins_dir=PLUGINS)
    ada, ben = client(settings, "ada-off"), client(settings, "ben-on")
    assert ada.patch("/plugins/semgrep", json={"enabled": False}, headers=UI).is_success
    off = {
        person: [plugin["name"] for plugin in app.get("/plugins").json() if not plugin["enabled"]]
        for person, app in (("ada", ada), ("ben", ben))
    }
    assert off == {"ada": ["semgrep"], "ben": []}


# Before there were accounts ---------------------------------------------------------------


def test_the_adopt_command_moves_everything_to_one_person(database, monkeypatch, capsys):
    add = "INSERT INTO scans (repo_url, requested_ref) VALUES (%s, 'HEAD') RETURNING id"
    ((scan,),) = rows(database, add, REPO)
    monkeypatch.setenv("DATABASE_URL", database)
    name = f"first-{uuid.uuid4().hex[:8]}"

    assert store_command(["adopt", name, "--email", "first@example.test"]) == 0

    assert " scans" in capsys.readouterr().out
    account = sign_in(database, name, "first@example.test")
    assert (scan,) in rows(for_account(database, account.id), "SELECT id FROM scans")
    assert rows(for_account(database, LOCAL), "SELECT id FROM scans") == []


def test_what_the_person_has_already_stays_when_they_get_the_rest(database, tmp_path):
    """They can sign in first, and turn off the same plug-in, add the same one and the same link,
    and import the same program."""
    sieve, _, report = with_report(database, tmp_path)
    name = f"early-{uuid.uuid4().hex[:8]}"
    own = for_account(database, sign_in(database, name, None).id)
    manifest = PluginManifest.load(PLUGINS / "eslint" / "plugin.toml")
    uploads, programs = [], []
    for conninfo in (for_account(database, LOCAL), own):
        plugins = PluginStore(conninfo)
        uploads.append(str(plugins.queue(archive=b"zip", manifest=manifest)["id"]))
        plugins.set_added(uploads[-1], "sha256:1")
        plugins.turn("bandit", on=False)
        RepositoryStore(conninfo).add(REPO, f"reason {len(uploads)}")
        scope = "INSERT INTO program_scopes (platform, handle) VALUES ('hackerone', 'example')"
        programs.append(rows(conninfo, f"{scope} RETURNING id")[0][0])
    PluginStore(for_account(database, LOCAL)).turn("eslint", on=False)
    submission = (
        "INSERT INTO submissions (report_id, scope_id, asset_remote_id, platform_url, remote_id,"
        " submitted_by) VALUES (%s, %s, '1', 'http://127.0.0.1', '7', 'Ada') RETURNING id"
    )
    rows(database, submission, report, programs[0])

    adopt(database, name, None)

    assert (uuid.UUID(sieve.scan_id),) in rows(own, "SELECT id FROM scans")
    plugins = PluginStore(own)
    assert [upload.id for upload in plugins.added()] == [uploads[1]]
    assert plugins.off() == {"bandit"}
    # The image of the other one goes, as when someone removes a plug-in.
    removal = "SELECT payload ->> 'upload_id' FROM jobs WHERE kind = 'plugin_remove'"
    assert (uploads[0],) in rows(own, removal)
    assert RepositoryStore(own).reasons() == {REPO: "reason 2"}
    assert rows(own, "SELECT id FROM program_scopes") == [(programs[1],)]
    assert rows(own, "SELECT scope_id FROM submissions") == [(programs[1],)]
