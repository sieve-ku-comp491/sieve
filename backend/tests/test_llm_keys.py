"""API keys that people connect themselves (app.llm.keys and the account endpoints)."""

import json
import uuid
from types import SimpleNamespace

import psycopg
import pytest
from nacl.public import PrivateKey

from app import worker as worker_module
from app.api.deps import Settings
from app.llm.catalog import load_catalog
from app.llm.client import load_provider_class
from app.llm.keys import MODELS, KeyStore, keys_secret, models_for, providers_with, publish
from app.store.accounts import ROLE, for_account, sign_in
from app.store.jobs import PostgresJobQueue
from app.worker import Worker, main
from tests.test_accounts import client, rows
from tests.test_api_reviews import UI
from tests.test_api_triage import ask, loaded_scan

SECRET = "5e" * 32
KEY = "sk-test-0123456789abcdef-WXYZ"  # gitleaks:allow


@pytest.fixture
def shared(database, tmp_path) -> SimpleNamespace:
    """A Sieve with accounts whose worker has started, and two people who are signed in."""
    publish(database, keys_secret(SECRET))
    settings = Settings(token="test-token", database_url=database, data_dir=tmp_path, accounts=True)
    names = [f"{name}-{uuid.uuid4().hex[:8]}" for name in ("ada", "ben")]
    ids = [sign_in(database, name, f"{name}@x.test").id for name in names]
    ada, ben = (client(settings, name) for name in names)
    return SimpleNamespace(
        ada=ada, ben=ben, database=database, data=tmp_path, ada_id=ids[0], ben_id=ids[1]
    )


def keys_of(person) -> dict[str, str]:
    providers = person.get("/account").json()["providers"]
    return {p["name"]: p["key"]["ending"] for p in providers if p["key"]}


def connect(person, provider: str, key: str = KEY):
    return person.post("/account/keys", json={"provider": provider, "key": key}, headers=UI)


def scan_of(shared, account_id: str) -> str:
    """A completed scan with findings of this account. Loading one migrates the database first,
    which only the owner of the tables may, so this takes the account without its role."""
    own = for_account(shared.database, account_id)
    return loaded_scan(own.replace(f"-c role={ROLE} ", ""), shared.data)


# A key -----------------------------------------------------------------------------------


def test_a_key_goes_in_and_only_its_ending_comes_out(shared):
    saved = connect(shared.ada, "openai")
    assert saved.status_code == 200, saved.text
    assert KEY not in saved.text and KEY not in shared.ada.get("/account").text
    assert keys_of(shared.ada) == {"openai": "WXYZ"}
    assert keys_of(shared.ben) == {}
    stored = rows(shared.database, "SELECT sealed FROM api_keys WHERE account_id = %s",
                  shared.ada_id)  # fmt: skip
    assert len(stored) == 1 and KEY.encode() not in bytes(stored[0][0])


def test_only_the_workers_secret_opens_it_and_only_for_its_account(shared):
    connect(shared.ada, "openai")
    connect(shared.ada, "deepseek", KEY + "2")
    ada, ben = (KeyStore(for_account(shared.database, i)) for i in (shared.ada_id, shared.ben_id))
    assert ada.open(keys_secret(SECRET)) == {"openai": KEY, "deepseek": KEY + "2"}
    assert ben.open(keys_secret(SECRET)) == {}
    assert ada.open(PrivateKey.generate()) == {}


def test_a_new_key_takes_the_place_of_the_old_one_and_can_be_removed(shared):
    connect(shared.ada, "openai")
    connect(shared.ben, "openai", KEY + "-BEN")
    connect(shared.ada, "openai", KEY + "-NEW")
    assert (keys_of(shared.ada), keys_of(shared.ben)) == ({"openai": "-NEW"}, {"openai": "-BEN"})
    removed = shared.ada.post("/account/keys/remove", json={"provider": "openai"}, headers=UI)
    assert removed.status_code == 200
    assert (keys_of(shared.ada), keys_of(shared.ben)) == ({}, {"openai": "-BEN"})


@pytest.mark.parametrize(
    ("provider", "key"),
    [("nosuch", KEY), ("openai", "tiny-key"), ("openai", "has a space in it 123"), ("openai", ""),
     ("openai", KEY + "\n"), ("openai", "x" * 501), ("kimi", KEY)],
)  # fmt: skip
def test_what_isnt_a_key_or_a_provider_is_refused_without_repeating_the_key(shared, provider, key):
    refused = connect(shared.ada, provider, key)
    assert refused.status_code == 422
    assert not key or key not in json.dumps(refused.json())
    assert keys_of(shared.ada) == {}


def test_another_web_page_cant_connect_a_key(shared):
    body = {"provider": "openai", "key": KEY}
    refused = shared.ada.post("/account/keys", json=body, headers={"Origin": "https://x.example"})
    assert refused.status_code == 403


def test_before_the_worker_has_started_a_key_is_refused(shared):
    with psycopg.connect(shared.database) as conn:
        conn.execute("DELETE FROM worker_key")
    refused = connect(shared.ada, "openai")
    assert (refused.status_code, refused.json()["detail"]) == (
        503,
        "the worker isn't ready to take API keys yet",
    )


def test_a_sieve_without_accounts_takes_no_keys(database, tmp_path):
    app = client(Settings(token="test-token", database_url=database, data_dir=tmp_path), None)
    assert connect(app, "openai").status_code == 409


@pytest.mark.parametrize("value", [None, "", "5e", "x" * 64, "5e" * 33])
def test_the_secret_has_to_be_32_bytes(value):
    with pytest.raises(ValueError, match="SIEVE_KEYS_SECRET must be 64 hexadecimal"):
        keys_secret(value)


# The models -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("providers", "models"),
    [
        ([], ()),
        (["deepseek"], ("deepseek-flash",)),
        (["openai"], ("gpt-6-luna",)),
        (["openai", "deepseek"], ("deepseek-flash", "gpt-6-luna")),
        (["anthropic"], ("claude-haiku-5-5",)),
        (["glm", "anthropic"], ("claude-haiku-5-5",)),
        (["glm", "openai"], ("gpt-6-luna",)),
        (["bedrock"], ("global.amazon.ergo-1.0",)),
        (["bedrock", "openai"], ("gpt-6-luna",)),
        (["bedrock", "glm"], ("glm-5.3-flash",)),
    ],
)
def test_the_models_follow_from_the_keys(providers, models):
    assert models_for(providers) == models
    assert all(model in load_catalog() for model in models)


def test_the_providers_get_the_key_and_not_the_one_of_the_environment(monkeypatch):
    names = tuple(MODELS)
    catalog = load_catalog()
    for name in names:
        variable = load_provider_class(catalog.providers[name]).api_key_variable
        monkeypatch.setenv(variable, "of-the-environment")
    providers = providers_with({name: KEY + name for name in names}, catalog)
    assert {name: p._client.api_key for name, p in providers.items()} == {
        name: KEY + name for name in names
    }


# Triage on request -------------------------------------------------------------------------


def test_triage_on_request_needs_a_key(shared):
    scan = scan_of(shared, shared.ada_id)
    refused = ask(shared.ada, scan)
    assert (refused.status_code, refused.json()["detail"]) == (409, "connect an API key first")

    connect(shared.ada, "openai")
    assert shared.ada.get("/account").json()["triage_models"] == ["gpt-6-luna"]
    queued = ask(shared.ada, scan)
    assert queued.status_code == 202, queued.text
    run = shared.ada.get(f"/scans/{scan}").json()["triage_run"]
    assert (run["model"], run["second_model"], run["status"]) == ("gpt-6-luna", None, "running")
    assert ask(shared.ben, scan).status_code == 404


# The worker -------------------------------------------------------------------------------


@pytest.fixture
def run_worker(shared, tmp_path, monkeypatch):
    """main() of the worker until its queue is empty, with accounts and with other API keys in its
    environment. Returns what each triage run was given."""
    settings = {
        "DATABASE_URL": shared.database,
        "SIEVE_PLUGINS_DIR": str(tmp_path / "none"),
        "SIEVE_DATA_DIR": str(shared.data),
        "SIEVE_ACCOUNTS": "on",
        "SIEVE_KEYS_SECRET": SECRET,
        "OPENAI_API_KEY": "of-the-environment",
        "DEEPSEEK_API_KEY": "of-the-environment",
    }
    for name, value in settings.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(worker_module.DockerEngine, "from_env", lambda: None)
    monkeypatch.setattr(worker_module.DockerSandbox, "from_env", lambda: None)
    monkeypatch.setattr(worker_module, "stop_on_sigterm", lambda: None)
    monkeypatch.setattr(worker_module.ScanService, "run_scan", lambda self, scan_id: "completed")
    given = []

    def fake(conninfo, run, *, providers, **options):
        seen = rows(conninfo, "SELECT count(*), current_account()::text FROM scans GROUP BY 2")
        given.append((seen, run.model, {n: p._client.api_key for n, p in providers.items()}))
        return SimpleNamespace(run=SimpleNamespace(status="finished"))

    monkeypatch.setattr(worker_module, "run_triage", fake)

    def until_empty(self) -> None:
        while self.run_next():
            pass

    monkeypatch.setattr(Worker, "forever", until_empty)
    with psycopg.connect(shared.database) as conn:
        conn.execute("UPDATE jobs SET status = 'failed' WHERE status IN ('queued', 'running')")

    def run() -> list:
        assert main() == 0
        return given

    return run


def queue_scan_job(shared, account_id: str, scan: str) -> None:
    insert = "INSERT INTO jobs (kind, payload) VALUES ('scan', %s) RETURNING id"
    rows(for_account(shared.database, account_id), insert, json.dumps({"scan_id": scan}))


def test_the_worker_triages_each_scan_with_the_keys_of_its_owner(shared, run_worker):
    connect(shared.ada, "openai", KEY + "-ADA")
    connect(shared.ben, "deepseek", KEY + "-BEN")
    for account_id in (shared.ada_id, shared.ben_id):
        queue_scan_job(shared, account_id, scan_of(shared, account_id))

    assert run_worker() == [
        ([(1, shared.ada_id)], "gpt-6-luna", {"openai": KEY + "-ADA"}),
        ([(1, shared.ben_id)], "deepseek-flash", {"deepseek": KEY + "-BEN"}),
    ]


def test_a_scan_of_someone_without_a_key_costs_nobody_anything(shared, run_worker):
    scan = scan_of(shared, shared.ada_id)
    queue_scan_job(shared, shared.ada_id, scan)
    assert run_worker() == []
    assert shared.ada.get(f"/scans/{scan}").json()["triage_run"] is None


def test_a_run_that_fails_before_it_starts_can_be_asked_for_again(shared, run_worker, monkeypatch):
    connect(shared.ada, "openai")
    scan = scan_of(shared, shared.ada_id)
    assert ask(shared.ada, scan).status_code == 202
    monkeypatch.setenv("OPENAI_ORG_ID", "org-of-another-tool")

    assert run_worker() == []
    run = shared.ada.get(f"/scans/{scan}").json()["triage_run"]
    assert run["status"] == "failed" and "unset OPENAI_ORG_ID" in run["error"]

    monkeypatch.delenv("OPENAI_ORG_ID")
    assert ask(shared.ada, scan).status_code == 202
    assert len(run_worker()) == 1


def test_a_worker_with_accounts_doesnt_start_without_its_secret(database, monkeypatch, capsys):
    monkeypatch.setenv("DATABASE_URL", database)
    monkeypatch.setenv("SIEVE_ACCOUNTS", "on")
    monkeypatch.delenv("SIEVE_KEYS_SECRET", raising=False)
    assert main() == 2
    assert "SIEVE_KEYS_SECRET must be" in capsys.readouterr().err


def test_a_claimed_job_says_whose_it_is(shared):
    with psycopg.connect(shared.database) as conn:
        conn.execute("UPDATE jobs SET status = 'failed' WHERE status IN ('queued', 'running')")
    queue_scan_job(shared, shared.ben_id, str(uuid.uuid4()))
    assert PostgresJobQueue(shared.database).claim(["scan"]).account_id == shared.ben_id
