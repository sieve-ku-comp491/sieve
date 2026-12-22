"""A program's imported scope and the scope check of reports (requirement S3, docs/platform.md).

The scope comes from the saved Hacker API answers in tests/platform_fixture/hackerone, so no
test calls HackerOne. The store tests skip without SIEVE_TEST_DATABASE_URL, like the others.
"""

import re
import uuid
from datetime import UTC, datetime

import psycopg
import pytest

from app.platform import (
    Asset,
    HackerOneClient,
    NoProgramScope,
    OutsideProgramScope,
    ProgramScope,
    check_report,
    load_scope,
    save_scope,
)
from app.platform.__main__ import main
from app.platform.hackerone import Request
from tests.test_platform_hackerone import CREDENTIALS, saved_program

NOW = datetime(2026, 12, 13, 12, 0, tzinfo=UTC)


def fixture_assets() -> list[Asset]:
    return HackerOneClient(CREDENTIALS, transport=saved_program()).structured_scopes("example-org")


def fixture_scope() -> ProgramScope:
    return ProgramScope("hackerone", "example-org", NOW, tuple(fixture_assets()))


# Repositories that the saved scope allows, and the asset that allows each.
IN_SCOPE = [
    ("https://github.com/example-org/shop", "1001"),
    ("https://GitHub.com/example-org/shop.git", "1001"),
    ("https://github.com/example-org/payments", "1002"),
    ("https://github.com/example-org/newsletter", "1004"),
]

# Every out-of-scope source code asset of the saved scope, and repositories it doesn't list.
OUT_OF_SCOPE = [
    ("https://github.com/example-org/legacy-admin", "is listed as out of scope (asset 1005)"),
    ("https://github.com/example-org/docs", "is listed as out of scope (asset 1006)"),
    ("https://gitlab.com/example-org/mobile-app", "is listed as out of scope (asset 1008)"),
    ("https://github.com/another-org/shop", "is not an in-scope asset"),
    ("https://github.com/example-org/shop/tree/main", "is not an in-scope asset"),
    ("https://github.com/example-org-mirror/shop", "is not an in-scope asset"),
    ("https://shop.example.com", "is not a repository URL in the scope"),
]


@pytest.mark.parametrize(("repository", "remote_id"), IN_SCOPE)
def test_a_repository_listed_in_scope_or_under_a_wildcard_is_allowed(repository, remote_id):
    assert fixture_scope().check(repository).remote_id == remote_id


@pytest.mark.parametrize(("repository", "why"), OUT_OF_SCOPE)
def test_the_scope_check_rejects_every_out_of_scope_asset(repository, why):
    with pytest.raises(OutsideProgramScope) as raised:
        fixture_scope().check(repository)

    message = str(raised.value)
    assert why in message and "hackerone program example-org" in message
    # The message starts with the repository, as the report names it.
    assert message.startswith(raised.value.asset)
    assert raised.value.asset.lower() in repository.lower()


def test_an_exact_asset_wins_over_the_wildcard():
    assert fixture_scope().check("https://github.com/example-org/shop").remote_id == "1001"


def test_a_web_application_asset_never_allows_a_repository():
    scope = ProgramScope(
        "hackerone",
        "example-org",
        NOW,
        (Asset("9", "URL", "https://github.com/example-org/shop", True, True),),
    )
    with pytest.raises(OutsideProgramScope, match="is not an in-scope asset"):
        scope.check("https://github.com/example-org/shop")


def acme(*assets: Asset) -> ProgramScope:
    """A program with every repository of acme in scope, and the given assets."""
    wildcard = Asset("1", "SOURCE_CODE", "https://github.com/acme/*", True, False)
    return ProgramScope("hackerone", "acme", NOW, (wildcard, *assets))


@pytest.mark.parametrize(
    ("asset_type", "identifier"),
    [
        ("SOURCE_CODE", "https://github.com/acme/Legacy-App"),
        ("SOURCE_CODE", "https://github.com/Acme/legacy-app"),
        ("URL", "https://github.com/acme/legacy-app"),
        ("OTHER", "github.com/acme/legacy-app"),
        ("SOURCE_CODE", "https://github.com/acme/legacy-app/tree/main"),
        ("SOURCE_CODE", "https://github.com/acme/legacy-*"),
        ("SOURCE_CODE", "https://github.com/acme/legacy-app.git"),
        ("SOURCE_CODE", "https://GitHub.com/acme"),
        ("SOURCE_CODE", "https://www.github.com/acme/legacy-app"),
    ],
)
def test_an_out_of_scope_listing_in_any_form_wins_over_the_wildcard(asset_type, identifier):
    scope = acme(Asset("2", asset_type, identifier, False, False))

    with pytest.raises(OutsideProgramScope, match=r"is listed as out of scope \(asset 2\)"):
        scope.check("https://github.com/acme/legacy-app")


@pytest.mark.parametrize(
    "identifier",
    [
        "https://gitlab.com/acme/legacy-app",
        "https://github.com/acme/legacy-*",
        "https://github.com/acme-old/shop",
        "*.staging.acme.com",
        "https://github.com/acme/shop-admin",
    ],
)
def test_an_out_of_scope_listing_excludes_only_what_it_could_mean(identifier):
    scope = acme(Asset("2", "SOURCE_CODE", identifier, False, False))
    assert scope.check("https://github.com/acme/shop").remote_id == "1"


def test_the_owner_and_name_of_an_in_scope_asset_are_compared_in_lowercase():
    scope = ProgramScope(
        "hackerone",
        "acme",
        NOW,
        (
            Asset("1", "SOURCE_CODE", "https://github.com/Acme/Shop", True, True),
            Asset("2", "SOURCE_CODE", "https://github.com/ACME-labs/*", True, False),
        ),
    )
    assert scope.check("https://github.com/acme/shop").remote_id == "1"
    assert scope.check("https://github.com/acme-labs/tools").remote_id == "2"
    with pytest.raises(OutsideProgramScope):
        scope.check("https://github.com/acme/shop-v2")


# The findings store ------------------------------------------------------------------------


def report_on(database, repo_url: str) -> str:
    """A draft report on one finding of a scan of repo_url."""
    with psycopg.connect(database) as conn:
        scan_id = conn.execute(
            "INSERT INTO scans (repo_url, commit_sha) VALUES (%s, %s) RETURNING id",
            (repo_url, "b" * 40),
        ).fetchone()[0]
        run_id = conn.execute(
            """INSERT INTO analyzer_runs
                   (scan_id, plugin, adapter, image, tool_version, rules_version)
               VALUES (%s, 'semgrep', 'semgrep', 'img:1', '1', 'r') RETURNING id""",
            (scan_id,),
        ).fetchone()[0]
        finding_id = conn.execute(
            """INSERT INTO findings (scan_id, run_id, tool, tool_version, rule_id, message,
                   tool_severity, file, start_line, end_line, fingerprint, context_hash, raw)
               VALUES (%s, %s, 'semgrep', '1', 'r', 'm', 'warning', 'app.py', 1, 1, %s,
                   'c1:x', '{}') RETURNING id""",
            (scan_id, run_id, f"v1:{uuid.uuid4().hex}"),
        ).fetchone()[0]
        report_id = conn.execute(
            "INSERT INTO reports (finding_id) VALUES (%s) RETURNING id::text", (finding_id,)
        ).fetchone()[0]
        conn.execute(
            "INSERT INTO report_findings (report_id, finding_id) VALUES (%s, %s)",
            (report_id, finding_id),
        )
    return report_id


@pytest.fixture
def handle(database) -> str:
    """A program handle of its own for each test, so imports don't meet."""
    return f"example-org-{uuid.uuid4().hex[:8]}"


def test_an_import_saves_every_asset_and_a_new_import_replaces_them(database, handle):
    first = save_scope(database, "hackerone", handle, fixture_assets())
    assert len(first.in_scope) == 4 and len(first.out_of_scope) == 4
    assert {asset.remote_id for asset in first.assets} == {str(n) for n in range(1001, 1009)}

    kept = [asset for asset in fixture_assets() if asset.remote_id in ("1001", "1005")]
    second = save_scope(database, "hackerone", handle, kept)

    assert [asset.remote_id for asset in second.assets] == ["1001", "1005"]
    assert second.imported_at >= first.imported_at
    assert load_scope(database, "hackerone", handle) == second


def test_the_token_is_stored_nowhere(database, handle):
    save_scope(database, "hackerone", handle, fixture_assets())
    with psycopg.connect(database) as conn:
        rows = conn.execute(
            """SELECT row_to_json(p)::text, row_to_json(a)::text FROM program_scopes p
               JOIN program_assets a ON a.scope_id = p.id WHERE p.handle = %s""",
            (handle,),
        ).fetchall()
    assert rows and not any(CREDENTIALS.token in text for row in rows for text in row)


def test_a_report_on_an_in_scope_repository_passes_the_check(database, handle):
    save_scope(database, "hackerone", handle, fixture_assets())
    report_id = report_on(database, "https://github.com/example-org/shop")

    assert check_report(database, report_id, "hackerone", handle).remote_id == "1001"


@pytest.mark.parametrize(("repository", "why"), OUT_OF_SCOPE[:6])
def test_a_report_on_an_asset_outside_the_scope_is_refused_naming_it(
    database, handle, repository, why
):
    save_scope(database, "hackerone", handle, fixture_assets())
    report_id = report_on(database, repository)

    with pytest.raises(OutsideProgramScope) as raised:
        check_report(database, report_id, "hackerone", handle)

    assert raised.value.asset == repository and why in str(raised.value)


def test_a_report_needs_the_scope_imported_first(database, handle):
    report_id = report_on(database, "https://github.com/example-org/shop")
    with pytest.raises(NoProgramScope, match=f"import-scope {handle}"):
        check_report(database, report_id, "hackerone", handle)


def test_an_unknown_report_is_named(database, handle):
    save_scope(database, "hackerone", handle, fixture_assets())
    for report_id in (str(uuid.uuid4()), "not-a-uuid"):
        with pytest.raises(LookupError, match=f"no report {report_id}"):
            check_report(database, report_id, "hackerone", handle)


# python -m app.platform ----------------------------------------------------------------------


def any_program(request: Request):
    """The saved answers of example-org, for whichever program handle the test uses."""
    url = re.sub(r"/programs/[a-z0-9_-]+/", "/programs/example-org/", request.url)
    return saved_program()(Request(request.method, url, request.headers, request.body))


def run(database, capsys, *argv) -> tuple[int, str, str]:
    code = main(
        list(argv),
        env={"DATABASE_URL": database},
        client_factory=lambda env: HackerOneClient(CREDENTIALS, transport=any_program),
    )
    out, err = capsys.readouterr()
    return code, out, err


def test_import_scope_lists_what_it_imported(database, capsys, handle):
    code, out, err = run(database, capsys, "import-scope", handle)

    assert code == 0 and err == ""
    lines = out.splitlines()
    assert (
        lines[0] == f"imported the scope of hackerone program {handle}: 4 in scope, 4 out of scope"
    )
    assert "  in scope      SOURCE_CODE  https://github.com/example-org/shop  (asset 1001)" in lines
    assert (
        "  out of scope  SOURCE_CODE  https://github.com/example-org/legacy-admin  (asset 1005)"
        in lines
    )
    assert len(lines) == 9


def test_scope_lists_the_saved_scope_or_says_to_import_it(database, capsys, handle):
    code, _, err = run(database, capsys, "scope", handle)
    assert code == 1 and f"import-scope {handle}" in err

    run(database, capsys, "import-scope", handle)
    code, out, _ = run(database, capsys, "scope", handle)
    assert code == 0 and out.startswith(f"hackerone program {handle}, imported ")
    assert len(out.splitlines()) == 9


def test_check_report_refuses_naming_the_asset(database, capsys, handle):
    run(database, capsys, "import-scope", handle)
    inside = report_on(database, "https://github.com/example-org/payments")
    outside = report_on(database, "https://github.com/example-org/legacy-admin")

    code, out, _ = run(database, capsys, "check-report", inside, "--program", handle)
    assert code == 0 and "on github.com/example-org/payments" in out and "asset 1002" in out

    code, _, err = run(database, capsys, "check-report", outside, "--program", handle)
    assert code == 1
    assert err.strip() == (
        "https://github.com/example-org/legacy-admin is listed as out of scope (asset 1005) "
        f"in the scope of hackerone program {handle}"
    )


def test_a_missing_token_stops_the_import_before_any_request(database, capsys, handle):
    code = main(["import-scope", handle], env={"DATABASE_URL": database})
    _, err = capsys.readouterr()
    assert code == 1
    assert "HACKERONE_API_USERNAME and HACKERONE_API_TOKEN" in err
    assert load_scope(database, "hackerone", handle) is None
