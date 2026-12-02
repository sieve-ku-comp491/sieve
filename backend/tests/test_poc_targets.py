"""The local copies of the targets in app/poc/targets.toml, and which one a finding runs on."""

from pathlib import Path

import pytest

from app.eval.sources import load_sources
from app.poc.targets import NoTarget, TargetError, load_targets, target_for

PYGOAT = "https://github.com/adeyosemanputra/pygoat"
PYGOAT_COMMIT = "2aa4cc14f251e4a780e94e200aed6b36a5b15c21"


def test_every_target_runs_the_commit_the_evaluation_scans():
    sources = {source.name: source for source in load_sources()}
    targets = load_targets()
    assert {target.name for target in targets} >= {
        "juice-shop",
        "webgoat",
        "pygoat-sql-injection-lab",
    }
    for target in targets:
        app = "pygoat" if target.name.startswith("pygoat") else target.name
        assert target.commit == sources[app].commit
        assert target.repo_url == sources[app].url.removesuffix(".git")


def test_a_finding_in_a_lab_of_pygoat_runs_on_that_lab():
    target = target_for(
        load_targets(), PYGOAT + ".git", PYGOAT_COMMIT, ["dockerized_labs/sql_injection_lab/app.py"]
    )
    assert target.name == "pygoat-sql-injection-lab"
    assert target.base_url == "http://target:5012"


def test_a_finding_that_no_target_runs_is_refused():
    with pytest.raises(NoTarget, match="runs the code in introduction/views.py"):
        target_for(load_targets(), PYGOAT, PYGOAT_COMMIT, ["introduction/views.py"])
    with pytest.raises(NoTarget, match="no local copy of https://github.com/example/app"):
        target_for(load_targets(), "https://github.com/example/app", PYGOAT_COMMIT, ["a.py"])


def test_a_scan_of_another_commit_is_refused():
    with pytest.raises(NoTarget, match="the scan is of commit 0000000"):
        target_for(
            load_targets(),
            "https://github.com/juice-shop/juice-shop",
            "0" * 40,
            ["routes/login.ts"],
        )


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "targets.toml"
    path.write_text(text, encoding="utf-8")
    return path


ENTRY = """
[[target]]
name = "app"
repo_url = "https://github.com/example/app"
commit = "{commit}"
paths = [""]
image = "{image}"
port = 80
"""


@pytest.mark.parametrize(
    ("fields", "problem"),
    [
        ({"image": "example/app:1"}, "a registry image needs a digest"),
        ({"commit": "main"}, "commit is not a full commit hash"),
    ],
)
def test_a_target_that_isnt_pinned_is_refused(tmp_path, fields, problem):
    values = {"commit": "a" * 40, "image": "example/app:1@sha256:" + "b" * 64} | fields
    with pytest.raises(TargetError, match=problem):
        load_targets(write(tmp_path, ENTRY.format(**values)))
